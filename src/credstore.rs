//! Passphrase-protected credential bundle (Phase 2).
//!
//! A profile on disk used to be a plaintext JSON blob holding the bearer
//! token and the client private key — anyone who could read `~/.bbk` had the
//! full credential. This module wraps that JSON in an Argon2id + AES-256-GCM
//! envelope so the local credentials are themselves protected by a strong
//! passphrase *before* they can be used to authenticate.
//!
//! It also carries a rotation-stable **Client Master Key (CMK)**: 32 random
//! bytes minted at login and sealed inside the same envelope. Phase 3 uses the
//! CMK to encrypt "external" client-side data by default (no separate
//! passphrase needed), and because the CMK is independent of the auth token /
//! cert, rotating those credentials never destroys external data.
//!
//! Unlock UX: `bbk unlock` (and `bbk login`) keep the *derived KEK* (never
//! the credentials, never the passphrase) for a TTL of at most 24 hours, so
//! everyday commands don't re-prompt or re-run Argon2id every call. Nothing
//! else does: a command that asks for the passphrase keeps the key in its own
//! memory only. The passphrase can also come from `$BLACKBOOK_PASSPHRASE` for
//! automation.
//!
//! The key is never on a disk in a form that opens the profile by itself, so a
//! copy or a backup of `~/.bbk` is inert even while the profile is unlocked.
//! Where it's kept depends on the platform (see [`Cache`]):
//!
//! - In a file in `$XDG_RUNTIME_DIR/bbk-agent`, on Unix, when that directory
//!   is set and private: a per-user tmpfs on Linux, emptied at logout.
//! - Else on Unix, in the memory of a background process
//!   ([`crate::unlock_agent`]), reached over a socket in `~/.bbk/agent`.
//! - On Windows, in a file in `~/.bbk/agent`, encrypted by DPAPI under the
//!   user's logon credentials.
//! - In a container (the Docker wrapper), where no process outlives a command,
//!   in a file in `~/.bbk/agent`, sealed under the kernel's boot ID
//!   ([`machine_seal`]): it's in no volume, and the next boot has another.
//!
//! Expired files are swept at every start. While a profile is unlocked, any
//! process of the same user (and root, or an administrator) can still get the
//! key: that's what unlocking is for. `bbk lock` ends it at once.

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use crate::blackbook_core::{aead_open, aead_seal};
#[cfg(not(windows))]
use crate::blackbook_core::{aead_open_aad, aead_seal_aad};

/// Argon2id cost parameters. 64 MiB / t=3 / p=1 — the OWASP-recommended
/// baseline, comfortably stronger than the server's per-message scrypt and
/// appropriate for a human-chosen passphrase guarding local credentials.
const ARGON_M_COST: u32 = 64 * 1024; // KiB
const ARGON_T_COST: u32 = 3;
const ARGON_P_COST: u32 = 1;

/// Default agent TTL (seconds) when `unlock` doesn't specify one.
pub const DEFAULT_AGENT_TTL_SECS: u64 = 900; // 15 minutes

/// The longest a profile may stay unlocked: 24 hours. `bbk unlock` refuses
/// more, [`agent_store`] refuses more, and an entry set to outlast it (an older
/// bbk had no cap) is treated as invalid and swept.
pub const MAX_AGENT_TTL_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, thiserror::Error)]
pub enum CredError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64: {0}")]
    B64(String),
    #[error("kdf: {0}")]
    Kdf(String),
    #[error("decrypt failed — wrong passphrase or corrupt profile")]
    Decrypt,
    #[error(
        "this profile is encrypted; unlock it (`blackbook unlock`) or set $BLACKBOOK_PASSPHRASE"
    )]
    Locked,
    #[error("profile passphrase required (set $BLACKBOOK_PASSPHRASE, or run interactively to be prompted)")]
    NoPassphrase,
    /// A bad profile name or unlock TTL.
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, CredError>;

/// On-disk encrypted profile envelope (format `v2`).
#[derive(Debug, Serialize, Deserialize)]
pub struct EncryptedProfile {
    /// Format version. 2 = Argon2id + AES-256-GCM.
    pub v: u8,
    /// Algorithm tag, for forward compatibility / diagnostics.
    pub enc: String,
    /// Argon2 salt (base64).
    pub salt: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    /// `aead_seal(inner_plaintext_json, kek)` (base64).
    pub ct: String,
}

/// Argon2id-derive a 32-byte key from a passphrase + salt using the default
/// cost parameters. Public so the "external" client-side storage path can use
/// the same strong KDF when a user supplies an explicit passphrase. Returns
/// the derived key plus the cost parameters actually used, so callers can
/// record them in a versioned envelope.
pub fn argon2_key(passphrase: &str, salt: &[u8]) -> Result<(Zeroizing<[u8; 32]>, u32, u32, u32)> {
    let k = derive_kek(passphrase, salt, ARGON_M_COST, ARGON_T_COST, ARGON_P_COST)?;
    Ok((k, ARGON_M_COST, ARGON_T_COST, ARGON_P_COST))
}

/// Argon2id-derive with explicit cost parameters (for opening an envelope that
/// recorded its own costs).
pub fn argon2_key_with(
    passphrase: &str,
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    derive_kek(passphrase, salt, m, t, p)
}

/// Derive the 32-byte KEK from a passphrase + salt with Argon2id. The derived
/// key is returned in a [`Zeroizing`] wrapper so it is wiped from memory once
/// the caller is done sealing/opening with it.
fn derive_kek(
    passphrase: &str,
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(m, t, p, Some(32)).map_err(|e| CredError::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut_slice())
        .map_err(|e| CredError::Kdf(e.to_string()))?;
    Ok(out)
}

/// Encrypt `inner_json` (the serialized Session+CMK) under `passphrase`,
/// producing the on-disk envelope.
pub fn seal_profile(passphrase: &str, inner_json: &[u8]) -> Result<EncryptedProfile> {
    use base64::Engine as _;
    use rand::RngCore;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let kek = derive_kek(passphrase, &salt, ARGON_M_COST, ARGON_T_COST, ARGON_P_COST)?;
    let ct = aead_seal(inner_json, kek.as_slice()).map_err(|e| CredError::Kdf(e.to_string()))?;
    Ok(EncryptedProfile {
        v: 2,
        enc: "argon2id-aes256gcm".into(),
        salt: b64.encode(salt),
        m_cost: ARGON_M_COST,
        t_cost: ARGON_T_COST,
        p_cost: ARGON_P_COST,
        ct: b64.encode(ct),
    })
}

impl EncryptedProfile {
    /// Re-derive the KEK for this envelope from a passphrase (using the
    /// envelope's own recorded cost parameters, so old files keep opening
    /// even if the defaults change). Returned [`Zeroizing`] for safe disposal.
    pub fn derive_kek(&self, passphrase: &str) -> Result<Zeroizing<[u8; 32]>> {
        use base64::Engine as _;
        let salt = base64::engine::general_purpose::STANDARD
            .decode(&self.salt)
            .map_err(|e| CredError::B64(e.to_string()))?;
        derive_kek(passphrase, &salt, self.m_cost, self.t_cost, self.p_cost)
    }

    /// Decrypt the inner JSON given an already-derived KEK (the agent path).
    /// The plaintext is the credential bundle (token + private key + CMK), so
    /// it is returned [`Zeroizing`] and wiped once the caller has parsed it.
    pub fn open_with_kek(&self, kek: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        use base64::Engine as _;
        let ct = base64::engine::general_purpose::STANDARD
            .decode(&self.ct)
            .map_err(|e| CredError::B64(e.to_string()))?;
        aead_open(&ct, kek)
            .map(Zeroizing::new)
            .map_err(|_| CredError::Decrypt)
    }

    /// Decrypt the inner JSON directly from a passphrase.
    pub fn open_with_passphrase(&self, passphrase: &str) -> Result<Zeroizing<Vec<u8>>> {
        let kek = self.derive_kek(passphrase)?;
        self.open_with_kek(kek.as_slice())
    }
}

/// The envelope, if `bytes` are a passphrase-sealed (`v2`+) profile rather
/// than a legacy plaintext one.
pub fn sealed_profile(bytes: &[u8]) -> Option<EncryptedProfile> {
    serde_json::from_slice::<EncryptedProfile>(bytes)
        .ok()
        .filter(|env| env.v >= 2)
}

/// Write `bytes` to `path` so that no other user can read them at any point:
/// into a new temporary file beside it, created owner-only (`0600` on Unix,
/// set as the file is created, never chmod-ed afterwards), then renamed over
/// `path`. A reader sees the old file or the new one, never half of one. On
/// Windows the file gets the ACL its directory passes on, like any other file
/// there. The directory must exist.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, what.to_string());
    let dir = path.parent().ok_or_else(|| bad("no parent directory"))?;
    let name = path.file_name().ok_or_else(|| bad("no file name"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(
        ".{}.{:016x}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    let tmp = dir.join(tmp_name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let written = written.and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = secure_delete(&tmp);
    }
    written
}

// ---------------------------------------------------------------------------
// Passphrase sourcing
// ---------------------------------------------------------------------------

/// Set once by in-process front-ends that own stdin (the MCP server), so no
/// passphrase site in this process ever prompts. A process-wide flag rather
/// than `std::env::set_var`, which is unsafe once other threads exist (they
/// may read the environment concurrently) and so has no place in the
/// multi-threaded runtime.
static PROMPTS_FORBIDDEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Forbid interactive passphrase prompts for the rest of this process. One
/// way: nothing turns prompts back on.
pub fn forbid_prompts() {
    PROMPTS_FORBIDDEN.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// True when interactive passphrase prompts are forbidden: by
/// [`forbid_prompts`] in this process, or by `$BLACKBOOK_NO_PROMPT`, which
/// non-tty front-ends (the web console) set for the child processes they
/// spawn so a child can't grab the controlling terminal and hang. Instead the
/// passphrase sites return a clear error. `rpassword` on Windows reads the
/// console device directly (not stdin), so closing the child's stdin is not
/// enough; this flag is the reliable guard.
pub fn prompts_suppressed() -> bool {
    PROMPTS_FORBIDDEN.load(std::sync::atomic::Ordering::SeqCst)
        || std::env::var("BLACKBOOK_NO_PROMPT")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
}

/// Resolve a passphrase for sealing/opening: explicit arg → $BLACKBOOK_PASSPHRASE
/// → interactive no-echo prompt (only if attached to a TTY). `confirm` asks
/// twice when prompting (used at login/seal time).
pub fn resolve_passphrase(
    explicit: Option<&str>,
    prompt: &str,
    confirm: bool,
) -> Result<Zeroizing<String>> {
    if let Some(p) = explicit {
        if !p.is_empty() {
            return Ok(Zeroizing::new(p.to_string()));
        }
    }
    if let Ok(p) = std::env::var("BLACKBOOK_PASSPHRASE") {
        if !p.is_empty() {
            return Ok(Zeroizing::new(p));
        }
    }
    if prompts_suppressed() {
        return Err(CredError::NoPassphrase);
    }
    // Fall back to an interactive prompt. rpassword errors if there's no TTY,
    // which we surface as NoPassphrase so automation gets a clear message.
    let p1 =
        Zeroizing::new(rpassword::prompt_password(prompt).map_err(|_| CredError::NoPassphrase)?);
    if p1.is_empty() {
        return Err(CredError::NoPassphrase);
    }
    if confirm {
        let p2 = Zeroizing::new(
            rpassword::prompt_password("Confirm passphrase: ")
                .map_err(|_| CredError::NoPassphrase)?,
        );
        if *p1 != *p2 {
            return Err(CredError::Kdf("passphrases did not match".into()));
        }
    }
    Ok(p1)
}

// ---------------------------------------------------------------------------
// Unlock cache: keeps the derived KEK (not credentials) with a TTL
// ---------------------------------------------------------------------------

/// Where this process keeps unlocked profiles' KEKs.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cache {
    /// As they are, in files in this private, in-memory directory.
    Runtime(PathBuf),
    /// In files in this directory, each KEK sealed with [`machine_seal`].
    Sealed(PathBuf),
    /// In the memory of a background process per profile, which listens on a
    /// socket in this directory.
    #[cfg(unix)]
    Process(PathBuf),
}

impl Cache {
    fn dir(&self) -> &Path {
        match self {
            Cache::Runtime(d) | Cache::Sealed(d) => d,
            #[cfg(unix)]
            Cache::Process(d) => d,
        }
    }

    fn for_this_process() -> Result<Cache> {
        if let Some(dir) = runtime_agent_dir() {
            return Ok(Cache::Runtime(dir));
        }
        let home = home_agent_dir()?;
        #[cfg(unix)]
        if !crate::webui::in_container() {
            return Ok(Cache::Process(home));
        }
        Ok(Cache::Sealed(home))
    }
}

/// A KEK in a file. It unlocks the profile but is not itself a credential:
/// it's useless without the encrypted profile file.
#[derive(Debug, Serialize, Deserialize)]
struct CacheEntry {
    #[serde(flatten)]
    kek: StoredKek,
    /// Unix epoch seconds after which this entry is ignored.
    expires_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredKek {
    /// base64 of the KEK itself: only in [`Cache::Runtime`]. Older versions
    /// wrote it in `~/.bbk/agent` too; one found there is never used, and
    /// swept.
    Kek(String),
    /// base64 of the KEK sealed with [`machine_seal`].
    Sealed(String),
}

impl StoredKek {
    /// Whether an entry of this form may be used from `cache`.
    fn belongs_in(&self, cache: &Cache) -> bool {
        match self {
            StoredKek::Kek(_) => matches!(cache, Cache::Runtime(_)),
            StoredKek::Sealed(_) => !matches!(cache, Cache::Runtime(_)),
        }
    }
}

/// What a sealed KEK is bound to: the format, its profile, and when it
/// expires, so that an entry can't be renamed or extended.
fn seal_context(profile: &str, expires_at: u64) -> Vec<u8> {
    format!("bbk unlock cache/v2\0{profile}\0{expires_at}").into_bytes()
}

/// Seals a KEK with something this machine holds outside the file: here,
/// DPAPI, under a key that comes from the Windows user's logon credentials.
/// A copy of the file opens for nobody else, and nowhere else.
#[cfg(windows)]
fn machine_seal(kek: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    dpapi::protect(kek, context)
        .map_err(|e| CredError::Invalid(format!("Windows can't encrypt the unlock key: {e}")))
}

#[cfg(windows)]
fn machine_open(sealed: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    dpapi::unprotect(sealed, context).map_err(|_| CredError::Decrypt)
}

/// Seals a KEK with something this machine holds outside the file: here, a
/// key derived from the ID the kernel drew at random when it booted. The ID is
/// in no volume, so a copy or a backup of one doesn't open, and nothing opens
/// after a reboot. It isn't a secret on the running machine, and a Linux host's
/// journal records it, so this is for containers only (see [`Cache`]).
#[cfg(not(windows))]
fn machine_seal(kek: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    aead_seal_aad(kek, boot_key()?.as_slice(), context).map_err(|e| CredError::Kdf(e.to_string()))
}

#[cfg(not(windows))]
fn machine_open(sealed: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    aead_open_aad(sealed, boot_key()?.as_slice(), context)
        .map(Zeroizing::new)
        .map_err(|_| CredError::Decrypt)
}

#[cfg(not(windows))]
fn boot_key() -> Result<Zeroizing<[u8; 32]>> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let id = uuid::Uuid::parse_str(id.trim())
        .ok()
        .filter(|u| !u.is_nil())
        .ok_or_else(|| CredError::Invalid("the kernel's boot ID isn't an ID".into()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, id.as_bytes())
        .expand(b"bbk unlock cache boot key/v1", key.as_mut_slice())
        .map_err(|e| CredError::Kdf(e.to_string()))?;
    Ok(key)
}

/// DPAPI, for the current user. The entropy isn't secret: it binds the blob to
/// its context, as associated data would.
#[cfg(windows)]
mod dpapi {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::{Zeroize as _, Zeroizing};

    fn blob(bytes: &[u8]) -> std::io::Result<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(bytes.len()).map_err(std::io::Error::other)?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }

    /// Copies out what DPAPI allocated, then wipes and frees it.
    #[allow(unsafe_code)] // the crate denies unsafe_code; this is an audited exception
    fn take(out: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
        if out.pbData.is_null() {
            return Zeroizing::new(Vec::new());
        }
        // SAFETY: after a successful call, `out` describes `cbData` bytes that
        // DPAPI allocated with LocalAlloc and handed to us alone. They are
        // freed once, here, and the slice isn't used after that.
        unsafe {
            let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
            let copy = Zeroizing::new(bytes.to_vec());
            bytes.zeroize();
            LocalFree(out.pbData.cast());
            copy
        }
    }

    #[allow(unsafe_code)] // the crate denies unsafe_code; this is an audited exception
    pub fn protect(data: &[u8], entropy: &[u8]) -> std::io::Result<Vec<u8>> {
        let (data, entropy) = (blob(data)?, blob(entropy)?);
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: both input blobs describe slices that outlive the call, which
        // only reads them; `out` is valid for writes; the other pointers may be
        // null.
        let ok = unsafe {
            CryptProtectData(
                &data,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(take(out).to_vec())
    }

    #[allow(unsafe_code)] // the crate denies unsafe_code; this is an audited exception
    pub fn unprotect(data: &[u8], entropy: &[u8]) -> std::io::Result<Zeroizing<Vec<u8>>> {
        let (data, entropy) = (blob(data)?, blob(entropy)?);
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: as in `protect`.
        let ok = unsafe {
            CryptUnprotectData(
                &data,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(take(out))
    }
}

/// `~/.bbk/agent`: the unlock cache when there's no private runtime
/// directory, and where older versions always kept it.
fn home_agent_dir() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| {
        CredError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no home directory",
        ))
    })?;
    Ok(home.join(".bbk").join("agent"))
}

/// `$XDG_RUNTIME_DIR/bbk-agent`, when `$XDG_RUNTIME_DIR` names an absolute,
/// real directory that only its owner can enter (as the XDG spec requires:
/// `0700`; on Linux, a per-user tmpfs emptied at logout).
#[cfg(unix)]
fn runtime_agent_dir() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    let rt = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    if !rt.is_absolute() {
        return None;
    }
    let meta = std::fs::symlink_metadata(&rt).ok()?;
    (meta.is_dir() && meta.mode() & 0o077 == 0).then(|| rt.join("bbk-agent"))
}

#[cfg(not(unix))]
fn runtime_agent_dir() -> Option<PathBuf> {
    None
}

/// Every place an unlock cache may be: this process's, and `~/.bbk/agent`,
/// used by older versions and by processes without a private runtime
/// directory. `lock`, `logout`, `reset` and the sweep cover them all.
fn caches() -> Vec<Cache> {
    let mut out: Vec<Cache> = Cache::for_this_process().into_iter().collect();
    if let Ok(home) = home_agent_dir() {
        if !out.iter().any(|c| c.dir() == home) {
            out.push(Cache::Sealed(home));
        }
    }
    out
}

/// The directories of [`caches`].
pub(crate) fn agent_dirs() -> Vec<PathBuf> {
    caches().iter().map(|c| c.dir().to_path_buf()).collect()
}

/// A profile's cache file name: the profile name, if it is a valid one.
fn agent_file_name(profile: &str) -> Result<&str> {
    match crate::client::local_profile_name_problem(profile) {
        None => Ok(profile),
        Some(why) => Err(CredError::Invalid(format!(
            "{profile:?} can't be a profile name: {why}"
        ))),
    }
}

/// Create the cache directory owner-only: `0700` on Unix from its creation.
/// One that an older bbk made with the umask is tightened before anything is
/// written into it.
fn make_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let meta = std::fs::symlink_metadata(dir)?;
        if !meta.is_dir() {
            return Err(CredError::Invalid(format!(
                "{} is not a directory; not caching the unlock key there",
                dir.display()
            )));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)?;
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `bbk unlock --ttl-minutes`, in seconds: from 1 minute to
/// [`MAX_AGENT_TTL_SECS`]. Anything else is refused, with what's allowed.
pub fn unlock_ttl_secs(minutes: u64) -> std::result::Result<u64, String> {
    let max = MAX_AGENT_TTL_SECS / 60;
    if minutes == 0 || minutes > max {
        return Err(format!(
            "--ttl-minutes must be from 1 to {max} (24 hours); got {minutes}. \
             Run `bbk unlock` again when it runs out."
        ));
    }
    Ok(minutes * 60)
}

/// Slack for clocks read a moment apart: an entry another process has just
/// written for the full [`MAX_AGENT_TTL_SECS`] may end a little after
/// `now + MAX_AGENT_TTL_SECS` by this process's clock.
const CLOCK_SLACK_SECS: u64 = 60;

/// Whether an entry named `name` holding `bytes` may be used from `cache` at
/// `now`: named after a valid profile, readable, of the form that belongs
/// there, not expired, and not set to last longer than [`MAX_AGENT_TTL_SECS`]
/// (plus [`CLOCK_SLACK_SECS`]) from now.
fn entry_is_live(cache: &Cache, name: &str, bytes: &[u8], now: u64) -> bool {
    let latest = now.saturating_add(MAX_AGENT_TTL_SECS + CLOCK_SLACK_SECS);
    crate::client::local_profile_name_problem(name).is_none()
        && serde_json::from_slice::<CacheEntry>(bytes)
            .is_ok_and(|e| e.kek.belongs_in(cache) && e.expires_at > now && e.expires_at <= latest)
}

/// Keep a derived KEK for `profile` for `ttl_secs` (at most
/// [`MAX_AGENT_TTL_SECS`]). Only `bbk unlock` and `bbk login` call this.
pub fn agent_store(profile: &str, kek: &[u8], ttl_secs: u64) -> Result<()> {
    if ttl_secs == 0 || ttl_secs > MAX_AGENT_TTL_SECS {
        return Err(CredError::Invalid(format!(
            "an unlock lasts from 1 second to 24 hours, not {ttl_secs} seconds"
        )));
    }
    agent_file_name(profile)?;
    store_in(&Cache::for_this_process()?, profile, kek, ttl_secs)
}

fn store_in(cache: &Cache, profile: &str, kek: &[u8], ttl_secs: u64) -> Result<()> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let dir = cache.dir();
    make_private_dir(dir)?;
    let expires_at = now_secs() + ttl_secs;
    let kek = match cache {
        Cache::Runtime(_) => StoredKek::Kek(b64.encode(kek)),
        Cache::Sealed(_) => {
            StoredKek::Sealed(b64.encode(machine_seal(kek, &seal_context(profile, expires_at))?))
        }
        #[cfg(unix)]
        Cache::Process(_) => {
            return crate::unlock_agent::start(dir, profile, kek, expires_at)
                .map_err(CredError::Io);
        }
    };
    let mut entry = CacheEntry { kek, expires_at };
    let bytes = Zeroizing::new(serde_json::to_vec(&entry)?);
    if let StoredKek::Kek(k) = &mut entry.kek {
        zeroize::Zeroize::zeroize(k);
    }
    write_private(&dir.join(agent_file_name(profile)?), &bytes)?;
    Ok(())
}

/// Fetch a still-valid KEK kept for `profile`, if any. A file that isn't live
/// (see [`entry_is_live`]) is securely removed and treated as absent. The KEK
/// is returned [`Zeroizing`] so the caller's copy is wiped after it opens the
/// profile.
pub fn agent_get(profile: &str) -> Option<Zeroizing<[u8; 32]>> {
    agent_file_name(profile).ok()?;
    get_from(&Cache::for_this_process().ok()?, profile)
}

fn get_from(cache: &Cache, profile: &str) -> Option<Zeroizing<[u8; 32]>> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    #[cfg(unix)]
    if let Cache::Process(dir) = cache {
        return crate::unlock_agent::get(dir, profile);
    }
    let path = cache.dir().join(agent_file_name(profile).ok()?);
    let bytes = Zeroizing::new(std::fs::read(&path).ok()?);
    if !entry_is_live(cache, profile, &bytes, now_secs()) {
        let _ = secure_delete(&path);
        return None;
    }
    let entry: CacheEntry = serde_json::from_slice(&bytes).ok()?;
    let raw = match entry.kek {
        StoredKek::Kek(k) => {
            let k = Zeroizing::new(k);
            Zeroizing::new(b64.decode(k.as_bytes()).ok()?)
        }
        StoredKek::Sealed(s) => {
            let opened = b64
                .decode(s)
                .ok()
                .and_then(|s| machine_open(&s, &seal_context(profile, entry.expires_at)).ok());
            // From before a reboot, another machine, or altered: no use to anyone.
            let Some(opened) = opened else {
                let _ = secure_delete(&path);
                return None;
            };
            opened
        }
    };
    if raw.len() != 32 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&raw);
    Some(out)
}

/// Forget any KEK kept for `profile`, wherever it is (see [`caches`]): files
/// are overwritten first, and a background process is told to exit. Returns
/// whether there was one.
pub fn agent_clear(profile: &str) -> bool {
    let Ok(name) = agent_file_name(profile) else {
        return false;
    };
    let mut removed = false;
    for cache in caches() {
        #[cfg(unix)]
        {
            removed |= crate::unlock_agent::stop(cache.dir(), profile);
        }
        let p = cache.dir().join(name);
        if p.symlink_metadata().is_ok() && secure_delete_no_follow(&p).is_ok() {
            removed = true;
        }
    }
    removed
}

/// Tell every background process holding a KEK to exit, whatever its profile:
/// for `bbk reset`, which then deletes what's left of the caches.
pub fn agent_stop_all() {
    #[cfg(unix)]
    for cache in caches() {
        crate::unlock_agent::stop_all(cache.dir());
    }
}

/// Remove every cache file that can't be used (see [`entry_is_live`]), and
/// the temporary files of writes that died, from every cache directory. Run
/// at every start, so an expired key doesn't wait on disk for a read that may
/// never come. Best effort: it never fails the command.
pub fn agent_sweep() {
    let now = now_secs();
    for cache in caches() {
        sweep(&cache, now);
    }
}

/// [`agent_sweep`] for one cache. Leaves directories, symlinks and sockets
/// alone, and a temporary file younger than a minute (a write in progress).
/// Returns how many files it removed.
fn sweep(cache: &Cache, now: u64) -> usize {
    let Ok(entries) = std::fs::read_dir(cache.dir()) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let keep = if name.starts_with('.') && name.ends_with(".tmp") {
            entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age.as_secs() < 60)
        } else {
            std::fs::read(&path)
                .map(Zeroizing::new)
                .is_ok_and(|bytes| entry_is_live(cache, &name, &bytes, now))
        };
        if !keep && secure_delete(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Best-effort secure file deletion: overwrite the file's bytes with random
/// data, flush to disk, then unlink. This lowers the chance that a secret
/// (a cached KEK, a resident stash, a shredded plaintext) survives in freed
/// blocks after a plain unlink. It is *best-effort*: copy-on-write, log-
/// structured, and wear-levelled (SSD) filesystems may still retain the old
/// blocks, so it complements — does not replace — full-disk encryption.
pub fn secure_delete(path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::metadata(path) {
        let len = meta.len();
        if len > 0 {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
                overwrite(&mut f, len);
            }
        }
    }
    std::fs::remove_file(path)
}

/// [`secure_delete`] that changes nothing but `path` itself. Only a regular
/// file that has no other name is overwritten before it's deleted. A link is
/// deleted without touching what it points to, and a file with other hard
/// links is deleted but not overwritten, since that would change it under
/// its other names too. For deleting what's in a directory a user may have
/// put links in (`bbk reset`, the unlock cache).
pub fn secure_delete_no_follow(path: &Path) -> std::io::Result<()> {
    if let Ok(mut f) = open_sole_file(path) {
        if let Ok(meta) = f.metadata() {
            overwrite(&mut f, meta.len());
        }
    }
    std::fs::remove_file(path)
}

/// `path` opened for writing, if it's a regular file with no other names. It
/// never follows a link: the open itself refuses one, so a link swapped in
/// after a check can't redirect the write.
fn open_sole_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Fail on a link instead of following it, and don't wait for a
        // reader if it's a FIFO.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT: open a link (or junction) itself,
        // not its target; the check below then turns it down.
        opts.custom_flags(0x0020_0000);
    }
    let f = opts.open(path)?;
    let meta = f.metadata()?;
    #[cfg(unix)]
    let sole = {
        use std::os::unix::fs::MetadataExt as _;
        meta.nlink() == 1
    };
    #[cfg(not(unix))]
    let sole = true;
    if meta.is_file() && sole {
        Ok(f)
    } else {
        Err(std::io::Error::other(
            "not a regular file with a single name",
        ))
    }
}

/// Write `len` random bytes over `f` from its start, and flush them to disk.
fn overwrite(f: &mut std::fs::File, len: u64) {
    use rand::RngCore;
    use std::io::{Seek, SeekFrom, Write};
    let mut remaining = len;
    let mut buf = [0u8; 4096];
    let _ = f.seek(SeekFrom::Start(0));
    while remaining > 0 {
        rand::thread_rng().fill_bytes(&mut buf);
        let n = remaining.min(buf.len() as u64) as usize;
        if f.write_all(&buf[..n]).is_err() {
            break;
        }
        remaining -= n as u64;
    }
    let _ = f.flush();
    let _ = f.sync_all();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_via_passphrase_and_kek() {
        // The credential bundle round-trips through the (now Zeroizing) seal/
        // open paths — both the passphrase path and the cached-KEK agent path.
        let secret = br#"{"token":"bbk_abc","key_pem":"-----KEY-----","cmk":"zz"}"#;
        let env = seal_profile("correct horse battery", secret).unwrap();

        let opened = env.open_with_passphrase("correct horse battery").unwrap();
        assert_eq!(opened.as_slice(), secret.as_slice());

        let kek = env.derive_kek("correct horse battery").unwrap();
        let opened2 = env.open_with_kek(kek.as_slice()).unwrap();
        assert_eq!(opened2.as_slice(), secret.as_slice());
    }

    #[test]
    fn wrong_passphrase_is_rejected() {
        let env = seal_profile("right", b"payload").unwrap();
        assert!(matches!(
            env.open_with_passphrase("wrong"),
            Err(CredError::Decrypt)
        ));
    }

    /// A new, empty directory under the system temp dir (never `~/.bbk`).
    fn scratch_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bbk-{tag}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// An entry as a private runtime directory holds it.
    fn entry(expires_at: u64) -> Vec<u8> {
        serde_json::to_vec(&CacheEntry {
            kek: StoredKek::Kek("AAAA".into()),
            expires_at,
        })
        .unwrap()
    }

    fn runtime() -> Cache {
        Cache::Runtime(PathBuf::from("unused"))
    }

    /// Whether this machine can seal a cached key: Windows and Linux can.
    /// macOS never needs to (it has neither a runtime directory nor
    /// containers, so the key stays in a process).
    const CAN_SEAL: bool = cfg!(any(windows, target_os = "linux"));

    #[test]
    fn unlock_ttl_is_capped_at_a_day() {
        assert_eq!(unlock_ttl_secs(1), Ok(60));
        assert_eq!(unlock_ttl_secs(15), Ok(DEFAULT_AGENT_TTL_SECS));
        assert_eq!(unlock_ttl_secs(1440), Ok(MAX_AGENT_TTL_SECS));
        for bad in [0, 1441, 60 * 24 * 365, u64::MAX] {
            let err = unlock_ttl_secs(bad).unwrap_err();
            assert!(err.contains("1 to 1440"), "{err}");
        }
        // agent_store refuses the same, before it touches the disk.
        assert!(matches!(
            agent_store("alice", &[0; 32], 0),
            Err(CredError::Invalid(_))
        ));
        assert!(matches!(
            agent_store("alice", &[0; 32], MAX_AGENT_TTL_SECS + 1),
            Err(CredError::Invalid(_))
        ));
    }

    #[test]
    fn cache_entries_are_named_by_valid_profiles_only() {
        assert_eq!(agent_file_name("alice").unwrap(), "alice");
        for bad in ["", "..", "../x", "a/b", "a\\b", "alice.", "C:x", "CON"] {
            assert!(agent_file_name(bad).is_err(), "{bad:?}");
            assert!(!agent_clear(bad), "{bad:?}");
            assert!(agent_get(bad).is_none(), "{bad:?}");
            assert!(agent_store(bad, &[0; 32], 60).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn live_entries() {
        let now = 1_000_000;
        let live = |name: &str, bytes: &[u8], now| entry_is_live(&runtime(), name, bytes, now);
        assert!(live("alice", &entry(now + 60), now));
        assert!(live("alice", &entry(now + MAX_AGENT_TTL_SECS), now));
        assert!(!live("alice", &entry(now), now), "expired");
        assert!(!live("alice", &entry(1), now), "expired");
        assert!(
            live("alice", &entry(now + MAX_AGENT_TTL_SECS + 5), now),
            "written a moment later by another process"
        );
        assert!(
            !live(
                "alice",
                &entry(now + MAX_AGENT_TTL_SECS + CLOCK_SLACK_SECS + 1),
                now
            ),
            "outlasts the cap"
        );
        assert!(!live("alice", &entry(u64::MAX), now), "unbounded");
        assert!(!live("../alice", &entry(now + 60), now), "bad name");
        assert!(!live("alice", b"not json", now), "unreadable");
    }

    #[test]
    fn sweep_removes_what_cant_be_used() {
        let dir = scratch_dir("sweep");
        let now = now_secs();
        std::fs::write(dir.join("live"), entry(now + 600)).unwrap();
        std::fs::write(dir.join("expired"), entry(now - 1)).unwrap();
        std::fs::write(dir.join("forever"), entry(u64::MAX)).unwrap();
        std::fs::write(dir.join("garbage"), b"{").unwrap();
        std::fs::write(dir.join(".not-a-profile"), entry(now + 600)).unwrap();
        std::fs::write(dir.join(".live.1.0.tmp"), b"in progress").unwrap();
        let stale = dir.join(".dead.1.0.tmp");
        std::fs::write(&stale, b"left by a crash").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();
        std::fs::create_dir(dir.join("subdir")).unwrap();

        let cache = Cache::Runtime(dir.clone());
        assert_eq!(sweep(&cache, now), 5);
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, [".live.1.0.tmp", "live", "subdir"]);
        // A missing directory is no error.
        assert_eq!(sweep(&Cache::Runtime(dir.join("absent")), now), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What older versions left in `~/.bbk/agent`: the key itself, in a file.
    /// It's never used from there, however fresh, and the sweep deletes it.
    #[test]
    fn a_key_stored_as_it_is_under_bbk_is_swept_not_used() {
        let dir = scratch_dir("plain-kek");
        let now = now_secs();
        let cache = Cache::Sealed(dir.clone());
        std::fs::write(dir.join("alice"), entry(now + 600)).unwrap();
        assert!(get_from(&cache, "alice").is_none());
        assert!(!dir.join("alice").exists());
        std::fs::write(dir.join("alice"), entry(now + 600)).unwrap();
        assert_eq!(sweep(&cache, now), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_sealed_key_comes_back_and_is_bound_to_its_profile_and_expiry() {
        if !CAN_SEAL {
            return;
        }
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let dir = scratch_dir("sealed");
        let cache = Cache::Sealed(dir.clone());
        let kek = [0x5a; 32];
        store_in(&cache, "alice", &kek, 600).unwrap();
        let path = dir.join("alice");
        let written = std::fs::read(&path).unwrap();
        // The file doesn't hold the key in any form that opens the profile.
        let text = String::from_utf8(written.clone()).unwrap();
        assert!(
            text.contains("\"sealed\"") && !text.contains("\"kek\""),
            "{text}"
        );
        assert!(!text.contains(&b64.encode(kek)), "{text}");
        assert_eq!(get_from(&cache, "alice").map(|k| *k), Some(kek));
        assert_eq!(sweep(&cache, now_secs()), 0, "it's live");

        // Passed off as another profile's, it doesn't open, and is deleted.
        std::fs::write(dir.join("bob"), &written).unwrap();
        assert!(get_from(&cache, "bob").is_none());
        assert!(!dir.join("bob").exists());
        // Nor does it with a later expiry.
        let mut e: CacheEntry = serde_json::from_slice(&written).unwrap();
        e.expires_at += 60;
        std::fs::write(&path, serde_json::to_vec(&e).unwrap()).unwrap();
        assert!(get_from(&cache, "alice").is_none());
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_runtime_directory_holds_the_key_as_it_is() {
        let dir = scratch_dir("runtime");
        let cache = Cache::Runtime(dir.clone());
        store_in(&cache, "alice", &[9; 32], 600).unwrap();
        assert_eq!(get_from(&cache, "alice").map(|k| *k), Some([9; 32]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn private_writes_replace_atomically_and_owner_only() {
        let dir = scratch_dir("private");
        let path = dir.join("alice");
        write_private(&path, b"first").unwrap();
        write_private(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            make_private_dir(&dir.join("agent")).unwrap();
            let mode = std::fs::metadata(dir.join("agent"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
            // A directory an older bbk made with the umask is tightened.
            std::fs::set_permissions(dir.join("agent"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            make_private_dir(&dir.join("agent")).unwrap();
            let mode = std::fs::metadata(dir.join("agent"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        // A missing directory is an error, not a write elsewhere.
        assert!(write_private(&dir.join("absent").join("x"), b"x").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sealed_profiles_are_recognised() {
        let env = seal_profile("pw", b"{}").unwrap();
        let bytes = serde_json::to_vec(&env).unwrap();
        assert!(sealed_profile(&bytes).is_some());
        assert!(sealed_profile(br#"{"server":"https://x"}"#).is_none());
        let mut v1 = env;
        v1.v = 1;
        assert!(sealed_profile(&serde_json::to_vec(&v1).unwrap()).is_none());
    }

    #[test]
    fn secure_delete_removes_the_file() {
        let path = std::env::temp_dir().join(format!(
            "bbk-sd-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, b"sensitive-bytes-that-should-be-scrubbed").unwrap();
        assert!(path.exists());
        secure_delete(&path).unwrap();
        assert!(!path.exists(), "secure_delete must remove the file");
    }

    #[test]
    fn secure_delete_no_follow_removes_a_plain_file() {
        let d = scratch_dir("sdnf-plain");
        let path = d.join("key");
        std::fs::write(&path, b"a cached key").unwrap();
        secure_delete_no_follow(&path).unwrap();
        assert!(path.symlink_metadata().is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A link is deleted, and what it points to is neither overwritten nor
    /// deleted; a file with another name is deleted here and left intact there.
    #[cfg(unix)]
    #[test]
    fn secure_delete_no_follow_changes_nothing_but_the_path() {
        let d = scratch_dir("sdnf-links");
        let outside = d.join("outside");
        std::fs::write(&outside, b"someone else's file").unwrap();
        let link = d.join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        secure_delete_no_follow(&link).unwrap();
        assert!(link.symlink_metadata().is_err(), "the link is gone");
        assert_eq!(std::fs::read(&outside).unwrap(), b"someone else's file");

        let hard = d.join("hard");
        std::fs::hard_link(&outside, &hard).unwrap();
        secure_delete_no_follow(&hard).unwrap();
        assert!(hard.symlink_metadata().is_err(), "the second name is gone");
        assert_eq!(std::fs::read(&outside).unwrap(), b"someone else's file");

        // A FIFO with no reader doesn't block it.
        let fifo = d.join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.is_ok_and(|s| s.success()), "mkfifo");
        secure_delete_no_follow(&fifo).unwrap();
        assert!(fifo.symlink_metadata().is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
