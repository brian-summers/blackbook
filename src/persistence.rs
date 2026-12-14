//! On-disk persistence of the master [`BlackbookKey`], TLS material, and the
//! first-run admin credentials.
//!
//! Layout under `data_dir` (default `/opt/blackbook/data`):
//!
//! ```text
//!   data_dir/
//!     dek.meta        — JSON describing how the DEK is protected. NEVER the
//!                       DEK itself: only a salt (passphrase provider) or the
//!                       DEK *wrapped* under an external keyfile (keyfile
//!                       provider). The plaintext DEK is derived/unwrapped in
//!                       memory at boot and never touches disk.
//!     master.bbkey    — encrypt_aes_gcm(serde_json::to_vec(BlackbookKey), DEK)
//!     ca.crt          — root CA certificate (public; the clients' trust anchor)
//!     ca.key.sealed   — the CA's private key, sealed under the master key
//!     ca.key / server.key — a tombstone (not a key), so older versions refuse
//!                       to start rather than generate a new CA
//!     server.crt      — server's TLS certificate (signed by the CA)
//!     server.key.sealed — server's TLS private key, sealed under the master key
//!     admin-token     — first-run admin bearer token (plain; the server
//!                       deletes all four admin-* files at the admin's
//!                       first authenticated request)
//!     admin-cert.pem  — admin client certificate (signed by the CA, CN=admin)
//!     admin-key.pem   — admin client private key
//!     admin-bundle.json — the four above bundled for `blackbook login`
//!     contents/       — per-file encrypted blobs (one file per page)
//! ```
//!
//! # Master DEK is never stored in the clear
//!
//! The outermost key (the DEK that wraps `master.bbkey`) is produced at every
//! boot by one of two [`DekProvider`]s and **never persists on disk as raw
//! key material**:
//!
//! - **Passphrase** (`BLACKBOOK_MASTER_PASSPHRASE` / `…_FILE`) — a user-supplied
//!   secret. `DEK = Argon2id(passphrase, salt)`; only the (non-secret) salt is
//!   written. Disk alone is useless without the passphrase.
//! - **Keyfile** (`BLACKBOOK_MASTER_KEYFILE`) — key material stored locally but
//!   *wrapped*. A random DEK is generated once and stored only as
//!   `AES-256-GCM(KEK, DEK)`, where `KEK = SHA3-256(keyfile)`. The keyfile must
//!   live **outside** the data volume (e.g. a Docker secret on a tmpfs mount),
//!   so a thief who copies only the data volume gets ciphertext they can't open.
//!
//! There is intentionally **no "auto" mode** that writes a raw DEK. If neither
//! provider is configured the server refuses to start ([`PersistenceError::NoProvider`]).
//! Legacy volumes that still hold a raw `dek`/`dek.mode` are transparently
//! migrated to the keyfile/passphrase scheme on first boot (see `migrate_legacy_dek`).
//!
//! # TLS private keys are sealed under the master key
//!
//! `ca.key` and `server.key` never rest as plaintext PEM: each is stored as
//! `<name>.sealed`, AES-256-GCM under [`BlackbookKey::tls_key_seal_kek`] with
//! the file's name as associated data. So the master key must be loaded
//! before the CA, and a copy of the volume can't mint certificates the
//! clients trust. Plaintext keys from older versions are sealed at boot by
//! [`load_sealed_key`], which leaves a bootable state at every crash point.
//!
//! # The first-run admin bundle doesn't outlive its pickup
//!
//! The `admin-*` files are deleted (overwritten, then unlinked) at the
//! bootstrap admin's first authenticated request ([`claim_admin_bundle`]),
//! which records `blackbook_clients.bundle_claimed_at` first. Every start
//! re-checks with [`reconcile_admin_bundle`], so a crash between the two
//! still ends with the files gone.

use crate::blackbook_core::{
    aead_open, aead_open_aad, aead_seal, aead_seal_aad, decrypt_aes_gcm, encrypt_aes_gcm,
    BlackbookKey, CryptoError,
};
use crate::tls::{self, Ca, CertBundle, TlsError};
use base64::Engine as _;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const DEK_LEN: usize = 32;
/// Legacy `dek.mode` byte values, recognized only for one-time migration.
const MODE_AUTO: u8 = 0;
const MODE_PASSPHRASE: u8 = 1;
/// Minimum length for a user-supplied master passphrase.
const MIN_PASSPHRASE_LEN: usize = 16;

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

#[derive(Debug, thiserror::Error)]
pub enum PersistenceError {
    #[error("io: {0}")]
    Io(#[from] io::Error),

    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),

    #[error("tls: {0}")]
    Tls(#[from] TlsError),

    #[error("serialization: {0}")]
    Json(#[from] serde_json::Error),

    #[error("no master-key provider configured. The DEK is never stored in the clear, so the \
             server cannot start without one of:\n  \
             • BLACKBOOK_MASTER_PASSPHRASE (or BLACKBOOK_MASTER_PASSPHRASE_FILE) — a user secret\n  \
             • BLACKBOOK_MASTER_KEYFILE — a path to a keyfile (kept off the data volume) that \
             unwraps a locally-stored wrapped DEK")]
    NoProvider,

    #[error(
        "this data volume was initialized with the '{existing}' key provider, but '{requested}' \
             is configured now — they derive different DEKs and the master key won't decrypt. \
             Restore the original provider, or re-initialize the volume."
    )]
    ProviderMismatch { existing: String, requested: String },

    #[error("master keyfile {path}: {detail}")]
    Keyfile { path: String, detail: String },

    #[error("BLACKBOOK_MASTER_PASSPHRASE must be at least 16 characters")]
    PassphraseTooShort,

    #[error("could not migrate the legacy on-disk DEK: {0}")]
    Migration(String),

    #[error("corrupt {what}: {detail}")]
    Corrupt { what: &'static str, detail: String },
}

pub type Result<T> = std::result::Result<T, PersistenceError>;

/// Files this module touches under the data dir.
pub struct DataPaths {
    pub dir: PathBuf,
    /// Self-describing DEK metadata (salt or wrapped-DEK) — never the raw DEK.
    pub dek_meta: PathBuf,
    /// Legacy raw-DEK file, read only to migrate away from it.
    pub dek: PathBuf,
    /// Legacy mode byte, read only to migrate away from it.
    pub mode: PathBuf,
    pub master_key: PathBuf,
    pub admin_token: PathBuf,
    pub admin_cert: PathBuf,
    pub admin_key: PathBuf,
    pub admin_bundle: PathBuf,
    pub ca_cert: PathBuf,
    pub ca_key: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub contents_dir: PathBuf,
    /// The audit log's head checkpoint (see `audit_integrity`): MAC'd, 0600.
    pub audit_head: PathBuf,
}

impl DataPaths {
    pub fn under(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            dek_meta: dir.join("dek.meta"),
            dek: dir.join("dek"),
            mode: dir.join("dek.mode"),
            master_key: dir.join("master.bbkey"),
            admin_token: dir.join("admin-token"),
            admin_cert: dir.join("admin-cert.pem"),
            admin_key: dir.join("admin-key.pem"),
            admin_bundle: dir.join("admin-bundle.json"),
            ca_cert: dir.join("ca.crt"),
            ca_key: dir.join("ca.key"),
            server_cert: dir.join("server.crt"),
            server_key: dir.join("server.key"),
            contents_dir: dir.join("contents"),
            audit_head: dir.join("audit-head.json"),
            dir,
        }
    }
}

/// How the master DEK is protected. Neither variant ever causes the plaintext
/// DEK to be written to disk.
pub enum DekProvider {
    /// User-supplied secret. `DEK = Argon2id(passphrase, salt)`; only the salt
    /// persists. The passphrase is held [`Zeroizing`] and wiped after use.
    Passphrase(Zeroizing<String>),
    /// Locally-stored *wrapped* key material: a random DEK sealed under a KEK
    /// derived from the keyfile at the given path. Only the wrapped DEK
    /// persists; the keyfile must live off the data volume.
    Keyfile(PathBuf),
}

impl DekProvider {
    /// Resolve the configured provider from the environment, **failing closed**:
    /// if nothing is configured we return [`PersistenceError::NoProvider`] rather
    /// than inventing a raw on-disk DEK. Precedence: a passphrase (direct env or
    /// a `…_FILE` secret) wins over a keyfile.
    pub fn from_env() -> Result<DekProvider> {
        let passphrase = std::env::var("BLACKBOOK_MASTER_PASSPHRASE")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("BLACKBOOK_MASTER_PASSPHRASE_FILE")
                    .ok()
                    .and_then(|p| fs::read_to_string(p).ok())
                    // Secret files commonly carry a trailing newline; trim it.
                    .map(|s| s.trim_end_matches(['\n', '\r']).to_string())
                    .filter(|s| !s.is_empty())
            });
        if let Some(p) = passphrase {
            if p.len() < MIN_PASSPHRASE_LEN {
                return Err(PersistenceError::PassphraseTooShort);
            }
            return Ok(DekProvider::Passphrase(Zeroizing::new(p)));
        }
        if let Ok(kf) = std::env::var("BLACKBOOK_MASTER_KEYFILE") {
            if !kf.is_empty() {
                return Ok(DekProvider::Keyfile(PathBuf::from(kf)));
            }
        }
        Err(PersistenceError::NoProvider)
    }

    /// A passphrase provider from a file holding the passphrase, as
    /// `BLACKBOOK_MASTER_PASSPHRASE_FILE` names one.
    pub fn from_passphrase_file(path: &Path) -> Result<DekProvider> {
        let text = Zeroizing::new(fs::read_to_string(path)?);
        let pass = text.trim_end_matches(['\n', '\r']);
        if pass.len() < MIN_PASSPHRASE_LEN {
            return Err(PersistenceError::PassphraseTooShort);
        }
        Ok(DekProvider::Passphrase(Zeroizing::new(pass.to_string())))
    }

    /// Whether the two unwrap the same things.
    fn same_secret(&self, other: &DekProvider) -> Result<bool> {
        Ok(match (self, other) {
            (DekProvider::Passphrase(a), DekProvider::Passphrase(b)) => a == b,
            (DekProvider::Keyfile(a), DekProvider::Keyfile(b)) => {
                keyfile_kek(a)? == keyfile_kek(b)?
            }
            _ => false,
        })
    }

    pub fn kind(&self) -> &'static str {
        match self {
            DekProvider::Passphrase(_) => "passphrase",
            DekProvider::Keyfile(_) => "keyfile",
        }
    }
}

/// On-disk DEK metadata (`dek.meta`). Self-describing and versioned. Holds a
/// salt (passphrase provider) or a wrapped DEK (keyfile provider) — never the
/// raw DEK.
#[derive(Serialize, Deserialize)]
struct DekMeta {
    v: u8,
    provider: String,
    // Passphrase provider:
    #[serde(default, skip_serializing_if = "Option::is_none")]
    salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    m_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    t_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    p_cost: Option<u32>,
    // Keyfile provider:
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wrapped_dek: Option<String>,
}

/// Derive the 32-byte KEK that wraps the DEK from a keyfile's bytes. The keyfile
/// content can be any length (a random secret, a passphrase, etc.); we hash it
/// with a domain tag so the KEK is always exactly 32 bytes.
fn keyfile_kek(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|e| PersistenceError::Keyfile {
        path: path.display().to_string(),
        detail: format!(
            "cannot read keyfile: {e} (it must exist and be readable, and should \
                         live OUTSIDE the data volume — e.g. a Docker secret)"
        ),
    })?);
    if bytes.is_empty() {
        return Err(PersistenceError::Keyfile {
            path: path.display().to_string(),
            detail: "keyfile is empty".into(),
        });
    }
    let mut h = Sha3_256::new();
    h.update(b"blackbook-dek-keyfile/v1\0");
    h.update(&bytes);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    Ok(out)
}

/// Generate a *fresh* DEK for `provider` and the metadata that lets us recover
/// it next boot. Pure — performs no disk writes.
fn init_dek(provider: &DekProvider) -> Result<(Zeroizing<[u8; DEK_LEN]>, DekMeta)> {
    match provider {
        DekProvider::Passphrase(pass) => {
            let mut salt = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut salt);
            // DEK := Argon2id(passphrase, salt) — derived, never random-stored.
            let (dek, m, t, p) = crate::credstore::argon2_key(pass, &salt)
                .map_err(|e| PersistenceError::Migration(format!("argon2: {e}")))?;
            let meta = DekMeta {
                v: 1,
                provider: "passphrase".into(),
                salt: Some(b64().encode(salt)),
                m_cost: Some(m),
                t_cost: Some(t),
                p_cost: Some(p),
                wrapped_dek: None,
            };
            Ok((dek, meta))
        }
        DekProvider::Keyfile(path) => {
            let kek = keyfile_kek(path)?;
            let mut dek = Zeroizing::new([0u8; DEK_LEN]);
            rand::thread_rng().fill_bytes(dek.as_mut_slice());
            let wrapped = aead_seal(dek.as_slice(), kek.as_slice())?;
            let meta = DekMeta {
                v: 1,
                provider: "keyfile".into(),
                salt: None,
                m_cost: None,
                t_cost: None,
                p_cost: None,
                wrapped_dek: Some(b64().encode(&wrapped)),
            };
            Ok((dek, meta))
        }
    }
}

/// Recover the DEK described by an existing `dek.meta` using `provider`.
fn reconstruct_dek(provider: &DekProvider, meta: &DekMeta) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    if meta.provider != provider.kind() {
        return Err(PersistenceError::ProviderMismatch {
            existing: meta.provider.clone(),
            requested: provider.kind().to_string(),
        });
    }
    match provider {
        DekProvider::Passphrase(pass) => {
            let salt = b64()
                .decode(
                    meta.salt
                        .as_deref()
                        .ok_or_else(|| PersistenceError::Corrupt {
                            what: "dek.meta",
                            detail: "passphrase provider missing salt".into(),
                        })?,
                )
                .map_err(|e| PersistenceError::Corrupt {
                    what: "dek.meta",
                    detail: format!("salt b64: {e}"),
                })?;
            let (m, t, p) = (
                meta.m_cost.unwrap_or(0),
                meta.t_cost.unwrap_or(0),
                meta.p_cost.unwrap_or(0),
            );
            crate::credstore::argon2_key_with(pass, &salt, m, t, p)
                .map_err(|e| PersistenceError::Migration(format!("argon2: {e}")))
        }
        DekProvider::Keyfile(path) => {
            let kek = keyfile_kek(path)?;
            let wrapped =
                b64()
                    .decode(meta.wrapped_dek.as_deref().ok_or_else(|| {
                        PersistenceError::Corrupt {
                            what: "dek.meta",
                            detail: "keyfile provider missing wrapped_dek".into(),
                        }
                    })?)
                    .map_err(|e| PersistenceError::Corrupt {
                        what: "dek.meta",
                        detail: format!("wrapped_dek b64: {e}"),
                    })?;
            let plain =
                aead_open(&wrapped, kek.as_slice()).map_err(|_| PersistenceError::Keyfile {
                    path: path.display().to_string(),
                    detail: "wrong keyfile — wrapped DEK did not unwrap (after `rekey-dek \
                             --new-keyfile`, the new keyfile is the one to use)"
                        .into(),
                })?;
            if plain.len() != DEK_LEN {
                return Err(PersistenceError::Corrupt {
                    what: "wrapped_dek",
                    detail: "not 32 bytes".into(),
                });
            }
            let mut dek = Zeroizing::new([0u8; DEK_LEN]);
            dek.copy_from_slice(&plain);
            Ok(dek)
        }
    }
}

/// Resolve the DEK for this process. The plaintext DEK is derived/unwrapped in
/// memory and returned [`Zeroizing`]; it is never written to disk.
///
/// Order of operations:
///   1. If a legacy raw `dek`/`dek.mode` exists (and no `dek.meta`), migrate it:
///      re-encrypt the master key under a new provider-backed DEK and securely
///      delete the raw material.
///   2. If `dek.meta` exists, reconstruct the DEK from it (provider must match).
///   3. Otherwise this is a fresh volume: generate the DEK + metadata and write
///      only the metadata.
pub fn resolve_dek(paths: &DataPaths, provider: &DekProvider) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    fs::create_dir_all(&paths.dir)?;
    fs::create_dir_all(&paths.contents_dir)?;
    let _lock = lock_volume_if_possible(paths);
    resolve_dek_locked(paths, provider)
}

/// [`resolve_dek`], for a caller that holds the volume's lock.
fn resolve_dek_locked(
    paths: &DataPaths,
    provider: &DekProvider,
) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    if finish_rewrap(paths)? {
        log::warn!("finished re-wrapping the master key, which had been interrupted");
    }
    if !paths.dek_meta.exists() && (paths.dek.exists() || paths.mode.exists()) {
        migrate_legacy_dek(paths, provider)?;
    }

    if paths.dek_meta.exists() {
        let meta: DekMeta = serde_json::from_slice(&fs::read(&paths.dek_meta)?)?;
        let dek = reconstruct_dek(provider, &meta)?;
        // A migration interrupted at its last step leaves the raw key, which
        // opens nothing any more.
        for raw in [&paths.dek, &paths.mode] {
            let _ = secure_delete_if_exists(raw);
        }
        return Ok(dek);
    }

    // Fresh volume: mint the DEK and persist only its (non-secret) metadata.
    let (dek, meta) = init_dek(provider)?;
    write_secret(&paths.dek_meta, &serde_json::to_vec_pretty(&meta)?)?;
    log::info!(
        "initialized master DEK with the '{}' provider (no raw key on disk)",
        provider.kind()
    );
    Ok(dek)
}

/// Wrap the master key anew, without changing it: decrypt it with the DEK of
/// `current`, and encrypt it under a fresh DEK of `new` (the same provider, or
/// the one to change to). Use after a keyfile or passphrase may have been
/// exposed, or to change it.
///
/// Safe to run while the server is up, since the key in its memory stays the
/// right one, and safe to interrupt ([`commit_rewrap`]).
///
/// What was sealed under the master key stays sealed under it. So someone with
/// the old keyfile *and* an old copy of the volume still has the master key.
pub fn rekey_master_dek(
    paths: &DataPaths,
    current: &DekProvider,
    new: Option<&DekProvider>,
) -> Result<()> {
    if !paths.master_key.exists() {
        return Err(PersistenceError::Corrupt {
            what: "master.bbkey",
            detail: "no master key to re-key — start the server once first".into(),
        });
    }
    if let Some(new) = new {
        if new.same_secret(current)? {
            return Err(PersistenceError::Migration(format!(
                "the new {} is the same as the current one; nothing was changed",
                new.kind()
            )));
        }
    }
    let _lock = lock_volume(paths)?;
    let old_dek = resolve_dek_locked(paths, current)?;
    let env = fs::read(&paths.master_key)?;
    let plain = Zeroizing::new(decrypt_aes_gcm(&env, old_dek.as_slice()).map_err(|_| {
        PersistenceError::Migration(
            "the current DEK did not decrypt master.bbkey — wrong keyfile/passphrase?".into(),
        )
    })?);
    commit_rewrap(paths, new.unwrap_or(current), &plain)
}

/// What [`commit_rewrap`] leaves at `dek.rewrapping` while the re-wrapped
/// master key and its `dek.meta`, both written by then, take the old ones'
/// places.
fn rewrap_marker(paths: &DataPaths) -> PathBuf {
    paths.dir.join("dek.rewrapping")
}

/// Encrypt the master key `plain` under a fresh DEK of `provider`, and put it
/// and the `dek.meta` that recovers that DEK in place *together*. Either one
/// without the other is the loss of every secret on the server, so both are
/// written beside the old ones first and read back; then a marker commits
/// them, and only then do they take their places. Interrupted before the
/// marker, nothing has changed; after it, [`finish_rewrap`] goes on at the next
/// start.
fn commit_rewrap(paths: &DataPaths, provider: &DekProvider, plain: &[u8]) -> Result<()> {
    let (dek, meta) = init_dek(provider)?;
    let (key, meta_file) = (next_path(&paths.master_key), next_path(&paths.dek_meta));
    write_atomic(&key, &encrypt_aes_gcm(plain, dek.as_slice())?, 0o600)?;
    write_atomic(&meta_file, &serde_json::to_vec_pretty(&meta)?, 0o600)?;
    drop(dek);
    let written: DekMeta = serde_json::from_slice(&fs::read(&meta_file)?)?;
    let dek = reconstruct_dek(provider, &written)?;
    let back = Zeroizing::new(decrypt_aes_gcm(&fs::read(&key)?, dek.as_slice())?);
    if back.as_slice() != plain {
        return Err(PersistenceError::Corrupt {
            what: "re-wrapped master key",
            detail: "it didn't read back as written; nothing was changed".into(),
        });
    }
    write_atomic(&rewrap_marker(paths), b"", 0o600)?;
    finish_rewrap(paths)?;
    Ok(())
}

/// Finish a [`commit_rewrap`] that got as far as its marker, or clear away one
/// that didn't. Returns whether there was one to finish.
fn finish_rewrap(paths: &DataPaths) -> Result<bool> {
    let marker = rewrap_marker(paths);
    let files = [&paths.master_key, &paths.dek_meta];
    if !marker.exists() {
        for f in files {
            remove_if_exists(&next_path(f))?;
        }
        return Ok(false);
    }
    for f in files {
        // Done already, if it was interrupted after this one.
        let next = next_path(f);
        if next.exists() {
            fs::rename(&next, f)?;
        }
    }
    sync_parent(&marker);
    remove_if_exists(&marker)?;
    sync_parent(&marker);
    Ok(true)
}

/// Exclusive use of the volume's key files, for replacing several of them as
/// one. Without it, a server starting up would clear away another process's
/// half-written files. Held until dropped, and by one process at a time, so
/// nothing that takes it may call anything else that does.
fn lock_volume(paths: &DataPaths) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(paths.dir.join("volume.lock"))?;
    f.lock()?;
    Ok(f)
}

/// [`lock_volume`] for the server's start, which goes on without it on a file
/// system that has no locks. The maintenance commands don't.
fn lock_volume_if_possible(paths: &DataPaths) -> Option<fs::File> {
    lock_volume(paths)
        .map_err(|e| log::warn!("can't lock the data volume: {e}"))
        .ok()
}

/// One-time migration from the old raw-DEK / scrypt-passphrase layout to the
/// provider scheme. Reconstructs the *old* DEK exactly as the legacy resolver
/// did, re-encrypts `master.bbkey` under a fresh provider DEK (atomically), then
/// securely deletes the raw `dek`/`dek.mode`. After this the on-disk DEK is gone.
fn migrate_legacy_dek(paths: &DataPaths, provider: &DekProvider) -> Result<()> {
    let mode = fs::read(&paths.mode)
        .ok()
        .and_then(|b| b.first().copied())
        .unwrap_or(MODE_AUTO);
    let material = Zeroizing::new(
        fs::read(&paths.dek)
            .map_err(|e| PersistenceError::Migration(format!("reading legacy dek: {e}")))?,
    );

    // Recover the legacy DEK.
    let mut old_dek = Zeroizing::new([0u8; DEK_LEN]);
    match mode {
        MODE_AUTO => {
            if material.len() != DEK_LEN {
                return Err(PersistenceError::Migration(format!(
                    "legacy raw dek is {} bytes, expected {DEK_LEN}",
                    material.len()
                )));
            }
            old_dek.copy_from_slice(&material);
        }
        MODE_PASSPHRASE => {
            // The legacy DEK was scrypt(passphrase, salt); we need that same
            // passphrase, which only the passphrase provider carries.
            let DekProvider::Passphrase(pass) = provider else {
                return Err(PersistenceError::Migration(
                    "this volume used a master passphrase; set BLACKBOOK_MASTER_PASSPHRASE \
                     to the SAME passphrase to migrate it"
                        .into(),
                ));
            };
            let d = crate::blackbook_core::scrypt_dek(pass.as_bytes(), &material)
                .map_err(|e| PersistenceError::Migration(format!("legacy scrypt: {e}")))?;
            old_dek.copy_from_slice(d.as_slice());
        }
        other => {
            return Err(PersistenceError::Migration(format!(
                "unknown legacy mode byte {other}"
            )))
        }
    }

    // Re-encrypt the master key under a fresh provider-backed DEK.
    if paths.master_key.exists() {
        let env = fs::read(&paths.master_key)?;
        let plain = Zeroizing::new(decrypt_aes_gcm(&env, old_dek.as_slice()).map_err(|_| {
            PersistenceError::Migration(
                "could not decrypt master.bbkey with the legacy DEK (wrong passphrase, or the \
                 raw dek was already removed)"
                    .into(),
            )
        })?);
        commit_rewrap(paths, provider, &plain)?;
    } else {
        let (_, meta) = init_dek(provider)?;
        write_secret(&paths.dek_meta, &serde_json::to_vec_pretty(&meta)?)?;
    }
    // Scrub the raw key material from disk.
    let _ = crate::credstore::secure_delete(&paths.dek);
    let _ = crate::credstore::secure_delete(&paths.mode);
    log::warn!(
        "migrated legacy on-disk DEK → '{}' provider; the raw DEK has been securely erased",
        provider.kind()
    );
    Ok(())
}

/// Load the master key if present, otherwise generate one and write it.
/// `dek` is taken as a slice so a [`Zeroizing`] DEK passes straight through.
pub fn load_or_init_master(paths: &DataPaths, dek: &[u8; DEK_LEN]) -> Result<(BlackbookKey, bool)> {
    if paths.master_key.exists() {
        let env = fs::read(&paths.master_key)?;
        // The decrypted bytes are the entire key hierarchy in the clear — wipe
        // them as soon as they've been parsed into the structured key.
        let plain = Zeroizing::new(decrypt_aes_gcm(&env, dek)?);
        let key: BlackbookKey = serde_json::from_slice(&plain)?;
        Ok((key, false))
    } else {
        let key = BlackbookKey::generate()?;
        let plain = Zeroizing::new(serde_json::to_vec(&key)?);
        let env = encrypt_aes_gcm(&plain, dek)?;
        write_secret(&paths.master_key, &env)?;
        Ok((key, true))
    }
}

/// Load the CA, or generate one on a truly empty volume. The private key
/// rests sealed under `kek` ([`BlackbookKey::tls_key_seal_kek`]); a plaintext
/// `ca.key` from an older version is sealed on the way through (see
/// [`load_sealed_key`]). Fails closed rather than replace a CA the clients
/// already trust: `ca.crt` without a usable key, a key without `ca.crt`, or a
/// pair that doesn't match, are all errors. Only [`replace_ca`] replaces it.
pub fn load_or_init_ca(paths: &DataPaths, kek: &[u8]) -> Result<(Ca, bool)> {
    let _lock = lock_volume_if_possible(paths);
    if finish_ca_replacement(paths)? {
        log::warn!("finished replacing the CA, which had been interrupted");
    }
    let staged = staged_cert_path(&paths.ca_cert);
    let key = load_sealed_key(&paths.ca_key, kek)?;
    // A generation interrupted after the key was stored: finish it (the pair
    // is checked below). Interrupted before: start it again.
    if !paths.ca_cert.exists() && staged.exists() {
        if key.is_some() {
            fs::rename(&staged, &paths.ca_cert)?;
            sync_parent(&paths.ca_cert);
        } else {
            fs::remove_file(&staged)?;
        }
    }
    match (paths.ca_cert.exists(), key) {
        (true, Some(key_pem)) => {
            let cert_pem = fs::read_to_string(&paths.ca_cert)?;
            check_ca_pair(&cert_pem, &key_pem)?;
            let key_pem = std::str::from_utf8(&key_pem).map_err(|_| PersistenceError::Corrupt {
                what: "CA private key",
                detail: "not UTF-8 PEM".into(),
            })?;
            Ok((Ca::from_pem(&cert_pem, key_pem)?, false))
        }
        (false, None) => {
            // Certificate staged first and renamed into place last, so no
            // crash leaves a key without its certificate.
            let ca = Ca::generate()?;
            write_atomic(&staged, ca.cert_pem.as_bytes(), 0o644)?;
            store_sealed_key(&paths.ca_key, kek, ca.key_pem.as_bytes())?;
            fs::rename(&staged, &paths.ca_cert)?;
            sync_parent(&paths.ca_cert);
            Ok((ca, true))
        }
        (true, None) => Err(PersistenceError::Corrupt {
            what: "CA private key",
            detail: "ca.crt is here but the CA's private key isn't (no ca.key.sealed). Refusing to generate a new CA, which every client would reject. Restore the data volume from a backup, with the master key provider it was taken with."
                .into(),
        }),
        (false, Some(_)) => Err(PersistenceError::Corrupt {
            what: "CA certificate",
            detail: "the CA's private key is here but ca.crt isn't. Put it back: it is the ca_pem field of any client profile or bundle."
                .into(),
        }),
    }
}

/// What [`replace_ca`] leaves at `ca.replacing` while the new CA's files, all
/// written by then, take the old ones' places.
fn ca_replacing_marker(paths: &DataPaths) -> PathBuf {
    paths.dir.join("ca.replacing")
}

/// Where a replacement for `path` waits for the marker.
fn next_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".next");
    PathBuf::from(p)
}

/// Generate a new CA and put it in the old one's place, for when the old key
/// may be known to someone. Every certificate the old CA signed is worthless
/// with it: the server issues itself a new one when it next starts, and every
/// client needs a new bundle.
///
/// The new files are written beside the old ones first, then a marker, and
/// only then do they take their places. Interrupted before the marker, nothing
/// has changed; after it, the next start finishes the job.
pub fn replace_ca(paths: &DataPaths, kek: &[u8]) -> Result<Ca> {
    let _lock = lock_volume(paths)?;
    finish_ca_replacement(paths)?;
    let ca = Ca::generate()?;
    let name = key_file_name(&paths.ca_key)?;
    let sealed = next_path(&sealed_key_path(&paths.ca_key));
    let blob = seal_key_pem(ca.key_pem.as_bytes(), kek, name)?;
    write_atomic(&sealed, &blob, 0o600)?;
    let cert = next_path(&paths.ca_cert);
    write_atomic(&cert, ca.cert_pem.as_bytes(), 0o644)?;
    // What was written is what will be loaded.
    let key = unseal_key_pem(&fs::read(&sealed)?, kek, name)?;
    check_ca_pair(&fs::read_to_string(&cert)?, &key)?;
    write_atomic(&ca_replacing_marker(paths), b"", 0o600)?;
    finish_ca_replacement(paths)?;
    Ok(ca)
}

/// Finish a [`replace_ca`] that got as far as its marker, or clear away one
/// that didn't. Returns whether there was one to finish.
fn finish_ca_replacement(paths: &DataPaths) -> Result<bool> {
    let marker = ca_replacing_marker(paths);
    let sealed = sealed_key_path(&paths.ca_key);
    let moves = [
        (next_path(&sealed), sealed),
        (next_path(&paths.ca_cert), paths.ca_cert.clone()),
    ];
    if !marker.exists() {
        for (next, _) in &moves {
            remove_if_exists(next)?;
        }
        return Ok(false);
    }
    // Each step may have been done already.
    retire_plaintext(&paths.ca_key)?;
    for (next, to) in &moves {
        if next.exists() {
            fs::rename(next, to)?;
        }
    }
    // The old CA signed the server's certificate. With all of its files gone,
    // the tombstone included, the next start issues a new one.
    remove_if_exists(&paths.server_cert)?;
    secure_delete_if_exists(&sealed_key_path(&paths.server_key))?;
    secure_delete_if_exists(&paths.server_key)?;
    sync_parent(&marker);
    remove_if_exists(&marker)?;
    sync_parent(&marker);
    Ok(true)
}

/// Where a newly generated certificate waits until its key is stored.
fn staged_cert_path(cert: &Path) -> PathBuf {
    let mut p = cert.as_os_str().to_owned();
    p.push(".new");
    PathBuf::from(p)
}

/// Load the server certificate and its private key if both are present and
/// match (the key's certificate, signed by `ca`), otherwise issue a new pair
/// from the CA: clients pin the CA, not the server certificate. A pair with
/// less than [`tls::SERVER_RENEW_DAYS`] left is replaced too. Returns the
/// certificate's PEM, the key's PEM (held only in memory), and whether the
/// pair was just issued. The key rests sealed under `kek`, like the CA's.
pub fn load_or_init_server_cert(
    paths: &DataPaths,
    ca: &Ca,
    sans: &[String],
    kek: &[u8],
) -> Result<(String, Zeroizing<Vec<u8>>, bool)> {
    let key = load_sealed_key(&paths.server_key, kek)?;
    if let (true, Some(key_pem)) = (paths.server_cert.exists(), key) {
        let cert_pem = fs::read_to_string(&paths.server_cert)?;
        check_server_pair(&cert_pem, &key_pem, &ca.cert_pem)?;
        if !expires_within(&cert_pem, tls::SERVER_RENEW_DAYS)? {
            return Ok((cert_pem, key_pem, false));
        }
        log::info!("the server certificate is past half its life: issuing a new one");
    }
    let bundle = tls::issue_server_cert(ca, sans)?;
    let key_pem = Zeroizing::new(bundle.key_pem.into_bytes());
    // Certificate last, so a crash never leaves a mismatched pair.
    remove_if_exists(&paths.server_cert)?;
    store_sealed_key(&paths.server_key, kek, &key_pem)?;
    write_atomic(&paths.server_cert, bundle.cert_pem.as_bytes(), 0o644)?;
    Ok((bundle.cert_pem, key_pem, true))
}

/// Write the admin credential set to the data dir. Emits both the individual
/// files (`admin-token`, `admin-cert.pem`, `admin-key.pem`) for familiarity
/// and a single `admin-bundle.json` in the same shape `client create`
/// produces, so the operator can `blackbook login admin-bundle.json` directly.
///
/// `server_url` is the URL the operator's CLI will connect to — the server
/// can't introspect its own published address, so this is a best-effort
/// default (overridable at login with `-s`).
pub fn write_admin_bundle(
    paths: &DataPaths,
    token: &str,
    bundle: &CertBundle,
    ca_pem: &str,
    server_url: &str,
) -> Result<()> {
    write_secret(&paths.admin_token, token.as_bytes())?;
    fs::write(&paths.admin_cert, bundle.cert_pem.as_bytes())?;
    write_secret(&paths.admin_key, bundle.key_pem.as_bytes())?;

    let json = serde_json::json!({
        "server": server_url,
        "token": token,
        "cert_pem": bundle.cert_pem,
        "key_pem": bundle.key_pem,
        "ca_pem": ca_pem,
        "name": "admin",
        "role": "admin",
    });
    let pretty = serde_json::to_string_pretty(&json)?;
    write_secret(&paths.admin_bundle, pretty.as_bytes())?;
    Ok(())
}

/// Write a secret so that it's there whole or not at all, and never readable
/// by others.
fn write_secret(path: &Path, contents: &[u8]) -> Result<()> {
    write_atomic(path, contents, 0o600)
}

// ---------------------------------------------------------------------------
// TLS private keys, sealed at rest
// ---------------------------------------------------------------------------

/// First bytes of a sealed key file. Names the format and its version, so a
/// plaintext PEM (or anything else) is never taken for one.
const SEALED_KEY_MAGIC: &[u8; 8] = b"BBKSEAL1";

/// Where the sealed form of a private-key file lives: `<plain path>.sealed`.
pub fn sealed_key_path(plain: &Path) -> PathBuf {
    let mut p = plain.as_os_str().to_owned();
    p.push(".sealed");
    PathBuf::from(p)
}

/// The temporary file a sealed key is written to before it's renamed into
/// place. Never authoritative: a leftover one is an unfinished write.
fn sealed_key_tmp_path(plain: &Path) -> PathBuf {
    let mut p = plain.as_os_str().to_owned();
    p.push(".sealed.tmp");
    PathBuf::from(p)
}

/// The key file's own name (`ca.key`, `server.key`), bound into the seal.
fn key_file_name(plain: &Path) -> Result<&str> {
    plain
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| PersistenceError::Corrupt {
            what: "private key path",
            detail: format!("{} has no UTF-8 file name", plain.display()),
        })
}

/// Associated data for a sealed key: a format tag and the file's name, so a
/// sealed `ca.key` can't be passed off as `server.key`, or the reverse.
fn sealed_key_aad(name: &str) -> Vec<u8> {
    let mut aad = b"blackbook/sealed-key/v1\0".to_vec();
    aad.extend_from_slice(name.as_bytes());
    aad
}

/// Seal a private key's PEM for the file `name`:
/// `BBKSEAL1 ‖ nonce(12) ‖ AES-256-GCM(kek, pem, aad = tag ‖ name)`.
pub fn seal_key_pem(pem: &[u8], kek: &[u8], name: &str) -> Result<Vec<u8>> {
    let mut out = SEALED_KEY_MAGIC.to_vec();
    out.extend_from_slice(&aead_seal_aad(pem, kek, &sealed_key_aad(name))?);
    Ok(out)
}

/// Inverse of [`seal_key_pem`]. Fails, rather than return anything, on a
/// wrong key, a wrong file name, or any change to the bytes.
pub fn unseal_key_pem(sealed: &[u8], kek: &[u8], name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let body = sealed
        .strip_prefix(SEALED_KEY_MAGIC.as_slice())
        .ok_or_else(|| PersistenceError::Corrupt {
            what: "sealed private key",
            detail: format!("{name}.sealed doesn't start with the sealed-key header"),
        })?;
    let pem =
        aead_open_aad(body, kek, &sealed_key_aad(name)).map_err(|_| PersistenceError::Corrupt {
            what: "sealed private key",
            detail: format!(
                "{name}.sealed doesn't open under this master key: the volume's master.bbkey \
                 isn't the one it was sealed with, or the file was altered or renamed. \
                 Restore the data volume and its master key provider together."
            ),
        })?;
    Ok(Zeroizing::new(pem))
}

/// Whether `pem` holds a private key we can use (and not, say, the random
/// bytes an interrupted secure delete leaves behind).
fn is_private_key_pem(pem: &[u8]) -> bool {
    std::str::from_utf8(pem)
        .map(|s| rcgen::KeyPair::from_pem(s).is_ok())
        .unwrap_or(false)
}

/// What stands at a key's old plaintext path (`ca.key`, `server.key`).
enum PlainKey {
    Absent,
    /// The marker [`KEY_TOMBSTONE`]: the key was sealed, and lives in `.sealed`.
    Tombstone,
    /// A usable private key in PEM: an older version's plaintext.
    Key(Zeroizing<Vec<u8>>),
    /// Anything else: what an interrupted scrub of the plaintext leaves.
    Junk,
}

/// Left at a key's plaintext path once the key is sealed. It is not PEM, so
/// Blackbook 0.4.1 and older, which would otherwise find no key and generate
/// a new CA over the one every client trusts, fail to parse it and refuse to
/// start instead.
pub const KEY_TOMBSTONE: &[u8] = b"BLACKBOOK-SEALED-KEY-TOMBSTONE v1\n\
This private key is stored sealed under the master key, in the file of the\n\
same name ending in .sealed. Blackbook 0.4.1 and older can't read it: don't\n\
run them on this volume. Don't delete this file.\n";

fn read_plain_key(plain: &Path) -> Result<PlainKey> {
    let bytes = match fs::read(plain) {
        Ok(b) => Zeroizing::new(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(PlainKey::Absent),
        Err(e) => return Err(e.into()),
    };
    Ok(if bytes.as_slice() == KEY_TOMBSTONE {
        PlainKey::Tombstone
    } else if is_private_key_pem(&bytes) {
        PlainKey::Key(bytes)
    } else {
        PlainKey::Junk
    })
}

/// Load the private key whose plaintext path is `plain`, from its sealed form,
/// sealing a legacy plaintext copy first if there is one. Returns the PEM in
/// memory, or `None` when the key exists in no form (the caller decides
/// whether it may generate one). Fails closed: a sealed file that won't open,
/// with no usable plaintext beside it, is an error, never `None`.
///
/// The migration writes the sealed file (temporary file, fsync, rename),
/// reads it back and checks it, then scrubs the plaintext in place and
/// replaces it with [`KEY_TOMBSTONE`]. Every crash point leaves a state this
/// resolves on the next boot:
///
/// | at `plain`        | `.sealed`        | what happens                          |
/// |-------------------|------------------|---------------------------------------|
/// | nothing           | nothing          | `None`                                |
/// | nothing           | opens            | loaded; the tombstone is written      |
/// | tombstone         | opens            | loaded                                |
/// | tombstone         | missing          | refused: the sealed key was lost      |
/// | plaintext key     | missing          | sealed, verified, plaintext retired   |
/// | plaintext key     | same key         | plaintext retired                     |
/// | plaintext key     | won't open       | resealed from the plaintext           |
/// | plaintext key     | a different key  | refused: the operator must choose     |
/// | junk (torn scrub) | opens            | the tombstone is written              |
/// | anything          | won't open       | refused, unless a plaintext key is there |
///
/// Leftover temporary files are removed first: only a completed rename counts.
pub fn load_sealed_key(plain: &Path, kek: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let name = key_file_name(plain)?;
    let sealed = sealed_key_path(plain);
    remove_if_exists(&sealed_key_tmp_path(plain))?;
    remove_if_exists(&tmp_path(plain))?;

    let opened = if sealed.exists() {
        Some(unseal_key_pem(&fs::read(&sealed)?, kek, name))
    } else {
        None
    };
    match (read_plain_key(plain)?, opened) {
        (PlainKey::Absent, None) => Ok(None),
        (PlainKey::Absent | PlainKey::Junk, Some(Ok(key))) => {
            retire_plaintext(plain)?;
            Ok(Some(key))
        }
        (PlainKey::Tombstone, Some(Ok(key))) => Ok(Some(key)),
        (PlainKey::Tombstone, None) => Err(PersistenceError::Corrupt {
            what: "sealed private key",
            detail: format!(
                "{name} says the key was sealed, but {name}.sealed is missing. Restore the \
                 data volume from a backup, with the master key provider it was taken with."
            ),
        }),
        (PlainKey::Key(pem), Some(Ok(key))) if pem.as_slice() == key.as_slice() => {
            retire_plaintext(plain)?;
            log::warn!("{name}: finished sealing it at rest; the plaintext copy is gone");
            Ok(Some(key))
        }
        (PlainKey::Key(_), Some(Ok(_))) => Err(PersistenceError::Corrupt {
            what: "private key",
            detail: format!(
                "a plaintext {name} and {name}.sealed hold different keys. {name}.sealed is \
                 the original: the plaintext one appeared after it was sealed (an older \
                 Blackbook may have generated it). Move the plaintext {name} aside and start \
                 again. If ca.crt was replaced along with it, put back the original: it is \
                 the ca_pem field of any client profile or bundle issued before."
            ),
        }),
        (PlainKey::Key(pem), opened) => {
            if opened.is_some() {
                log::warn!("{name}.sealed doesn't open; resealing it from the plaintext {name}");
            }
            store_sealed_key(plain, kek, &pem)?;
            log::warn!("{name}: sealed under the master key; the plaintext copy is gone");
            Ok(Some(pem))
        }
        (_, Some(Err(e))) => Err(e),
        (PlainKey::Junk, None) => Err(PersistenceError::Corrupt {
            what: "private key",
            detail: format!("{name} is not a PEM private key, and there's no {name}.sealed"),
        }),
    }
}

/// Write `pem` as the sealed form of `plain`, read it back to prove it opens,
/// and only then retire any plaintext copy for the tombstone.
fn store_sealed_key(plain: &Path, kek: &[u8], pem: &[u8]) -> Result<()> {
    let name = key_file_name(plain)?;
    let sealed = sealed_key_path(plain);
    let blob = seal_key_pem(pem, kek, name)?;
    write_atomic_via(&sealed, &sealed_key_tmp_path(plain), &blob, 0o600)?;
    let back = unseal_key_pem(&fs::read(&sealed)?, kek, name)?;
    if back.as_slice() != pem {
        return Err(PersistenceError::Corrupt {
            what: "sealed private key",
            detail: format!("{name}.sealed didn't read back as written; kept any plaintext copy"),
        });
    }
    retire_plaintext(plain)
}

/// Overwrite whatever is at `plain` with random bytes (flushed to disk), then
/// atomically replace it with [`KEY_TOMBSTONE`]. Interrupted, it leaves junk
/// or the tombstone, never nothing, so an older version can't find the path
/// empty and generate a new key.
fn retire_plaintext(plain: &Path) -> Result<()> {
    match read_plain_key(plain)? {
        PlainKey::Tombstone => return Ok(()),
        PlainKey::Absent => {}
        PlainKey::Key(_) | PlainKey::Junk => scrub_in_place(plain)?,
    }
    write_atomic(plain, KEY_TOMBSTONE, 0o600)
}

/// Overwrite a file's bytes with random data and flush, keeping the file.
fn scrub_in_place(path: &Path) -> io::Result<()> {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let len = fs::metadata(path)?.len() as usize;
    let mut noise = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut noise);
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    f.seek(SeekFrom::Start(0))?;
    f.write_all(&noise)?;
    f.sync_all()
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    PathBuf::from(tmp)
}

/// Check that `cert_pem` is exactly one certificate, for `key_pem`'s public
/// key, and self-signed by it: the CA the clients trust and the key we sign
/// with must be the same pair.
fn check_ca_pair(cert_pem: &str, key_pem: &[u8]) -> Result<()> {
    let fail = |detail: String| PersistenceError::Corrupt {
        what: "CA certificate",
        detail,
    };
    let certs = openssl::x509::X509::stack_from_pem(cert_pem.as_bytes())
        .map_err(|e| fail(format!("ca.crt doesn't parse: {e}")))?;
    let [cert] = certs.as_slice() else {
        return Err(fail(format!(
            "ca.crt must hold exactly one certificate, and holds {}",
            certs.len()
        )));
    };
    let key = openssl::pkey::PKey::private_key_from_pem(key_pem)
        .map_err(|e| fail(format!("the CA key doesn't parse: {e}")))?;
    let matches = cert.public_key().is_ok_and(|p| p.public_eq(&key));
    if !matches || !cert.verify(&key).unwrap_or(false) {
        return Err(fail(
            "ca.crt is not the certificate of the sealed CA key: it was replaced. Put back \
             the original, from the ca_pem field of any client profile or bundle."
                .into(),
        ));
    }
    Ok(())
}

/// Check that `cert_pem` is a certificate for `key_pem` signed by the CA.
fn check_server_pair(cert_pem: &str, key_pem: &[u8], ca_cert_pem: &str) -> Result<()> {
    let fail = |detail: &str| PersistenceError::Corrupt {
        what: "server certificate",
        detail: format!(
            "{detail}. Remove server.crt, server.key and server.key.sealed to have a new one \
             issued from the CA."
        ),
    };
    let cert = openssl::x509::X509::from_pem(cert_pem.as_bytes())
        .map_err(|_| fail("server.crt doesn't parse"))?;
    let key = openssl::pkey::PKey::private_key_from_pem(key_pem)
        .map_err(|_| fail("the server key doesn't parse"))?;
    if !cert.public_key().is_ok_and(|p| p.public_eq(&key)) {
        return Err(fail(
            "server.crt is not the certificate of the sealed server key",
        ));
    }
    let ca = openssl::x509::X509::from_pem(ca_cert_pem.as_bytes())
        .and_then(|c| c.public_key())
        .map_err(|_| fail("ca.crt doesn't parse"))?;
    if !cert.verify(&ca).unwrap_or(false) {
        return Err(fail("server.crt is not signed by this CA"));
    }
    Ok(())
}

/// Whether the certificate expires within `days` from now.
fn expires_within(cert_pem: &str, days: i64) -> Result<bool> {
    let unreadable = |e: openssl::error::ErrorStack| PersistenceError::Corrupt {
        what: "server certificate",
        detail: format!("its expiry can't be read: {e}"),
    };
    let cert = openssl::x509::X509::from_pem(cert_pem.as_bytes()).map_err(unreadable)?;
    let then = openssl::asn1::Asn1Time::days_from_now(u32::try_from(days).unwrap_or(0))
        .map_err(unreadable)?;
    Ok(cert.not_after() < then)
}

/// Replace `path` atomically and durably with `contents`, through `path.tmp`.
fn write_atomic(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    write_atomic_via(path, &tmp_path(path), contents, mode)
}

/// Write `contents` to a fresh `tmp` (created with `mode` on Unix), fsync it,
/// rename it over `path`, then fsync the directory so the rename survives a
/// crash too.
fn write_atomic_via(path: &Path, tmp: &Path, contents: &[u8], mode: u32) -> Result<()> {
    use std::io::Write as _;
    remove_if_exists(tmp)?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    {
        let mut f = opts.open(tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    fs::rename(tmp, path)?;
    sync_parent(path);
    Ok(())
}

/// fsync `path`'s directory, so a rename into it survives a crash. Best
/// effort: Windows can't open a directory as a file.
fn sync_parent(path: &Path) {
    if let Some(dir) = path.parent() {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// [`crate::credstore::secure_delete`] (overwrite, flush, unlink), where a
/// file that's already gone counts as done.
fn secure_delete_if_exists(path: &Path) -> io::Result<()> {
    match crate::credstore::secure_delete(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

// ---------------------------------------------------------------------------
// First-run admin bundle: deleted once the admin has picked it up
// ---------------------------------------------------------------------------

/// The first-run admin files, the bundle and the token first: an interrupted
/// delete leaves at most a certificate and key, which can't log in without
/// the token (both factors are required).
fn admin_bundle_files(paths: &DataPaths) -> [&Path; 4] {
    [
        paths.admin_bundle.as_path(),
        paths.admin_token.as_path(),
        paths.admin_key.as_path(),
        paths.admin_cert.as_path(),
    ]
}

/// Whether any of the first-run admin files is still on the volume.
pub fn admin_bundle_present(paths: &DataPaths) -> bool {
    admin_bundle_files(paths).iter().any(|p| p.exists())
}

/// Overwrite and remove every first-run admin file still on the volume.
/// Tries them all, and reports the first failure.
pub fn delete_admin_bundle(paths: &DataPaths) -> io::Result<()> {
    let mut first_err = None;
    for path in admin_bundle_files(paths) {
        if let Err(e) = secure_delete_if_exists(path) {
            first_err.get_or_insert(e);
        }
    }
    first_err.map_or(Ok(()), Err)
}

/// The bearer token the first-run files carry: `admin-token`, else the
/// bundle's `token`. `None` once neither is left.
fn admin_bundle_token(paths: &DataPaths) -> Option<Zeroizing<String>> {
    if let Ok(t) = fs::read_to_string(&paths.admin_token) {
        let t = Zeroizing::new(t);
        if !t.trim().is_empty() {
            return Some(Zeroizing::new(t.trim().to_string()));
        }
    }
    let raw = Zeroizing::new(fs::read(&paths.admin_bundle).ok()?);
    let json: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let token = json.get("token")?.as_str()?;
    Some(Zeroizing::new(token.to_string()))
}

/// What the database says about the client the first-run files belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleOwner {
    /// No token left in the files: only the tail of an interrupted delete.
    Unknown,
    /// No client holds that token now: rotated since, or another database.
    Gone,
    /// The client is revoked or expired.
    Inactive,
    /// Active, and hasn't authenticated yet: the bundle awaits its pickup.
    Unclaimed(String),
    /// Active, and has authenticated: the bundle was picked up.
    Claimed,
}

/// What to do with first-run admin files found at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleAction {
    /// There are none.
    Nothing,
    /// Keep them until this client (the bootstrap admin) first authenticates.
    Keep(String),
    /// Delete them: picked up already, or they can no longer log in anyway.
    Delete,
}

/// The startup decision. Only an active admin that has never authenticated
/// keeps its bundle; in every other case nobody needs the files any more, so
/// they go.
pub fn admin_bundle_action(present: bool, owner: BundleOwner) -> BundleAction {
    if !present {
        return BundleAction::Nothing;
    }
    match owner {
        BundleOwner::Unclaimed(client_id) => BundleAction::Keep(client_id),
        BundleOwner::Unknown | BundleOwner::Gone | BundleOwner::Inactive | BundleOwner::Claimed => {
            BundleAction::Delete
        }
    }
}

/// The bootstrap admin whose bundle is still on the volume. Set at startup by
/// [`reconcile_admin_bundle`]; `PICKUP_ARMED` lets every other request skip
/// the lock.
static PICKUP_CLIENT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static PICKUP_ARMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn arm_pickup(client_id: Option<String>) {
    let armed = client_id.is_some();
    *PICKUP_CLIENT.lock().unwrap_or_else(|e| e.into_inner()) = client_id;
    PICKUP_ARMED.store(armed, std::sync::atomic::Ordering::Release);
}

/// Run at every server start, after the bootstrap: delete first-run admin
/// files the admin has already picked up (including after a crash between
/// that first login and the delete), or that can no longer log in; otherwise
/// arm [`claim_admin_bundle`] for the admin's first request. The signal is
/// `blackbook_clients.bundle_claimed_at`, set before the files are deleted
/// and before that first request is served, on the row the bundle's own
/// token identifies. It lives in the database, not on the volume, so a
/// restore of an older volume copy still sees it.
pub async fn reconcile_admin_bundle(db: &sqlx::PgPool, paths: &DataPaths) -> Result<BundleAction> {
    let present = admin_bundle_present(paths);
    let token = if present {
        admin_bundle_token(paths)
    } else {
        None
    };
    let owner = match token {
        None => BundleOwner::Unknown,
        Some(token) => {
            type Row = (
                String,
                Option<chrono::NaiveDateTime>,
                Option<chrono::NaiveDateTime>,
                Option<chrono::NaiveDateTime>,
            );
            let row: Option<Row> = sqlx::query_as(
                "SELECT id, revoked_at, expires_at, bundle_claimed_at FROM blackbook_clients
                 WHERE token_hash = $1",
            )
            .bind(crate::auth::hash_token(&token))
            .fetch_optional(db)
            .await
            .map_err(|e| {
                io::Error::other(format!(
                    "looking up the first-run admin bundle's owner: {e}"
                ))
            })?;
            let now = chrono::Utc::now().naive_utc();
            match row {
                None => BundleOwner::Gone,
                Some((_, revoked, expires, _))
                    if revoked.is_some() || expires.is_some_and(|e| e <= now) =>
                {
                    BundleOwner::Inactive
                }
                Some((_, _, _, Some(_))) => BundleOwner::Claimed,
                Some((id, _, _, None)) => BundleOwner::Unclaimed(id),
            }
        }
    };
    // A volume upgraded from 0.4.1, where bundle_claimed_at didn't exist: a
    // bootstrap admin used for months reads as unclaimed. Every audit row
    // names the authenticated caller, and the bootstrap writes none (a
    // re-bootstrapped admin also gets a new id), so any row by this client
    // proves it has logged in before. No row (or archived rows) keeps the
    // bundle until the admin's next request, as before.
    let unclaimed = match &owner {
        BundleOwner::Unclaimed(id) => Some(id.clone()),
        _ => None,
    };
    let owner = match unclaimed {
        Some(id) if admin_seen_in_audit(db, &id).await => {
            let _ = sqlx::query(
                "UPDATE blackbook_clients SET bundle_claimed_at = $2
                 WHERE id = $1 AND bundle_claimed_at IS NULL",
            )
            .bind(&id)
            .bind(chrono::Utc::now().naive_utc())
            .execute(db)
            .await;
            log::warn!(
                "the bootstrap admin has logged in before (it is in the audit log), but its first-run bundle is still on the volume: deleting it"
            );
            BundleOwner::Claimed
        }
        _ => owner,
    };
    let action = admin_bundle_action(present, owner);
    match &action {
        BundleAction::Keep(id) => arm_pickup(Some(id.clone())),
        BundleAction::Nothing => arm_pickup(None),
        BundleAction::Delete => {
            arm_pickup(None);
            // Fail closed: leaving a picked-up admin credential on the
            // volume is what this exists to prevent.
            delete_admin_bundle(paths).map_err(|e| {
                io::Error::other(format!(
                    "could not delete the first-run admin bundle, which is no longer needed \
                     ({e}); remove admin-bundle.json, admin-token, admin-key.pem and \
                     admin-cert.pem from {} by hand",
                    paths.dir.display()
                ))
            })?;
        }
    }
    Ok(action)
}

/// Whether `client_id` has any row in the audit log. A query error counts as
/// no, which only keeps the bundle until the admin's next request.
async fn admin_seen_in_audit(db: &sqlx::PgPool, client_id: &str) -> bool {
    let seen: std::result::Result<(bool,), _> =
        sqlx::query_as("SELECT EXISTS(SELECT 1 FROM blackbook_audit WHERE client_id = $1)")
            .bind(client_id)
            .fetch_one(db)
            .await;
    match seen {
        Ok((seen,)) => seen,
        Err(e) => {
            log::warn!("could not check the audit log for the bootstrap admin: {e}");
            false
        }
    }
}

/// Called for every authenticated request but whoami, which `bbk login` makes
/// before it has saved the bundle. On the bootstrap admin's first one while
/// its bundle is still on the volume: record the pickup, then
/// delete the files. Both happen before the request is served, so a crash in
/// between still ends with the files gone at the next start. A failure is
/// logged, never turned against the request, and the next request retries.
pub async fn claim_admin_bundle(db: &sqlx::PgPool, data_dir: &Path, client_id: &str) {
    use std::sync::atomic::Ordering;
    if !PICKUP_ARMED.load(Ordering::Acquire) {
        return;
    }
    {
        // Take the claim, so concurrent first requests don't all run it.
        let mut pending = PICKUP_CLIENT.lock().unwrap_or_else(|e| e.into_inner());
        if pending.as_deref() != Some(client_id) {
            return;
        }
        *pending = None;
        PICKUP_ARMED.store(false, Ordering::Release);
    }
    if let Err(e) = sqlx::query(
        "UPDATE blackbook_clients SET bundle_claimed_at = $2
         WHERE id = $1 AND bundle_claimed_at IS NULL",
    )
    .bind(client_id)
    .bind(chrono::Utc::now().naive_utc())
    .execute(db)
    .await
    {
        log::error!("could not record the first-run admin bundle's pickup: {e}");
    }
    let paths = DataPaths::under(data_dir);
    let deleted = tokio::task::spawn_blocking(move || delete_admin_bundle(&paths))
        .await
        .map_err(io::Error::other)
        .and_then(|r| r);
    match deleted {
        Ok(()) => log::warn!(
            "the admin has logged in: deleted the first-run admin bundle (admin-bundle.json, \
             admin-token, admin-key.pem, admin-cert.pem) from {}",
            data_dir.display()
        ),
        Err(e) => {
            log::error!(
                "could not delete the first-run admin bundle from {}: {e}; retrying at the \
                 admin's next request and at the next start",
                data_dir.display()
            );
            arm_pickup(Some(client_id.to_string()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bbk-persist-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn keyfile_in(dir: &Path) -> PathBuf {
        let kf = dir.join("keyfile.bin");
        fs::write(&kf, b"super-random-keyfile-bytes-0123456789abcdef").unwrap();
        kf
    }

    #[test]
    fn keyfile_provider_roundtrips_and_writes_no_raw_dek() {
        let dir = unique_dir("kf");
        let paths = DataPaths::under(&dir);
        let provider = DekProvider::Keyfile(keyfile_in(&dir));

        // First boot: mint DEK + master key.
        let dek1 = resolve_dek(&paths, &provider).unwrap();
        let (_k, new) = load_or_init_master(&paths, &dek1).unwrap();
        assert!(new);
        // The plaintext DEK is never on disk — only wrapped metadata.
        assert!(!paths.dek.exists(), "raw dek file must not be written");
        assert!(paths.dek_meta.exists());
        let meta_bytes = fs::read(&paths.dek_meta).unwrap();
        assert!(
            !meta_bytes.windows(DEK_LEN).any(|w| w == dek1.as_slice()),
            "plaintext DEK must not appear anywhere in dek.meta"
        );

        // Second boot: same keyfile reconstructs the same DEK and opens master.
        let dek2 = resolve_dek(&paths, &provider).unwrap();
        assert_eq!(dek1.as_slice(), dek2.as_slice());
        let (_k2, new2) = load_or_init_master(&paths, &dek2).unwrap();
        assert!(!new2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_keyfile_cannot_unwrap() {
        let dir = unique_dir("kf-wrong");
        let paths = DataPaths::under(&dir);
        let dek = resolve_dek(&paths, &DekProvider::Keyfile(keyfile_in(&dir))).unwrap();
        let _ = load_or_init_master(&paths, &dek).unwrap();
        let other = dir.join("other.bin");
        fs::write(&other, b"a-totally-different-keyfile").unwrap();
        assert!(matches!(
            resolve_dek(&paths, &DekProvider::Keyfile(other)),
            Err(PersistenceError::Keyfile { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn provider_mismatch_is_rejected() {
        let dir = unique_dir("mismatch");
        let paths = DataPaths::under(&dir);
        let _ = resolve_dek(&paths, &DekProvider::Keyfile(keyfile_in(&dir))).unwrap();
        // Initialized as keyfile → opening with a passphrase provider must error
        // (checked before any KDF work, so this is fast).
        let p = DekProvider::Passphrase(Zeroizing::new("a-sixteen-char-pp!".to_string()));
        assert!(matches!(
            resolve_dek(&paths, &p),
            Err(PersistenceError::ProviderMismatch { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_raw_dek_is_migrated_and_erased() {
        let dir = unique_dir("legacy");
        let paths = DataPaths::under(&dir);
        fs::create_dir_all(&paths.contents_dir).unwrap();
        // Simulate a legacy auto-mode volume: raw DEK + mode 0 + master sealed under it.
        let mut raw = [0u8; DEK_LEN];
        rand::thread_rng().fill_bytes(&mut raw);
        fs::write(&paths.dek, raw).unwrap();
        fs::write(&paths.mode, [MODE_AUTO]).unwrap();
        let (orig_key, _) = load_or_init_master(&paths, &raw).unwrap();
        let orig_id = orig_key.id.to_hex();

        // Boot with a keyfile provider → migrate.
        let dek = resolve_dek(&paths, &DekProvider::Keyfile(keyfile_in(&dir))).unwrap();
        assert!(
            !paths.dek.exists(),
            "raw dek must be removed after migration"
        );
        assert!(!paths.mode.exists());
        assert!(paths.dek_meta.exists());
        // Master key still decrypts under the new DEK and is the SAME key.
        let (key2, new) = load_or_init_master(&paths, &dek).unwrap();
        assert!(!new);
        assert_eq!(
            key2.id.to_hex(),
            orig_id,
            "migration must preserve the master key"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_changes_wrapping_but_preserves_master_key() {
        let dir = unique_dir("rekey");
        let paths = DataPaths::under(&dir);
        let provider = DekProvider::Keyfile(keyfile_in(&dir));

        let dek1 = resolve_dek(&paths, &provider).unwrap();
        let (orig, _) = load_or_init_master(&paths, &dek1).unwrap();
        let orig_id = orig.id.to_hex();
        let wrapped_before = fs::read(&paths.dek_meta).unwrap();
        let master_before = fs::read(&paths.master_key).unwrap();

        rekey_master_dek(&paths, &provider, None).unwrap();

        // The on-disk wrapping changed (fresh DEK ⇒ new wrapped_dek + new master ct)...
        assert_ne!(
            wrapped_before,
            fs::read(&paths.dek_meta).unwrap(),
            "dek.meta must change"
        );
        assert_ne!(
            master_before,
            fs::read(&paths.master_key).unwrap(),
            "master.bbkey must re-encrypt"
        );
        // ...but the master key itself is intact and still loads under the new DEK.
        let dek2 = resolve_dek(&paths, &provider).unwrap();
        let (after, _) = load_or_init_master(&paths, &dek2).unwrap();
        assert_eq!(
            after.id.to_hex(),
            orig_id,
            "the master key must be unchanged"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn passphrase_provider_roundtrips() {
        let dir = unique_dir("pp");
        let paths = DataPaths::under(&dir);
        let pp =
            || DekProvider::Passphrase(Zeroizing::new("correct-horse-battery-staple".to_string()));
        let dek1 = resolve_dek(&paths, &pp()).unwrap();
        assert!(!paths.dek.exists());
        assert!(paths.dek_meta.exists());
        let dek2 = resolve_dek(&paths, &pp()).unwrap();
        assert_eq!(
            dek1.as_slice(),
            dek2.as_slice(),
            "same passphrase must derive the same DEK"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // -- TLS private keys sealed at rest ------------------------------------

    fn test_kek() -> [u8; 32] {
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        k
    }

    /// A fresh private key in PEM, as the CA and server keys are written.
    fn key_pem() -> Vec<u8> {
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .serialize_pem()
            .into_bytes()
    }

    #[test]
    fn sealed_key_round_trips_and_hides_the_pem() {
        let kek = test_kek();
        let pem = key_pem();
        let sealed = seal_key_pem(&pem, &kek, "ca.key").unwrap();
        assert!(sealed.starts_with(SEALED_KEY_MAGIC));
        assert!(
            !sealed.windows(16).any(|w| pem.windows(16).any(|p| p == w)),
            "no run of the PEM may appear in the sealed bytes"
        );
        let opened = unseal_key_pem(&sealed, &kek, "ca.key").unwrap();
        assert_eq!(opened.as_slice(), pem.as_slice());
    }

    #[test]
    fn sealed_key_fails_under_another_name_key_or_any_change() {
        let kek = test_kek();
        let sealed = seal_key_pem(&key_pem(), &kek, "ca.key").unwrap();
        // The AAD names the file: a sealed ca.key won't pass as server.key.
        assert!(unseal_key_pem(&sealed, &kek, "server.key").is_err());
        assert!(unseal_key_pem(&sealed, &test_kek(), "ca.key").is_err());
        let mut flipped = sealed.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(unseal_key_pem(&flipped, &kek, "ca.key").is_err());
        // No header: not a sealed key at all, whatever follows.
        assert!(unseal_key_pem(&sealed[SEALED_KEY_MAGIC.len()..], &kek, "ca.key").is_err());
    }

    /// A data dir with a key file path in it, plus that path's sealed and
    /// temporary forms.
    fn key_paths(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let dir = unique_dir(tag);
        let plain = dir.join("ca.key");
        let (sealed, tmp) = (sealed_key_path(&plain), sealed_key_tmp_path(&plain));
        (dir, plain, sealed, tmp)
    }

    #[test]
    fn migration_plaintext_only_is_sealed_and_the_plaintext_deleted() {
        let (dir, plain, sealed, _) = key_paths("mig-plain");
        let kek = test_kek();
        let pem = key_pem();
        fs::write(&plain, &pem).unwrap();
        let got = load_sealed_key(&plain, &kek).unwrap().unwrap();
        assert_eq!(got.as_slice(), pem.as_slice());
        assert_eq!(
            fs::read(&plain).unwrap(),
            KEY_TOMBSTONE,
            "only the tombstone is left"
        );
        let on_disk = unseal_key_pem(&fs::read(&sealed).unwrap(), &kek, "ca.key").unwrap();
        assert_eq!(on_disk.as_slice(), pem.as_slice());
        // The next boot reads the sealed key and changes nothing.
        let before = fs::read(&sealed).unwrap();
        let again = load_sealed_key(&plain, &kek).unwrap().unwrap();
        assert_eq!(again.as_slice(), pem.as_slice());
        assert_eq!(before, fs::read(&sealed).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_neither_form_means_generate() {
        let (dir, plain, sealed, tmp) = key_paths("mig-none");
        fs::write(&tmp, b"half a write").unwrap();
        assert!(load_sealed_key(&plain, &test_kek()).unwrap().is_none());
        assert!(!tmp.exists() && !sealed.exists() && !plain.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_both_same_key_deletes_the_plaintext() {
        // A crash after the seal was verified, before the plaintext went.
        let (dir, plain, sealed, _) = key_paths("mig-both");
        let kek = test_kek();
        let pem = key_pem();
        fs::write(&plain, &pem).unwrap();
        fs::write(&sealed, seal_key_pem(&pem, &kek, "ca.key").unwrap()).unwrap();
        let got = load_sealed_key(&plain, &kek).unwrap().unwrap();
        assert_eq!(got.as_slice(), pem.as_slice());
        assert!(is_tombstone(&plain) && sealed.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_both_with_a_torn_secure_delete_finishes_it() {
        // A crash while the plaintext was being overwritten with random bytes.
        let (dir, plain, sealed, _) = key_paths("mig-torn");
        let kek = test_kek();
        let pem = key_pem();
        let mut torn = pem.clone();
        torn[..40].copy_from_slice(&[0x5a; 40]);
        fs::write(&plain, &torn).unwrap();
        fs::write(&sealed, seal_key_pem(&pem, &kek, "ca.key").unwrap()).unwrap();
        let got = load_sealed_key(&plain, &kek).unwrap().unwrap();
        assert_eq!(got.as_slice(), pem.as_slice());
        assert!(is_tombstone(&plain));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_both_with_different_keys_is_refused_and_touches_nothing() {
        let (dir, plain, sealed, _) = key_paths("mig-differ");
        let kek = test_kek();
        let (a, b) = (key_pem(), key_pem());
        fs::write(&plain, &a).unwrap();
        let sealed_b = seal_key_pem(&b, &kek, "ca.key").unwrap();
        fs::write(&sealed, &sealed_b).unwrap();
        assert!(load_sealed_key(&plain, &kek).is_err());
        assert_eq!(fs::read(&plain).unwrap(), a);
        assert_eq!(fs::read(&sealed).unwrap(), sealed_b);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_reseals_when_the_sealed_copy_wont_open_beside_a_plaintext_key() {
        let (dir, plain, sealed, _) = key_paths("mig-reseal");
        let kek = test_kek();
        let pem = key_pem();
        fs::write(&plain, &pem).unwrap();
        fs::write(&sealed, b"BBKSEAL1 not really").unwrap();
        let got = load_sealed_key(&plain, &kek).unwrap().unwrap();
        assert_eq!(got.as_slice(), pem.as_slice());
        assert!(is_tombstone(&plain));
        let on_disk = unseal_key_pem(&fs::read(&sealed).unwrap(), &kek, "ca.key").unwrap();
        assert_eq!(on_disk.as_slice(), pem.as_slice());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_fails_closed_without_a_usable_key() {
        let (dir, plain, sealed, _) = key_paths("mig-closed");
        let kek = test_kek();
        // A sealed key under another master key, alone: an error, never None
        // (which would make the caller generate a new CA).
        let foreign = seal_key_pem(&key_pem(), &test_kek(), "ca.key").unwrap();
        fs::write(&sealed, &foreign).unwrap();
        assert!(load_sealed_key(&plain, &kek).is_err());
        assert_eq!(fs::read(&sealed).unwrap(), foreign, "left as it was");
        // The same beside a plaintext that isn't a key.
        fs::write(&plain, b"not a key").unwrap();
        assert!(load_sealed_key(&plain, &kek).is_err());
        assert!(plain.exists());
        // A plaintext that isn't a key, alone.
        fs::remove_file(&sealed).unwrap();
        assert!(load_sealed_key(&plain, &kek).is_err());
        assert!(plain.exists() && !sealed.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_removes_tmp_leftovers() {
        let kek = test_kek();
        let pem = key_pem();
        // Beside a plaintext key: a crash before the rename. Migrate anew.
        let (dir, plain, sealed, tmp) = key_paths("mig-tmp-plain");
        fs::write(&plain, &pem).unwrap();
        fs::write(&tmp, &seal_key_pem(&pem, &kek, "ca.key").unwrap()[..20]).unwrap();
        let got = load_sealed_key(&plain, &kek).unwrap().unwrap();
        assert_eq!(got.as_slice(), pem.as_slice());
        assert!(!tmp.exists() && is_tombstone(&plain) && sealed.exists());
        let _ = fs::remove_dir_all(&dir);
        // Beside a sealed key: a crash while resealing. The sealed key stands.
        let (dir, plain, sealed, tmp) = key_paths("mig-tmp-sealed");
        fs::write(&sealed, seal_key_pem(&pem, &kek, "ca.key").unwrap()).unwrap();
        fs::write(&tmp, b"garbage").unwrap();
        let got = load_sealed_key(&plain, &kek).unwrap().unwrap();
        assert_eq!(got.as_slice(), pem.as_slice());
        assert!(!tmp.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ca_and_server_cert_rest_sealed_and_reload() {
        let dir = unique_dir("tls-sealed");
        let paths = DataPaths::under(&dir);
        let kek = test_kek();
        let sans = vec!["localhost".to_string()];

        let (ca, new) = load_or_init_ca(&paths, &kek).unwrap();
        assert!(new);
        let (_, key1, issued) = load_or_init_server_cert(&paths, &ca, &sans, &kek).unwrap();
        assert!(issued);
        for plain in [&paths.ca_key, &paths.server_key] {
            assert!(
                is_tombstone(plain),
                "{} must be the tombstone",
                plain.display()
            );
            assert!(sealed_key_path(plain).exists());
        }
        // The key in memory is the one the certificate was issued for.
        let cert = openssl::x509::X509::from_pem(&fs::read(&paths.server_cert).unwrap()).unwrap();
        let pkey = openssl::pkey::PKey::private_key_from_pem(&key1).unwrap();
        assert!(cert.public_key().unwrap().public_eq(&pkey));

        // Next boot: the same CA and server key, nothing regenerated.
        let ca_crt = fs::read(&paths.ca_cert).unwrap();
        let (ca2, new2) = load_or_init_ca(&paths, &kek).unwrap();
        assert!(!new2);
        assert_eq!(ca2.key_pem, ca.key_pem);
        assert_eq!(fs::read(&paths.ca_cert).unwrap(), ca_crt);
        let (_, key2, issued2) = load_or_init_server_cert(&paths, &ca2, &sans, &kek).unwrap();
        assert!(!issued2);
        assert_eq!(key1.as_slice(), key2.as_slice());

        // Under another master key the CA doesn't load, and isn't replaced.
        assert!(load_or_init_ca(&paths, &test_kek()).is_err());
        assert_eq!(fs::read(&paths.ca_cert).unwrap(), ca_crt);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_plaintext_ca_and_server_keys_are_migrated() {
        let dir = unique_dir("tls-legacy");
        let paths = DataPaths::under(&dir);
        let kek = test_kek();
        let sans = vec!["localhost".to_string()];
        // The layout older versions wrote.
        let ca = Ca::generate().unwrap();
        fs::write(&paths.ca_key, &ca.key_pem).unwrap();
        fs::write(&paths.ca_cert, &ca.cert_pem).unwrap();
        let server = tls::issue_server_cert(&ca, &sans).unwrap();
        fs::write(&paths.server_key, &server.key_pem).unwrap();
        fs::write(&paths.server_cert, &server.cert_pem).unwrap();

        let (loaded, new) = load_or_init_ca(&paths, &kek).unwrap();
        assert!(!new, "the existing CA is kept, not regenerated");
        assert_eq!(loaded.key_pem, ca.key_pem);
        let (_, key, issued) = load_or_init_server_cert(&paths, &loaded, &sans, &kek).unwrap();
        assert!(!issued);
        assert_eq!(key.as_slice(), server.key_pem.as_bytes());
        assert!(is_tombstone(&paths.ca_key) && is_tombstone(&paths.server_key));
        assert_eq!(fs::read_to_string(&paths.ca_cert).unwrap(), ca.cert_pem);
        assert_eq!(
            fs::read_to_string(&paths.server_cert).unwrap(),
            server.cert_pem
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A volume with a master key under the keyfile `keyfile_in` makes, and the
    /// key's id.
    fn keyed_volume(tag: &str) -> (PathBuf, DataPaths, DekProvider, String) {
        let dir = unique_dir(tag);
        let paths = DataPaths::under(&dir);
        let provider = DekProvider::Keyfile(keyfile_in(&dir));
        let id = open_volume(&paths, &provider).unwrap();
        (dir, paths, provider, id)
    }

    /// Open a volume as the server does, and return its master key's id.
    fn open_volume(paths: &DataPaths, provider: &DekProvider) -> Result<String> {
        let dek = resolve_dek(paths, provider)?;
        let (keys, _) = load_or_init_master(paths, &dek)?;
        Ok(keys.id.to_hex())
    }

    #[test]
    fn rekey_changes_the_keyfile_or_to_a_passphrase() {
        let (dir, paths, old, id) = keyed_volume("rekey-new");
        let new_file = dir.join("new.keyfile");
        fs::write(&new_file, b"another keyfile, fresh from openssl rand").unwrap();
        let new = DekProvider::Keyfile(new_file);
        rekey_master_dek(&paths, &old, Some(&new)).unwrap();
        assert_eq!(open_volume(&paths, &new).unwrap(), id);
        assert!(
            matches!(
                open_volume(&paths, &old),
                Err(PersistenceError::Keyfile { .. })
            ),
            "the old keyfile opens it no more"
        );

        let pass_file = dir.join("pass");
        fs::write(&pass_file, "correct horse battery staple\n").unwrap();
        let pass = DekProvider::from_passphrase_file(&pass_file).unwrap();
        rekey_master_dek(&paths, &new, Some(&pass)).unwrap();
        assert_eq!(open_volume(&paths, &pass).unwrap(), id);
        assert!(open_volume(&paths, &new).is_err());

        // To the one it has: refused, so nobody takes it for a change.
        let before = fs::read(&paths.master_key).unwrap();
        assert!(rekey_master_dek(&paths, &pass, Some(&pass)).is_err());
        // From one that isn't the current one: refused, and nothing changes.
        assert!(rekey_master_dek(&paths, &old, Some(&new)).is_err());
        assert_eq!(fs::read(&paths.master_key).unwrap(), before);
        fs::write(&pass_file, "short").unwrap();
        assert!(DekProvider::from_passphrase_file(&pass_file).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Stopped anywhere, it leaves a volume that opens: with the old keyfile
    /// before the marker, with the new one after it.
    #[test]
    fn an_interrupted_rekey_never_loses_the_master_key() {
        for step in 0..5 {
            let (dir, paths, old, id) = keyed_volume("rekey-crash");
            let new_file = dir.join("new.keyfile");
            fs::write(&new_file, b"another keyfile, fresh from openssl rand").unwrap();
            let new = DekProvider::Keyfile(new_file);
            // What a finished one would have put there, staged by hand.
            let was = (
                fs::read(&paths.master_key).unwrap(),
                fs::read(&paths.dek_meta).unwrap(),
            );
            rekey_master_dek(&paths, &old, Some(&new)).unwrap();
            let staged = (
                fs::read(&paths.master_key).unwrap(),
                fs::read(&paths.dek_meta).unwrap(),
            );
            fs::write(&paths.master_key, &was.0).unwrap();
            fs::write(&paths.dek_meta, &was.1).unwrap();
            fs::write(next_path(&paths.master_key), &staged.0).unwrap();
            if step > 0 {
                fs::write(next_path(&paths.dek_meta), &staged.1).unwrap();
            }
            if step > 1 {
                fs::write(rewrap_marker(&paths), b"").unwrap();
            }
            if step > 2 {
                fs::rename(next_path(&paths.master_key), &paths.master_key).unwrap();
            }
            if step > 3 {
                fs::rename(next_path(&paths.dek_meta), &paths.dek_meta).unwrap();
            }
            let now = if step > 1 { &new } else { &old };
            assert_eq!(open_volume(&paths, now).unwrap(), id, "step {step}");
            assert!(!rewrap_marker(&paths).exists());
            assert!(!next_path(&paths.master_key).exists());
            assert!(!next_path(&paths.dek_meta).exists());
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// A migration from a raw DEK that was stopped before its last step.
    #[test]
    fn a_raw_dek_left_by_an_interrupted_migration_is_erased() {
        let (dir, paths, provider, id) = keyed_volume("raw-left");
        fs::write(&paths.dek, [7u8; DEK_LEN]).unwrap();
        fs::write(&paths.mode, [MODE_AUTO]).unwrap();
        assert_eq!(open_volume(&paths, &provider).unwrap(), id);
        assert!(!paths.dek.exists() && !paths.mode.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The files of a volume that has a CA and a server certificate.
    fn pki_volume(tag: &str, kek: &[u8]) -> (PathBuf, DataPaths, Ca, String) {
        let dir = unique_dir(tag);
        let paths = DataPaths::under(&dir);
        let (ca, _) = load_or_init_ca(&paths, kek).unwrap();
        let sans = ["localhost".to_string()];
        let (cert, _, _) = load_or_init_server_cert(&paths, &ca, &sans, kek).unwrap();
        (dir, paths, ca, cert)
    }

    #[test]
    fn a_replaced_ca_loads_and_the_server_gets_a_certificate_from_it() {
        let kek = test_kek();
        let (dir, paths, old, old_cert) = pki_volume("ca-replace", &kek);
        let new = replace_ca(&paths, &kek).unwrap();
        assert_ne!(new.cert_pem, old.cert_pem);
        let (loaded, generated) = load_or_init_ca(&paths, &kek).unwrap();
        assert!(!generated);
        assert_eq!(
            (&loaded.cert_pem, &loaded.key_pem),
            (&new.cert_pem, &new.key_pem)
        );
        let sans = ["localhost".to_string()];
        let (cert, _, issued) = load_or_init_server_cert(&paths, &loaded, &sans, &kek).unwrap();
        assert!(issued && cert != old_cert);
        assert!(is_tombstone(&paths.ca_key) && is_tombstone(&paths.server_key));
        let left: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("next") || n.contains("replacing") || n.contains("tmp"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_interrupted_ca_replacement_is_undone_or_finished() {
        let kek = test_kek();
        let sans = ["localhost".to_string()];
        // Before the marker: the old CA is still the one, and the new files go.
        let (dir, paths, old, old_cert) = pki_volume("ca-before", &kek);
        let sealed = sealed_key_path(&paths.ca_key);
        fs::write(next_path(&sealed), b"half").unwrap();
        fs::write(next_path(&paths.ca_cert), b"half").unwrap();
        let (ca, _) = load_or_init_ca(&paths, &kek).unwrap();
        assert_eq!(ca.cert_pem, old.cert_pem);
        assert!(!next_path(&sealed).exists() && !next_path(&paths.ca_cert).exists());
        let (cert, _, issued) = load_or_init_server_cert(&paths, &ca, &sans, &kek).unwrap();
        assert!(!issued && cert == old_cert);
        let _ = fs::remove_dir_all(&dir);

        // After it, stopped at each later step: the next start has the new CA.
        for step in 0..4 {
            let (dir, paths, _, _) = pki_volume("ca-after", &kek);
            let sealed = sealed_key_path(&paths.ca_key);
            let new = Ca::generate().unwrap();
            let blob = seal_key_pem(new.key_pem.as_bytes(), &kek, "ca.key").unwrap();
            fs::write(next_path(&sealed), blob).unwrap();
            fs::write(next_path(&paths.ca_cert), &new.cert_pem).unwrap();
            fs::write(ca_replacing_marker(&paths), b"").unwrap();
            if step > 0 {
                fs::rename(next_path(&sealed), &sealed).unwrap();
            }
            if step > 1 {
                fs::rename(next_path(&paths.ca_cert), &paths.ca_cert).unwrap();
            }
            if step > 2 {
                fs::remove_file(&paths.server_cert).unwrap();
            }
            let (ca, generated) = load_or_init_ca(&paths, &kek).unwrap();
            assert!(!generated, "step {step}");
            assert_eq!(ca.cert_pem, new.cert_pem, "step {step}");
            assert!(!ca_replacing_marker(&paths).exists());
            let (_, _, issued) = load_or_init_server_cert(&paths, &ca, &sans, &kek).unwrap();
            assert!(issued, "step {step}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// On a volume from 0.4.1 whose keys were never sealed, the old CA's
    /// plaintext key goes as well.
    #[test]
    fn replacing_a_ca_whose_key_is_in_plaintext_retires_it() {
        let kek = test_kek();
        let dir = unique_dir("ca-plain");
        let paths = DataPaths::under(&dir);
        let old = Ca::generate().unwrap();
        fs::write(&paths.ca_cert, &old.cert_pem).unwrap();
        fs::write(&paths.ca_key, &old.key_pem).unwrap();
        let new = replace_ca(&paths, &kek).unwrap();
        assert!(is_tombstone(&paths.ca_key));
        let (ca, _) = load_or_init_ca(&paths, &kek).unwrap();
        assert_eq!(ca.cert_pem, new.cert_pem);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_server_certificate_past_half_its_life_is_renewed() {
        let ca = Ca::generate().unwrap();
        let cert = |days| tls::issue_client_cert(&ca, "x", days).unwrap().cert_pem;
        assert!(!expires_within(&cert(365), tls::SERVER_RENEW_DAYS).unwrap());
        assert!(expires_within(&cert(181), tls::SERVER_RENEW_DAYS).unwrap());
        assert!(expires_within(&cert(0), tls::SERVER_RENEW_DAYS).unwrap());

        let kek = test_kek();
        let (dir, paths, ca, fresh) = pki_volume("server-renew", &kek);
        let sans = ["localhost".to_string()];
        let load = || load_or_init_server_cert(&paths, &ca, &sans, &kek).unwrap();
        assert_eq!((load().0, load().2), (fresh, false));
        // One with a month left, in its place.
        let old = tls::issue_client_cert(&ca, "localhost", 30).unwrap();
        store_sealed_key(&paths.server_key, &kek, old.key_pem.as_bytes()).unwrap();
        fs::write(&paths.server_cert, &old.cert_pem).unwrap();
        let (renewed, key, issued) = load();
        assert!(issued && renewed != old.cert_pem);
        check_server_pair(&renewed, &key, &ca.cert_pem).unwrap();
        assert!(!load().2, "and once is enough");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_dek_leaves_the_tls_key_seal_kek_alone() {
        let dir = unique_dir("tls-rekey");
        let paths = DataPaths::under(&dir);
        let provider = DekProvider::Keyfile(keyfile_in(&dir));
        let dek = resolve_dek(&paths, &provider).unwrap();
        let (keys, _) = load_or_init_master(&paths, &dek).unwrap();
        let kek = keys.tls_key_seal_kek().unwrap();
        let (ca, _) = load_or_init_ca(&paths, &kek).unwrap();

        rekey_master_dek(&paths, &provider, None).unwrap();

        let dek2 = resolve_dek(&paths, &provider).unwrap();
        let (keys2, _) = load_or_init_master(&paths, &dek2).unwrap();
        let kek2 = keys2.tls_key_seal_kek().unwrap();
        assert_eq!(kek.as_slice(), kek2.as_slice());
        let (ca2, new) = load_or_init_ca(&paths, &kek2).unwrap();
        assert!(!new);
        assert_eq!(ca2.key_pem, ca.key_pem);
        let _ = fs::remove_dir_all(&dir);
    }

    fn is_tombstone(p: &Path) -> bool {
        fs::read(p).is_ok_and(|b| b == KEY_TOMBSTONE)
    }

    #[test]
    fn the_tombstone_is_no_key_to_older_versions() {
        // 0.4.1 loads ca.key with Ca::from_pem and server.key with OpenSSL,
        // and fails on either error rather than generate a new key.
        let ca = Ca::generate().unwrap();
        let tomb = std::str::from_utf8(KEY_TOMBSTONE).unwrap();
        assert!(Ca::from_pem(&ca.cert_pem, tomb).is_err());
        assert!(openssl::pkey::PKey::private_key_from_pem(KEY_TOMBSTONE).is_err());
        assert!(!is_private_key_pem(KEY_TOMBSTONE));
    }

    #[test]
    fn tombstone_states() {
        let kek = test_kek();
        let pem = key_pem();
        // Tombstone beside its sealed key: loaded, both kept as they are.
        let (dir, plain, sealed, _) = key_paths("tomb-ok");
        fs::write(&sealed, seal_key_pem(&pem, &kek, "ca.key").unwrap()).unwrap();
        fs::write(&plain, KEY_TOMBSTONE).unwrap();
        let got = load_sealed_key(&plain, &kek).unwrap().unwrap();
        assert_eq!(got.as_slice(), pem.as_slice());
        assert!(is_tombstone(&plain) && sealed.exists());
        // Sealed key without a tombstone (a crash before it was written): repaired.
        fs::remove_file(&plain).unwrap();
        load_sealed_key(&plain, &kek).unwrap().unwrap();
        assert!(is_tombstone(&plain));
        // Tombstone without its sealed key: refused, never "no key".
        fs::remove_file(&sealed).unwrap();
        assert!(load_sealed_key(&plain, &kek).is_err());
        assert!(is_tombstone(&plain) && !sealed.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_ca_is_generated_only_on_an_empty_volume() {
        let kek = test_kek();
        // ca.crt without a key (the tombstone's sealed key lost): refused, and
        // ca.crt is left alone.
        let dir = unique_dir("ca-nokey");
        let paths = DataPaths::under(&dir);
        load_or_init_ca(&paths, &kek).unwrap();
        let ca_crt = fs::read(&paths.ca_cert).unwrap();
        fs::remove_file(sealed_key_path(&paths.ca_key)).unwrap();
        fs::remove_file(&paths.ca_key).unwrap();
        assert!(load_or_init_ca(&paths, &kek).is_err());
        assert_eq!(fs::read(&paths.ca_cert).unwrap(), ca_crt);
        let _ = fs::remove_dir_all(&dir);
        // A key without ca.crt: refused too.
        let dir = unique_dir("ca-nocrt");
        let paths = DataPaths::under(&dir);
        load_or_init_ca(&paths, &kek).unwrap();
        fs::remove_file(&paths.ca_cert).unwrap();
        assert!(load_or_init_ca(&paths, &kek).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_interrupted_ca_generation_resolves() {
        let kek = test_kek();
        // Staged certificate, key stored: the rename is finished.
        let dir = unique_dir("ca-staged");
        let paths = DataPaths::under(&dir);
        let (ca, _) = load_or_init_ca(&paths, &kek).unwrap();
        fs::rename(&paths.ca_cert, staged_cert_path(&paths.ca_cert)).unwrap();
        let (again, new) = load_or_init_ca(&paths, &kek).unwrap();
        assert!(!new);
        assert_eq!(again.key_pem, ca.key_pem);
        assert_eq!(fs::read_to_string(&paths.ca_cert).unwrap(), ca.cert_pem);
        let _ = fs::remove_dir_all(&dir);
        // Staged certificate, no key yet: generation starts over.
        let dir = unique_dir("ca-staged-nokey");
        let paths = DataPaths::under(&dir);
        fs::write(staged_cert_path(&paths.ca_cert), b"half").unwrap();
        let (_, new) = load_or_init_ca(&paths, &kek).unwrap();
        assert!(new && !staged_cert_path(&paths.ca_cert).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn certificates_must_match_their_keys() {
        let kek = test_kek();
        let sans = vec!["localhost".to_string()];
        let dir = unique_dir("cert-match");
        let paths = DataPaths::under(&dir);
        let (ca, _) = load_or_init_ca(&paths, &kek).unwrap();
        load_or_init_server_cert(&paths, &ca, &sans, &kek).unwrap();
        let (ca_crt, server_crt) = (
            fs::read(&paths.ca_cert).unwrap(),
            fs::read(&paths.server_cert).unwrap(),
        );
        let other = Ca::generate().unwrap();
        // ca.crt swapped for another CA's certificate: refused.
        fs::write(&paths.ca_cert, &other.cert_pem).unwrap();
        assert!(load_or_init_ca(&paths, &kek).is_err());
        // ca.crt with a second certificate appended: refused.
        let mut two = ca_crt.clone();
        two.extend_from_slice(other.cert_pem.as_bytes());
        fs::write(&paths.ca_cert, &two).unwrap();
        assert!(load_or_init_ca(&paths, &kek).is_err());
        fs::write(&paths.ca_cert, &ca_crt).unwrap();
        let (ca, _) = load_or_init_ca(&paths, &kek).unwrap();
        // server.crt for another key: refused, not silently reissued.
        let stranger = tls::issue_server_cert(&ca, &sans).unwrap();
        fs::write(&paths.server_cert, &stranger.cert_pem).unwrap();
        assert!(load_or_init_server_cert(&paths, &ca, &sans, &kek).is_err());
        fs::write(&paths.server_cert, &server_crt).unwrap();
        // The right server certificate, checked against another CA: refused.
        assert!(load_or_init_server_cert(&paths, &other, &sans, &kek).is_err());
        let (cert, _, issued) = load_or_init_server_cert(&paths, &ca, &sans, &kek).unwrap();
        assert!(!issued);
        assert_eq!(cert.as_bytes(), server_crt.as_slice());
        let _ = fs::remove_dir_all(&dir);
    }

    // -- First-run admin bundle ---------------------------------------------

    #[test]
    fn admin_bundle_is_kept_only_for_an_active_unclaimed_admin() {
        use BundleAction::*;
        let id = || "admin-id".to_string();
        assert_eq!(
            admin_bundle_action(true, BundleOwner::Unclaimed(id())),
            Keep(id())
        );
        for owner in [
            BundleOwner::Claimed,
            BundleOwner::Inactive,
            BundleOwner::Gone,
            BundleOwner::Unknown,
        ] {
            assert_eq!(admin_bundle_action(true, owner), Delete);
        }
        assert_eq!(
            admin_bundle_action(false, BundleOwner::Unclaimed(id())),
            Nothing
        );
        assert_eq!(admin_bundle_action(false, BundleOwner::Claimed), Nothing);
    }

    #[test]
    fn admin_bundle_is_written_read_and_deleted_whole() {
        let dir = unique_dir("admin-bundle");
        let paths = DataPaths::under(&dir);
        let ca = Ca::generate().unwrap();
        let cert = tls::issue_client_cert(&ca, "admin", 1).unwrap();
        let token = crate::auth::generate_token();
        write_admin_bundle(&paths, &token, &cert, &ca.cert_pem, "https://x:8443").unwrap();
        assert!(admin_bundle_present(&paths));
        assert_eq!(admin_bundle_token(&paths).unwrap().as_str(), token);
        // Without admin-token, the bundle still names the token.
        fs::remove_file(&paths.admin_token).unwrap();
        assert_eq!(admin_bundle_token(&paths).unwrap().as_str(), token);

        delete_admin_bundle(&paths).unwrap();
        assert!(!admin_bundle_present(&paths));
        for p in admin_bundle_files(&paths) {
            assert!(!p.exists(), "{} must be gone", p.display());
        }
        assert!(admin_bundle_token(&paths).is_none());
        // Deleting again, with nothing left, is not an error.
        delete_admin_bundle(&paths).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
