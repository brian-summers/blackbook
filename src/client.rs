//! Blackbook HTTP client and on-disk session.
//!
//! Credentials live in named **profiles** so one machine can hold several
//! identities. Each profile is a JSON file at `~/.bbk/profiles/<name>.json`
//! holding:
//! - `server` URL
//! - `token` — bearer token (required: the server demands cert *and* token)
//! - `cert_pem` / `key_pem` — client cert + private key (PEM) for mTLS
//! - `ca_pem` — Blackbook CA cert (PEM) so the CLI can pin the server.
//!
//! `~/.bbk/active` records which profile is used when no `--profile`/`-P`
//! flag or `$BLACKBOOK_PROFILE` is given. The active profile for the current
//! process is resolved in `main()` and stashed via [`set_active_profile`]
//! (and changed by a login, which makes its profile active); every
//! [`Session::load`] then targets it.
//!
//! A legacy single-session file at `~/.bbk/session.json` is still read as the
//! `default` profile if no `profiles/default.json` exists yet.

use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::fs;
use zeroize::Zeroize;

/// The tunnel relay WebSocket type — reqwest-websocket reuses the mTLS reqwest
/// client (client cert + pinned CA) for the upgrade, so no separate TLS config.
pub type TunnelWs = reqwest_websocket::WebSocket;
use std::path::PathBuf;
use std::sync::RwLock;

/// Active profile name for this process, resolved in `main()`.
static ACTIVE_PROFILE: RwLock<Option<String>> = RwLock::new(None);

/// Record the profile this invocation should use. Called from `main()` after
/// resolving `--profile`/`-P`, `$BLACKBOOK_PROFILE`, the `~/.bbk/active`
/// pointer, and the `default` fallback, in that order; and by a login, once
/// it has made its profile the active one.
pub fn set_active_profile(name: String) {
    if let Ok(mut p) = ACTIVE_PROFILE.write() {
        *p = Some(name);
    }
}

/// The active profile name (or `"default"` if `set_active_profile` was never
/// called — e.g. very early errors).
pub fn active_profile() -> String {
    ACTIVE_PROFILE
        .read()
        .ok()
        .and_then(|p| p.clone())
        .unwrap_or_else(|| "default".to_string())
}

/// Set once this process has opened the active profile: the command it ran
/// used the profile, so a sync may follow it (see `sync_cli::after_command`).
static PROFILE_OPENED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this process has opened the active profile.
pub fn profile_opened() -> bool {
    PROFILE_OPENED.load(std::sync::atomic::Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Profile names
// ---------------------------------------------------------------------------

/// The longest profile name, and the longest name a new client can have.
pub const MAX_PROFILE_NAME_LEN: usize = 64;

/// What a profile name may be, for error messages.
const PROFILE_NAME_RULE: &str = "1 to 64 characters from A-Z, a-z, 0-9, '.', '_' and '-', \
                                 starting with a letter or digit";

/// Why `name` can't be used as one plain file name, or `None` when it can:
/// empty; a path separator (`/` or `\`); `:` (a drive or a Windows stream); a
/// control character; a leading `.` (so never `.`, `..` or a hidden file); a
/// trailing `.` or space (which Windows drops, so `alice.` is `alice`); a
/// Windows device name (`CON`, `nul.txt`); or anything else that isn't
/// exactly one ordinary path component. The base of both profile-name tiers
/// and of `file get`'s default output name.
pub fn file_component_problem(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        Some("it is empty")
    } else if name.contains(['/', '\\']) {
        Some("it contains a path separator")
    } else if name.contains(':') {
        Some("it contains ':' (a drive or stream)")
    } else if name.chars().any(char::is_control) {
        Some("it contains a control character")
    } else if name.starts_with('.') {
        Some("it starts with '.'")
    } else if name.ends_with(['.', ' ']) {
        Some("it ends with '.' or a space (which Windows drops)")
    } else if is_windows_device_name(name) {
        Some("it is a Windows device name")
    } else {
        let mut parts = std::path::Path::new(name).components();
        match (parts.next(), parts.next()) {
            (Some(std::path::Component::Normal(n)), None) if n == name => None,
            _ => Some("it isn't a plain file name"),
        }
    }
}

/// The longest name an existing local profile may have.
const MAX_LOCAL_PROFILE_NAME_LEN: usize = 200;

/// Why `name` can't name an existing local profile, or `None` when it can.
///
/// The rule for *opening and using* a profile, at every place a profile name
/// becomes part of a path: the profile itself (`~/.bbk/profiles/<name>.json`),
/// its default domain (`domains/<name>`), key store (`share/<name>.json`),
/// sync state and lock (`sync/<name>.json`, `.lock`) and unlock cache
/// (`credstore::agent_*`). A name comes from `-P`, `$BLACKBOOK_PROFILE`,
/// `~/.bbk/active`, or the server, and none of them is trusted. It must be a
/// plain file name ([`file_component_problem`]), so no traversal, drive,
/// device or hidden name gets through, but it may hold characters the strict
/// rule for new names refuses (`ops@corp`), so profiles saved by older
/// versions still open.
pub fn local_profile_name_problem(name: &str) -> Option<String> {
    if let Some(why) = file_component_problem(name) {
        return Some(why.into());
    }
    if name.len() > MAX_LOCAL_PROFILE_NAME_LEN {
        return Some(format!(
            "it is longer than {MAX_LOCAL_PROFILE_NAME_LEN} bytes"
        ));
    }
    None
}

/// Why `name` can't be the name of a *new* profile, or `None` when it can.
///
/// The strict rule, for a profile `login` creates (named by `-P` or by the
/// server's `whoami`) and for new client names on the server
/// (`auth::create_client`), so a new client's name is always a usable profile
/// name. A name is [`PROFILE_NAME_RULE`], and also passes
/// [`local_profile_name_problem`]: so never empty, hidden, a path, a user
/// domain (`~`), a group (`@`), a Windows device name, or ending in `.`.
pub fn profile_name_problem(name: &str) -> Option<String> {
    let Some(first) = name.chars().next() else {
        return Some("it is empty".into());
    };
    if name.len() > MAX_PROFILE_NAME_LEN {
        return Some(format!(
            "it is longer than {MAX_PROFILE_NAME_LEN} characters"
        ));
    }
    if !first.is_ascii_alphanumeric() {
        return Some("it must start with a letter or digit".into());
    }
    if let Some(c) = name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
    {
        return Some(format!(
            "it contains {c:?}; only A-Z, a-z, 0-9, '.', '_' and '-' are allowed"
        ));
    }
    local_profile_name_problem(name)
}

/// `name`, if it can name an existing local profile (see
/// [`local_profile_name_problem`]); otherwise an error that says why.
pub fn check_profile_name(name: &str) -> Result<&str> {
    match local_profile_name_problem(name) {
        None => Ok(name),
        Some(why) => Err(ClientError::BadProfileName(format!(
            "{name:?} can't be a profile name: {why}"
        ))),
    }
}

/// `name`, if it can be the name of a new profile (see
/// [`profile_name_problem`]); otherwise an error that says why and what a
/// name may be.
pub fn check_new_profile_name(name: &str) -> Result<&str> {
    match profile_name_problem(name) {
        None => Ok(name),
        Some(why) => Err(ClientError::BadProfileName(format!(
            "{name:?} can't be the name of a new profile: {why} (a profile name is \
             {PROFILE_NAME_RULE})"
        ))),
    }
}

/// The name among `existing` that differs from `profile` only in case, if
/// any. On Windows and macOS such names are the same file.
pub fn case_twin<'a>(
    existing: impl IntoIterator<Item = &'a str>,
    profile: &str,
) -> Option<&'a str> {
    existing
        .into_iter()
        .find(|n| *n != profile && n.eq_ignore_ascii_case(profile))
}

/// Whether two client certificates name the same identity (their Common
/// Name, which is the client's name). A certificate that's missing or doesn't
/// parse matches nothing.
pub fn same_identity(a: Option<&str>, b: Option<&str>) -> bool {
    let cn = |pem: Option<&str>| crate::tls::extract_cn(pem?).ok().flatten();
    matches!((cn(a), cn(b)), (Some(a), Some(b)) if a == b)
}

/// Whether Windows opens `name` as a device rather than a file: `CON`, `PRN`,
/// `AUX`, `NUL`, `COM0`-`COM9` and `LPT0`-`LPT9`, in any case, and with any
/// extension (`nul.txt`, `Com1.json`).
pub fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit())
}

/// Whether `domain` is a well-formed private user domain: `~` and then a name
/// that passes [`profile_name_problem`]. `login` saves the server's word for the
/// user's domain as the profile's default only if it is.
pub fn is_private_domain_name(domain: &str) -> bool {
    domain
        .strip_prefix('~')
        .is_some_and(|name| profile_name_problem(name).is_none())
}

/// Whether two server URLs name the same server: compared parsed, so
/// `https://Host:8443` and `https://host:8443/` match. A URL that doesn't parse
/// matches only itself.
pub fn same_server(a: &str, b: &str) -> bool {
    match (reqwest::Url::parse(a.trim()), reqwest::Url::parse(b.trim())) {
        (Ok(a), Ok(b)) => a == b,
        _ => a.trim() == b.trim(),
    }
}

/// Why `url` can't be a Blackbook server's address, or `None` if it can.
///
/// Only an `https://` URL with a host will do. Every request carries the
/// client's bearer token, and an MFA code when one is given. A request to an
/// `http://` URL would hand both to anyone on the network before the server,
/// which speaks only TLS, turned it away. A user name, password, query or
/// fragment has no meaning to Blackbook and is refused rather than sent.
pub fn server_url_problem(url: &str) -> Option<String> {
    let parsed = match reqwest::Url::parse(url.trim()) {
        Ok(u) => u,
        Err(e) => return Some(format!("{url:?} isn't a URL ({e})")),
    };
    if parsed.scheme() != "https" {
        return Some(format!(
            "{url:?} isn't an https:// URL; a Blackbook server speaks only HTTPS"
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Some(format!("{url:?} names no host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Some(format!("{url:?} carries a user name or password"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Some(format!("{url:?} has a query or fragment"));
    }
    None
}

/// Whether two CA PEMs hold the same certificates, whatever their line endings
/// or order. A PEM that doesn't parse, or holds none, matches nothing.
pub fn same_ca(a: &str, b: &str) -> bool {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let ders = |pem: &str| -> Option<Vec<Vec<u8>>> {
        let mut v = CertificateDer::pem_slice_iter(pem.as_bytes())
            .map(|c| c.ok().map(|c| c.to_vec()))
            .collect::<Option<Vec<_>>>()?;
        v.sort();
        (!v.is_empty()).then_some(v)
    };
    matches!((ders(a), ders(b)), (Some(a), Some(b)) if a == b)
}

/// Keys this process has derived from a passphrase to open a profile, by
/// profile name: in memory only, so the command's own later opens of the same
/// profile (and the sync after it) don't ask again. Nothing here reaches the
/// disk; only `bbk unlock` and `bbk login` write the unlock cache.
static OPENED_KEKS: std::sync::Mutex<
    std::collections::BTreeMap<String, zeroize::Zeroizing<[u8; 32]>>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

fn opened_kek(profile: &str) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    OPENED_KEKS.lock().ok()?.get(profile).cloned()
}

fn remember_kek(profile: &str, kek: &[u8; 32]) {
    if let Ok(mut m) = OPENED_KEKS.lock() {
        m.insert(profile.to_string(), zeroize::Zeroizing::new(*kek));
    }
}

#[cfg(test)]
mod profile_name_tests {
    use super::*;

    #[test]
    fn profile_names_are_plain_and_bounded() {
        for ok in [
            "admin",
            "alice",
            "Bob-2",
            "ci_runner",
            "a",
            "a.b",
            "a..b",
            "0day",
            "console",
            "com10",
            "lpt",
            &"x".repeat(64),
        ] {
            assert_eq!(profile_name_problem(ok), None, "{ok:?}");
            assert!(check_profile_name(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "-flag",
            "_x",
            "~alice",
            "@ops",
            "a@b",
            "a/b",
            "a\\b",
            "../../AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/u.cmd",
            "../../.config/autostart/x.desktop",
            "C:evil",
            "c:\\x",
            "a b",
            "tab\there",
            "nl\n",
            "nul\0",
            "é",
            "CON",
            "con.json",
            "Nul.txt",
            "aux",
            "PRN",
            "com1",
            "LPT9.x",
            &"x".repeat(65),
        ] {
            assert!(profile_name_problem(bad).is_some(), "{bad:?}");
            let err = check_new_profile_name(bad).unwrap_err().to_string();
            // The message escapes the name, so a control character in a
            // server-supplied name never reaches the terminal raw.
            assert!(!err.contains('\n') && !err.contains('\0'), "{err:?}");
        }
    }

    #[test]
    fn per_profile_paths_refuse_bad_names_before_touching_the_disk() {
        for bad in ["../x", "a/b", "a\\b", "", "..", "alice.", "C:x", "CON"] {
            assert!(
                Session::profile_file("sync", bad, ".json").is_err(),
                "{bad:?}"
            );
            assert!(Session::path_for(bad).is_err(), "{bad:?}");
            assert!(Session::domain_pointer_path(bad).is_err(), "{bad:?}");
            assert!(Session::exists(bad).is_err(), "{bad:?}");
            assert!(Session::write_active_pointer(bad).is_err(), "{bad:?}");
            assert!(Session::write_domain_pref(bad, "~x").is_err(), "{bad:?}");
            assert!(Session::read_domain_pref(bad).is_none(), "{bad:?}");
        }
        let p = Session::profile_file("share", "alice", ".json").unwrap();
        assert!(p.ends_with(std::path::Path::new("share").join("alice.json")));
    }

    #[test]
    fn private_domain_names() {
        assert!(is_private_domain_name("~alice"));
        assert!(is_private_domain_name("~ci-runner.01"));
        for bad in [
            "",
            "~",
            "alice",
            "~~alice",
            "~../x",
            "~a/b",
            "~a\\b",
            "~a\nb",
            "~a\u{1b}[31m",
            "~con",
            " ~alice",
        ] {
            assert!(!is_private_domain_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn two_tiers_new_names_strict_existing_names_safe() {
        // Names an older bbk could save: they open, but `login` won't make one.
        for legacy in [
            "ops@corp",
            "Bob Smith",
            "~alice",
            "a+b",
            "_x",
            "-x",
            "caf\u{e9}",
        ] {
            assert_eq!(local_profile_name_problem(legacy), None, "{legacy:?}");
            assert!(check_profile_name(legacy).is_ok(), "{legacy:?}");
            assert!(profile_name_problem(legacy).is_some(), "{legacy:?}");
            assert!(check_new_profile_name(legacy).is_err(), "{legacy:?}");
        }
        // Both tiers block every traversal, drive, stream, device, hidden name,
        // control character, and the trailing dot or space Windows drops.
        for bad in [
            "",
            ".",
            "..",
            "...",
            ".hidden",
            "../../AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/u.cmd",
            "..\\..\\x",
            "a/b",
            "a\\b",
            "/etc",
            "C:x",
            "C:\\x",
            "x:stream",
            "\\\\server\\share",
            "nl\n",
            "nul\0",
            "esc\u{1b}",
            "alice.",
            "alice ",
            "alice..",
            "CON",
            "con.json",
            "Com1",
        ] {
            assert!(local_profile_name_problem(bad).is_some(), "{bad:?}");
            assert!(profile_name_problem(bad).is_some(), "{bad:?}");
            assert!(Session::path_for(bad).is_err(), "{bad:?}");
        }
        assert!(local_profile_name_problem(&"x".repeat(200)).is_none());
        assert!(local_profile_name_problem(&"x".repeat(201)).is_some());
    }

    #[test]
    fn case_twins_collide() {
        let names = ["alice", "Bob", "ops@corp"];
        assert_eq!(case_twin(names, "Alice"), Some("alice"));
        assert_eq!(case_twin(names, "ALICE"), Some("alice"));
        assert_eq!(case_twin(names, "bob"), Some("Bob"));
        assert_eq!(case_twin(names, "OPS@CORP"), Some("ops@corp"));
        // The same name is a re-login, not a twin; a new name has none.
        assert_eq!(case_twin(names, "alice"), None);
        assert_eq!(case_twin(names, "carol"), None);
    }

    #[test]
    fn identity_is_the_certificate_name() {
        let ca = crate::tls::Ca::generate().unwrap();
        let cert = |name: &str| {
            crate::tls::issue_client_cert(&ca, name, 1)
                .unwrap()
                .cert_pem
        };
        let (alice, alice2, bob) = (cert("alice"), cert("alice"), cert("bob"));
        assert!(same_identity(Some(&alice), Some(&alice2)), "rotated");
        assert!(!same_identity(Some(&alice), Some(&bob)));
        assert!(!same_identity(None, Some(&alice)));
        assert!(!same_identity(Some("junk"), Some("junk")));
    }

    #[test]
    fn windows_device_names() {
        for d in [
            "CON",
            "con",
            "con.txt",
            "CON .txt",
            "Com1",
            "lpt0.json",
            "AUX",
        ] {
            assert!(is_windows_device_name(d), "{d:?}");
        }
        for n in ["console", "com", "com10", "comx", "nul_", "xcon"] {
            assert!(!is_windows_device_name(n), "{n:?}");
        }
    }

    #[test]
    fn server_and_ca_pins_compare_by_meaning() {
        assert!(same_server("https://host:8443", "https://HOST:8443/"));
        assert!(same_server(" https://host:8443/ ", "https://host:8443"));
        assert!(same_server("https://host:443", "https://host"));
        assert!(!same_server("https://host:8443", "https://evil:8443"));
        assert!(!same_server("https://host:8443", "https://host:9443"));
        assert!(!same_server("https://host:8443", "http://host:8443"));
        assert!(!same_server("not a url", "https://host"));

        let a = crate::tls::Ca::generate().unwrap().cert_pem;
        let b = crate::tls::Ca::generate().unwrap().cert_pem;
        assert!(same_ca(&a, &a));
        assert!(same_ca(&a, &a.replace('\n', "\r\n")));
        assert!(!same_ca(&a, &b));
        assert!(!same_ca(&a, &format!("{a}{b}")));
        assert!(!same_ca("", ""));
        assert!(!same_ca("junk", "junk"));
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("not logged in — run `blackbook login --server URL --token TOKEN` first")]
    NoSession,

    #[error("session file at {path}: {detail}")]
    SessionIo { path: String, detail: String },

    /// A profile name that fails [`profile_name_problem`].
    #[error("{0}")]
    BadProfileName(String),

    #[error("http: {}", http_error_detail(.0))]
    Http(#[from] reqwest::Error),

    #[error("api error ({status}): {message}")]
    Api { status: u16, message: String },

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("tls config: {0}")]
    TlsConfig(String),

    /// A server URL that fails [`server_url_problem`].
    #[error("{0}")]
    BadServerUrl(String),

    #[error("{0}")]
    Cred(#[from] crate::credstore::CredError),
    /// The item is encrypted client-side by another client (`sealer`), and
    /// this client doesn't hold its current key (see `share_api::key_needed`).
    /// Nothing was read: the server answers this before any gate runs.
    #[error("{message} [key_needed]")]
    KeyNeeded {
        message: String,
        key_id: String,
        sealer: String,
        share_ready: bool,
    },
}

/// The body of a `key_needed` 409.
#[derive(Debug, Deserialize)]
struct KeyNeededBody {
    error: String,
    message: String,
    key_id: String,
    sealer: String,
    share_ready: bool,
}

/// An error response as a [`ClientError`]: `KeyNeeded` for a `key_needed`
/// 409, otherwise `Api` with the server's message and code.
fn api_error(status: reqwest::StatusCode, body: String) -> ClientError {
    if status == reqwest::StatusCode::CONFLICT {
        if let Ok(k) = serde_json::from_str::<KeyNeededBody>(&body) {
            if k.error == "key_needed" {
                return ClientError::KeyNeeded {
                    message: k.message,
                    key_id: k.key_id,
                    sealer: k.sealer,
                    share_ready: k.share_ready,
                };
            }
        }
    }
    let message = serde_json::from_str::<ApiError>(&body)
        .map(|e| {
            if e.error.is_empty() {
                e.message
            } else {
                format!("{} [{}]", e.message, e.error)
            }
        })
        .unwrap_or(body);
    ClientError::Api {
        status: status.as_u16(),
        message,
    }
}

/// A reqwest error with its causes. reqwest's own message for a failed
/// connection is only "error sending request for url (…)"; why it failed (a
/// TLS alert, an untrusted server certificate) is further down the chain.
fn http_error_detail(e: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut out = e.to_string();
    let mut no_common_tls = false;
    let mut cause = e.source();
    while let Some(c) = cause {
        let msg = c.to_string();
        if !out.contains(&msg) {
            out.push_str(": ");
            out.push_str(&msg);
        }
        // rustls errors reach us wrapped in nested io::Errors (tokio-rustls's,
        // then hyper-util's).
        let mut inner: &(dyn std::error::Error + 'static) = c;
        while let Some(next) = inner
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.get_ref())
        {
            inner = next;
        }
        no_common_tls |= matches!(
            inner.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::PeerIncompatible(_))
                | Some(rustls::Error::AlertReceived(
                    rustls::AlertDescription::HandshakeFailure
                        | rustls::AlertDescription::ProtocolVersion
                        | rustls::AlertDescription::InsufficientSecurity
                ))
        );
        cause = c.source();
    }
    if no_common_tls {
        out.push_str(
            " (bbk connects only with TLS 1.3 and the post-quantum X25519MLKEM768 key \
                      exchange; the server, or a proxy in front of it, must offer both, which \
                      takes OpenSSL 3.5 or later)",
        );
    }
    out
}

pub type Result<T> = std::result::Result<T, ClientError>;

// ---------------------------------------------------------------------------
// Session: on-disk record
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub server: String,
    /// Bearer token. Required in practice — the server rejects any request
    /// that doesn't present both a client cert and a matching token.
    pub token: Option<String>,
    /// Client certificate (PEM). Required for mTLS.
    pub cert_pem: Option<String>,
    /// Client private key (PEM). Required for mTLS.
    pub key_pem: Option<String>,
    /// Blackbook CA certificate (PEM). The CLI pins the server's chain to
    /// this CA — anything else, the HTTPS handshake fails.
    pub ca_pem: Option<String>,
    /// Rotation-stable Client Master Key (32 bytes, base64). Minted at login,
    /// sealed inside the encrypted profile. Used by "external" client-side
    /// storage to wrap data keys *by default* (no separate passphrase), and
    /// independent of token/cert so credential rotation never destroys data.
    /// `None` for legacy plaintext profiles created before Phase 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmk: Option<String>,
}

/// Redacting `Debug` so a session can never spill the bearer token, private
/// key, or client master key into logs/panics — only their presence is shown.
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mark = |o: &Option<String>| if o.is_some() { "<redacted>" } else { "None" };
        f.debug_struct("Session")
            .field("server", &self.server)
            .field("token", &mark(&self.token))
            .field("cert_pem", &self.cert_pem.as_ref().map(|_| "<cert>"))
            .field("key_pem", &mark(&self.key_pem))
            .field("ca_pem", &self.ca_pem.as_ref().map(|_| "<ca>"))
            .field("cmk", &mark(&self.cmk))
            .finish()
    }
}

/// Wipe the secret-bearing fields (token, private key, client master key) when
/// a `Session` is dropped, so credentials don't linger in freed heap for the
/// life of the process. Certificates are public and left as-is.
impl Drop for Session {
    fn drop(&mut self) {
        if let Some(t) = self.token.as_mut() {
            t.zeroize();
        }
        if let Some(k) = self.key_pem.as_mut() {
            k.zeroize();
        }
        if let Some(c) = self.cmk.as_mut() {
            c.zeroize();
        }
    }
}

impl Session {
    /// `~/.bbk`.
    pub(crate) fn bbk_dir() -> Result<PathBuf> {
        let home = dirs::home_dir().ok_or_else(|| ClientError::SessionIo {
            path: "~/.bbk".into(),
            detail: "could not resolve home directory".into(),
        })?;
        Ok(home.join(".bbk"))
    }

    /// `~/.bbk/<dir>/<profile><suffix>`, for a profile name that passes
    /// [`check_profile_name`]. Every per-profile file under `~/.bbk` is named
    /// through here; `dir` and `suffix` are the caller's own constants.
    pub(crate) fn profile_file(dir: &str, profile: &str, suffix: &str) -> Result<PathBuf> {
        let profile = check_profile_name(profile)?;
        Ok(Self::bbk_dir()?
            .join(dir)
            .join(format!("{profile}{suffix}")))
    }

    /// `~/.bbk/profiles/<profile>.json`.
    pub fn path_for(profile: &str) -> Result<PathBuf> {
        Self::profile_file("profiles", profile, ".json")
    }

    /// Legacy single-session path, read as the `default` profile if no
    /// `profiles/default.json` exists.
    fn legacy_path() -> Result<PathBuf> {
        Ok(Self::bbk_dir()?.join("session.json"))
    }

    /// `~/.bbk/active` — names the profile used when no `-P`/env is given.
    fn active_pointer_path() -> Result<PathBuf> {
        Ok(Self::bbk_dir()?.join("active"))
    }

    /// Read the persisted active-profile pointer, if any.
    pub fn read_active_pointer() -> Result<Option<String>> {
        let path = Self::active_pointer_path()?;
        if !path.exists() {
            return Ok(None);
        }
        let s = fs::read_to_string(&path)?;
        let s = s.trim();
        Ok(if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        })
    }

    /// Persist the active-profile pointer.
    pub fn write_active_pointer(name: &str) -> Result<()> {
        let name = check_profile_name(name)?;
        let path = Self::active_pointer_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, name)?;
        Ok(())
    }

    /// `~/.bbk/domains/<profile>` — the default domain for a given profile, so
    /// the user doesn't have to pass `-D` on every command. Per-profile so
    /// different identities can default to different domains. Stored as a
    /// plaintext pointer (the domain name is not a secret; the credentials it
    /// gates remain in the encrypted profile).
    fn domain_pointer_path(profile: &str) -> Result<PathBuf> {
        Self::profile_file("domains", profile, "")
    }

    /// Read a profile's saved default domain, if any.
    pub fn read_domain_pref(profile: &str) -> Option<String> {
        let path = Self::domain_pointer_path(profile).ok()?;
        let s = fs::read_to_string(&path).ok()?;
        let s = s.trim();
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    }

    /// Persist a profile's default domain.
    pub fn write_domain_pref(profile: &str, domain: &str) -> Result<()> {
        if domain.trim().is_empty() || domain.chars().any(char::is_control) {
            return Err(ClientError::SessionIo {
                path: format!("domains/{profile}"),
                detail: format!("{domain:?} is not a domain name"),
            });
        }
        let path = Self::domain_pointer_path(profile)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, domain)?;
        Ok(())
    }

    /// Remove a profile's default-domain preference (revert to `default`).
    pub fn clear_domain_pref(profile: &str) -> Result<bool> {
        let path = Self::domain_pointer_path(profile)?;
        if path.exists() {
            fs::remove_file(&path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Names of all saved profiles (files in `~/.bbk/profiles`), plus the
    /// legacy `default` if only `session.json` exists.
    pub fn list_profiles() -> Result<Vec<String>> {
        let mut names = Vec::new();
        let dir = Self::bbk_dir()?.join("profiles");
        if dir.exists() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json") {
                    // A file whose name isn't a valid profile name can't be
                    // opened as one, so it isn't listed.
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        if local_profile_name_problem(stem).is_none() {
                            names.push(stem.to_string());
                        }
                    }
                }
            }
        }
        // Legacy session.json surfaces as `default` if not already present.
        if Self::legacy_path()?.exists() && !names.iter().any(|n| n == "default") {
            names.push("default".to_string());
        }
        names.sort();
        Ok(names)
    }

    /// Load the active profile (see [`active_profile`]).
    pub fn load() -> Result<Self> {
        Self::load_named(&active_profile())
    }

    /// Load a specific profile by name. Falls back to the legacy
    /// `session.json` for the `default` profile if no profile file exists.
    ///
    /// Transparently handles both the encrypted `v2` envelope (Phase 2) and
    /// legacy plaintext profiles. For encrypted profiles the unlock key comes
    /// from (in order) the unlock agent's cached KEK, then `$BLACKBOOK_PASSPHRASE`
    /// or an interactive prompt — see [`credstore`].
    pub fn load_named(profile: &str) -> Result<Self> {
        let session = Self::load_from_disk(profile, true)?;
        if profile == active_profile() {
            PROFILE_OPENED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(session)
    }

    /// Like [`Session::load_named`], but never prompts: an encrypted profile
    /// opens only with the unlock agent's cached key or `$BLACKBOOK_PASSPHRASE`,
    /// and is otherwise [`CredError::Locked`](crate::credstore::CredError::Locked).
    /// For work that runs on its own, which mustn't stop to ask.
    pub fn load_unattended(profile: &str) -> Result<Self> {
        Self::load_from_disk(profile, false)
    }

    fn load_from_disk(profile: &str, prompt: bool) -> Result<Self> {
        let path = Self::path_for(profile)?;
        if path.exists() {
            let bytes = fs::read(&path).map_err(|e| ClientError::SessionIo {
                path: path.display().to_string(),
                detail: e.to_string(),
            })?;
            return Self::from_profile_bytes(profile, &bytes, prompt);
        }
        if profile == "default" {
            let legacy = Self::legacy_path()?;
            if legacy.exists() {
                let bytes = fs::read(&legacy).map_err(|e| ClientError::SessionIo {
                    path: legacy.display().to_string(),
                    detail: e.to_string(),
                })?;
                return Self::from_profile_bytes(profile, &bytes, prompt);
            }
        }
        Err(ClientError::NoSession)
    }

    /// Parse raw profile bytes that may be either a `v2` encrypted envelope
    /// or a legacy plaintext `Session`. Encrypted profiles are decrypted using
    /// a key this process already has for the profile, the unlock cache, or an
    /// available passphrase, prompted for only if `prompt`.
    fn from_profile_bytes(profile: &str, bytes: &[u8], prompt: bool) -> Result<Self> {
        // Try the encrypted envelope first; fall back to plaintext.
        if let Some(env) = crate::credstore::sealed_profile(bytes) {
            // 1) a key this process derived from the passphrase, then the
            //    unlock cache that `bbk unlock` and `bbk login` write (no
            //    prompt, no Argon2id re-run). A key from the cache isn't
            //    remembered, so `bbk lock` and expiry stop a long-running
            //    process (`bbk mcp`) from opening the profile again.
            for kek in [opened_kek(profile), crate::credstore::agent_get(profile)]
                .into_iter()
                .flatten()
            {
                if let Ok(inner) = env.open_with_kek(kek.as_slice()) {
                    return Ok(serde_json::from_slice(&inner)?);
                }
                // Stale/rotated KEK: try the next source.
            }
            // 2) passphrase (env var or interactive prompt). The derived key
            //    is kept in this process only: nothing is written to the
            //    unlock cache, so a later command asks again unless the user
            //    ran `bbk unlock`.
            let from_env = std::env::var("BLACKBOOK_PASSPHRASE").is_ok_and(|p| !p.is_empty());
            if !prompt && !from_env {
                return Err(crate::credstore::CredError::Locked.into());
            }
            let pass = crate::credstore::resolve_passphrase(
                None,
                &format!("Passphrase for profile '{profile}': "),
                false,
            )?;
            let kek = env.derive_kek(&pass)?;
            let inner = env.open_with_kek(kek.as_slice())?;
            remember_kek(profile, &kek);
            return Ok(serde_json::from_slice(&inner)?);
        }
        // Legacy plaintext profile.
        Ok(serde_json::from_slice(bytes)?)
    }

    /// The saved bytes of `profile`, if it has been saved (the legacy
    /// `session.json` counts as `default`). Reads only: opens nothing.
    pub fn read_saved(profile: &str) -> Result<Option<Vec<u8>>> {
        let mut path = Self::path_for(profile)?;
        if !path.exists() {
            let legacy = Self::legacy_path()?;
            if profile == "default" && legacy.exists() {
                path = legacy;
            } else {
                return Ok(None);
            }
        }
        fs::read(&path)
            .map(Some)
            .map_err(|e| ClientError::SessionIo {
                path: path.display().to_string(),
                detail: e.to_string(),
            })
    }

    /// A saved profile whose name differs from `profile` only in case, if
    /// any (see [`case_twin`]).
    pub fn case_twin_of(profile: &str) -> Result<Option<String>> {
        let names = Self::list_profiles()?;
        // On a case-sensitive filesystem `alice` and `Alice` can both exist
        // already; each is then its own profile, and logs in as itself.
        if names.iter().any(|n| n == profile) {
            return Ok(None);
        }
        Ok(case_twin(names.iter().map(String::as_str), profile).map(str::to_string))
    }

    /// Whether `profile` has been saved.
    pub fn exists(profile: &str) -> Result<bool> {
        Ok(Self::path_for(profile)?.exists()
            || (profile == "default" && Self::legacy_path()?.exists()))
    }

    /// Rename `profile`'s saved file (and the legacy `session.json`, for
    /// `default`) to `<file>.replaced-<unix time>`, out of the way of a new
    /// login but not deleted. Returns where each went.
    pub fn set_aside(profile: &str) -> Result<Vec<PathBuf>> {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut moved = Vec::new();
        let mut files = vec![Self::path_for(profile)?];
        if profile == "default" {
            files.push(Self::legacy_path()?);
        }
        for path in files.into_iter().filter(|p| p.exists()) {
            let mut aside = path.clone().into_os_string();
            aside.push(format!(".replaced-{secs}"));
            let aside = PathBuf::from(aside);
            fs::rename(&path, &aside)?;
            moved.push(aside);
        }
        Ok(moved)
    }

    /// Generate a fresh random Client Master Key if this session doesn't have
    /// one yet, returning whether a new one was minted. Called at login so
    /// every encrypted profile carries a rotation-stable CMK.
    pub fn ensure_cmk(&mut self) -> bool {
        if self.cmk.is_some() {
            return false;
        }
        use base64::Engine as _;
        use rand::RngCore;
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        self.cmk = Some(base64::engine::general_purpose::STANDARD.encode(k));
        true
    }

    /// Decode the 32-byte CMK, if present.
    pub fn cmk_bytes(&self) -> Option<[u8; 32]> {
        use base64::Engine as _;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(self.cmk.as_ref()?)
            .ok()?;
        if raw.len() != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Some(out)
    }

    /// Encrypt + save into a named profile under `passphrase` (owner-only,
    /// written atomically), and mark the profile active. Returns the file and
    /// the envelope's KEK, which `login` caches; this writes no unlock cache
    /// itself. This is the Phase 2 login path — credentials are never written
    /// to disk in the clear.
    pub fn save_encrypted(
        &self,
        profile: &str,
        passphrase: &str,
    ) -> Result<(PathBuf, zeroize::Zeroizing<[u8; 32]>)> {
        // The serialized session is the credential bundle in the clear; wipe it
        // once it has been sealed into the on-disk envelope.
        let inner = zeroize::Zeroizing::new(serde_json::to_vec(self)?);
        let env = crate::credstore::seal_profile(passphrase, &inner)?;
        let kek = env.derive_kek(passphrase)?;
        let path = Self::path_for(profile)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        crate::credstore::write_private(&path, &serde_json::to_vec_pretty(&env)?)?;
        Self::write_active_pointer(profile)?;
        Ok((path, kek))
    }

    // NOTE: the former plaintext `save()` / `save_named()` writers were removed
    // as a hardening measure — they wrote the bearer token and private key to
    // disk in the clear. All credential persistence now goes through
    // `save_encrypted` (Argon2id + AES-256-GCM). Pre-existing plaintext
    // `session.json` files are still *read* for back-compat.

    /// Best-effort `0600` on POSIX; no-op elsewhere.
    pub(crate) fn harden(path: &std::path::Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(path)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(path, perms)?;
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
        Ok(())
    }

    /// Delete the active profile's file. Returns whether anything was removed.
    pub fn clear() -> Result<bool> {
        Self::clear_named(&active_profile())
    }

    /// Delete a named profile's file (and legacy file if `default`).
    pub fn clear_named(profile: &str) -> Result<bool> {
        let mut removed = false;
        let path = Self::path_for(profile)?;
        if path.exists() {
            fs::remove_file(&path)?;
            removed = true;
        }
        if profile == "default" {
            let legacy = Self::legacy_path()?;
            if legacy.exists() {
                fs::remove_file(&legacy)?;
                removed = true;
            }
        }
        Ok(removed)
    }
}

// ---------------------------------------------------------------------------
// API response shapes
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct Whoami {
    pub id: String,
    pub name: String,
    pub role: String,
    pub auth_method: String,
    #[serde(default)]
    pub user_domain: Option<String>,
    /// The server wants MFA set up before anything else.
    #[serde(default)]
    pub mfa_setup_required: bool,
}

#[derive(Debug, Deserialize)]
pub struct StoreResponse {
    pub resource_id: String,
    pub resource_name: String,
    pub created_at: String,
    pub encryption_method: String,
    pub status: String,
    /// Key-share requests to fulfil now: clients that held the previous key.
    #[serde(default)]
    pub share_requests: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct RetrieveResponse {
    pub resource_id: String,
    pub resource_name: String,
    pub data: String,
    pub created_at: String,
    pub updated_at: String,
    /// True for client-side ("external") secrets: `data` is empty and
    /// `envelope` carries the base64 opaque blob to decrypt locally.
    #[serde(default)]
    pub external: bool,
    #[serde(default)]
    pub envelope: Option<String>,
    /// The id of the envelope's data key, when it's sealed under a CMK.
    #[serde(default)]
    pub key_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteResponse {
    pub deleted: bool,
    pub resource_id: String,
    pub deleted_at: String,
}

/// Resource policy flags as returned in list views. Mirrors
/// `auth::ResourceFlags`; all optional so older servers still deserialize.
#[derive(Debug, Default, Deserialize, Serialize)]
pub struct ResourceFlagsView {
    #[serde(default)]
    pub mfa_required: bool,
    #[serde(default)]
    pub delete_on_read: bool,
    #[serde(default)]
    pub max_reads: Option<i64>,
    #[serde(default)]
    pub rotate_on_read: bool,
    #[serde(default)]
    pub preserve_on_cleanup: bool,
    #[serde(default)]
    pub no_overwrite: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ResourceSummary {
    pub resource_id: String,
    pub resource_name: String,
    pub created_at: String,
    pub updated_at: String,
    /// Populated when the secret was tombstoned by `max_reads` exhaustion;
    /// its crypto material is gone but the name slot is still occupied.
    #[serde(default)]
    pub exhausted_at: Option<String>,
    /// True for client-side ("external") secrets — the server can't read it.
    #[serde(default)]
    pub external: bool,
    #[serde(default)]
    pub read_count: i64,
    #[serde(default)]
    pub flags: ResourceFlagsView,
    /// K-of-N threshold (if any) + how many signatories are configured.
    #[serde(default)]
    pub threshold_k: Option<i64>,
    #[serde(default)]
    pub signatory_count: Option<usize>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ListResources {
    pub resources: Vec<ResourceSummary>,
    pub count: usize,
}

#[derive(Debug, Deserialize)]
pub struct CleanupResponse {
    pub deleted: usize,
    #[serde(default)]
    pub secrets_deleted: usize,
    #[serde(default)]
    pub files_deleted: usize,
    pub preserved: i64,
    pub names: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct Health {
    pub status: String,
    pub database: String,
    pub version: String,
    pub uptime: u64,
}

#[derive(Debug, Deserialize)]
pub struct NewClient {
    pub id: String,
    pub name: String,
    pub role: String,
    pub token: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub expires_at: String,
    #[serde(default)]
    pub user_domain: String,
}

#[derive(Debug, Deserialize)]
pub struct ClientSummary {
    pub id: String,
    pub name: String,
    pub role: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ClientList {
    pub clients: Vec<ClientSummary>,
    pub count: usize,
}

#[derive(Debug, Deserialize)]
pub struct AclSummary {
    pub id: String,
    pub domain: String,
    pub client_name: Option<String>,
    pub group_domain: Option<String>,
    pub resource_pattern: String,
    pub actions: Vec<String>,
    pub granted_at: String,
    pub expires_at: Option<String>,
    pub not_before: Option<String>,
    pub max_uses: Option<i32>,
    pub use_count: i32,
    #[serde(default)]
    pub rate_max: Option<i32>,
    #[serde(default)]
    pub rate_period_secs: Option<i32>,
    #[serde(default)]
    pub schedule: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AclList {
    pub entries: Vec<AclSummary>,
    pub count: usize,
}

#[derive(Debug, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: String,
    pub client_id: Option<String>,
    pub client_name: Option<String>,
    pub action: String,
    pub resource: Option<String>,
    pub status: String,
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuditList {
    pub entries: Vec<AuditEntry>,
    pub count: usize,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct FileSummary {
    pub id: String,
    pub name: String,
    pub owner: String,
    pub size: i64,
    pub mime_type: Option<String>,
    pub content_hash: String,
    pub created_at: String,
    pub updated_at: String,
    /// Client-side storage kind: "" (normal), "key" (external-key), "resident".
    #[serde(default)]
    pub external: String,
    #[serde(default)]
    pub read_count: i64,
    #[serde(default)]
    pub flags: ResourceFlagsView,
    #[serde(default)]
    pub exhausted_at: Option<String>,
    #[serde(default)]
    pub threshold_k: Option<i64>,
    #[serde(default)]
    pub signatory_count: Option<usize>,
    /// On upload: key-share requests to fulfil now.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub share_requests: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct FileList {
    pub files: Vec<FileSummary>,
    pub count: usize,
}

#[derive(Debug, Deserialize)]
pub struct ApiError {
    pub error: String,
    pub message: String,
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

pub struct BlackbookClient {
    http: Client,
    server: String,
    token: Option<String>,
    /// Current working domain; passed as `?domain=` on every resource call.
    /// Defaults to `default`.
    domain: String,
    /// Optional TOTP code for the current request batch; sent as
    /// `X-Blackbook-MFA` on every call when set.
    mfa: Option<String>,
}

/// Per-resource flag bag sent on `put`. Mirrors `auth::ResourceFlags`.
#[derive(Debug, Default, Clone, Serialize)]
pub struct ResourceFlagsRequest {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mfa_required: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub delete_on_read: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_reads: Option<i64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub rotate_on_read: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub preserve_on_cleanup: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub no_overwrite: bool,
}

/// K-of-N approval policy attached to a resource at store-time.
#[derive(Debug, Clone, Serialize)]
pub struct AccessPolicyRequest {
    pub threshold_k: i32,
    pub signatories: Vec<String>,
}

/// Options for `file_put` — mirrors the secret `put` policy surface. Sent as
/// query parameters since the request body carries the raw file bytes.
#[derive(Debug, Default)]
pub struct FilePutOpts<'a> {
    pub mime: Option<&'a str>,
    pub mfa_required: bool,
    pub delete_on_read: bool,
    pub max_reads: Option<i64>,
    pub rotate_on_read: bool,
    pub preserve_on_cleanup: bool,
    pub no_overwrite: bool,
    pub overwrite: bool,
    pub quorum: Option<i32>,
    pub signatories: Vec<String>,
    /// Client-side ("external") upload: `body` is already the client's
    /// ciphertext and `external_meta` is the base64 {salt, wrapped_dek}.
    pub external: bool,
    pub external_meta: Option<String>,
    /// Resident (Phase 4): the ciphertext stays on the client; `body` is empty
    /// unless `server_copy` is set. `key_component` is the base64 server half
    /// of the split file key.
    pub resident: bool,
    pub key_component: Option<String>,
    pub server_copy: bool,
    /// For an external file sealed under the CMK: its data key's id.
    pub key_id: Option<String>,
    /// A rotation: the id of the key this upload replaces (see
    /// [`BlackbookClient::store_rotated`]).
    pub rotates: Option<String>,
}

/// Full result of a file download. `bytes` is the body (client ciphertext for
/// external files, plaintext for normal, empty for resident-no-copy). For a
/// resident file `key_component` carries the server's half of the split key.
#[derive(Debug)]
pub struct FileDownload {
    pub bytes: Vec<u8>,
    pub content_type: Option<String>,
    pub external_meta: Option<String>,
    pub key_component: Option<String>,
    pub resident: bool,
    /// For an external file sealed under a CMK: its data key's id.
    pub key_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AccessRequestSummary {
    pub id: String,
    pub requester: String,
    pub resource_kind: String,
    pub domain: String,
    pub resource_name: String,
    pub threshold_k: i32,
    pub signatories: Vec<String>,
    pub approvers: Vec<String>,
    pub created_at: String,
    pub expires_at: String,
    pub consumed_at: Option<String>,
    pub status: String,
}

#[derive(Debug, Deserialize)]
pub struct AccessRequestList {
    pub requests: Vec<AccessRequestSummary>,
    pub count: usize,
}

#[derive(Debug, Deserialize)]
pub struct AccessGrantSummary {
    pub id: String,
    pub signatory: String,
    pub grantee: String,
    pub domain: String,
    pub resource_kind: String,
    pub pattern: String,
    pub max_uses: Option<i32>,
    pub use_count: i32,
    #[serde(default)]
    pub not_before: Option<String>,
    pub expires_at: String,
    pub created_at: String,
    pub revoked: bool,
}

#[derive(Debug, Deserialize)]
pub struct AccessGrantList {
    pub grants: Vec<AccessGrantSummary>,
    pub count: usize,
}

/// Options for creating an advance-approval grant.
#[derive(Debug, Default)]
pub struct GrantAddOpts {
    pub resource_kind: String, // "secret" | "file"
    pub max_uses: Option<i32>,
    pub ttl_hours: Option<i64>,
    pub expires_at: Option<String>, // RFC3339
    pub not_before: Option<String>, // RFC3339
}

#[derive(Debug, Deserialize)]
pub struct MfaEnrollResponse {
    pub provisioning_uri: String,
    pub secret_base32: String,
    pub instructions: String,
}

/// Options for the ACL grant command. Subject is exactly one of
/// `client_name` (direct grant) or `group_domain` (group grant).
#[derive(Debug, Default)]
pub struct GrantOpts {
    pub client_name: Option<String>,
    pub group_domain: Option<String>,
    pub domain: Option<String>,
    pub expires_at: Option<String>,
    pub not_before: Option<String>,
    pub max_uses: Option<i32>,
    pub rate_max: Option<i32>,
    pub rate_period_secs: Option<i32>,
    pub schedule: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DomainSummary {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct DomainList {
    pub domains: Vec<DomainSummary>,
    pub count: usize,
}

#[derive(Debug, Deserialize)]
pub struct MemberSummary {
    pub client_name: String,
    pub role: String,
    pub added_at: String,
}

#[derive(Debug, Deserialize)]
pub struct MemberList {
    pub members: Vec<MemberSummary>,
    pub count: usize,
}

impl BlackbookClient {
    pub fn from_session(session: &Session) -> Result<Self> {
        // `login` refuses a bundle without the CA, so only a legacy profile can
        // lack one. Refuse it too rather than connect without authenticating
        // the server.
        let ca_pem = session.ca_pem.as_deref().ok_or_else(|| {
            ClientError::TlsConfig(
                "this profile has no pinned Blackbook CA; run `bbk login` again with a full \
             credential bundle"
                    .into(),
            )
        })?;
        // `login` refuses anything but https://, so only a profile saved by an
        // older bbk can hold another URL.
        if let Some(why) = server_url_problem(&session.server) {
            return Err(ClientError::BadServerUrl(format!(
                "this profile's server {why}. Run `bbk login` again with `-s https://HOST:PORT`"
            )));
        }
        let tls = tls_config(
            ca_pem,
            session.cert_pem.as_deref(),
            session.key_pem.as_deref(),
        )?;
        let http = reqwest::ClientBuilder::new()
            .timeout(std::time::Duration::from_secs(60))
            .use_preconfigured_tls(tls)
            // On top of the check above, reqwest itself refuses to send any
            // request, the tunnel's WebSocket upgrade included, to a URL that
            // isn't https://.
            .https_only(true)
            // A Blackbook server never redirects. Following a redirect would
            // send the X-Blackbook-MFA header wherever it pointed, since
            // reqwest strips only Authorization and cookies.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let alias = std::env::var(LOOPBACK_SERVER_ENV).ok();
        Ok(Self {
            http,
            server: redirect_loopback(&session.server, alias.as_deref()),
            token: session.token.clone(),
            domain: "default".to_string(),
            mfa: None,
        })
    }

    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = domain.into();
        self
    }
    /// The domain this client is scoped to (`default` if unset).
    pub fn domain(&self) -> &str {
        &self.domain
    }
    pub fn server_url(&self) -> &str {
        &self.server
    }
    pub fn with_mfa(mut self, code: impl Into<String>) -> Self {
        self.mfa = Some(code.into());
        self
    }

    /// Offer a tunnel to `target`; returns the new tunnel id.
    pub async fn tunnel_offer(&self, target: &str) -> Result<String> {
        let body = serde_json::json!({ "target": target });
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/tunnels")
            .json(&body)
            .send()
            .await?;
        let v: serde_json::Value = self.handle(resp).await?;
        v.get("tunnel_id")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| ClientError::Api {
                status: 500,
                message: "no tunnel_id in response".into(),
            })
    }

    /// List tunnels this client offered or is the target of.
    pub async fn tunnel_list(&self) -> Result<serde_json::Value> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/tunnels")
            .send()
            .await?;
        self.handle(resp).await
    }

    /// Open the tunnel relay WebSocket for `tunnel_id` by upgrading the existing
    /// mTLS reqwest client — so the client cert + pinned CA come for free, the
    /// same posture as every REST call. The bearer token rides an Authorization
    /// header set before the upgrade. `acceptor` declares that this side
    /// enforces `tunnel accept --from/--allow`; the relay refuses an answerer
    /// that doesn't.
    pub async fn tunnel_connect_ws(&self, tunnel_id: &str, acceptor: bool) -> Result<TunnelWs> {
        use reqwest_websocket::RequestBuilderExt as _;
        let url = format!("{}/api/v1/tunnels/{}/ws", self.server, tunnel_id);
        let mut rb = self.http.request(reqwest::Method::GET, &url);
        if let Some(t) = &self.token {
            rb = rb.bearer_auth(t);
        }
        if acceptor {
            rb = rb.header(
                crate::tunnel_relay::ACCEPTOR_HEADER,
                crate::tunnel_relay::ACCEPTOR_POLICY,
            );
        }
        let resp = rb
            .upgrade()
            .send()
            .await
            .map_err(|e| ClientError::TlsConfig(format!("tunnel ws connect: {e}")))?;
        resp.into_websocket()
            .await
            .map_err(|e| ClientError::TlsConfig(format!("tunnel ws upgrade: {e}")))
    }

    async fn handle<T: serde::de::DeserializeOwned>(&self, resp: reqwest::Response) -> Result<T> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp.json::<T>().await?);
        }
        let body = resp.text().await.unwrap_or_default();
        Err(api_error(status, body))
    }

    /// Full download result, including the Phase 4 resident key component.
    async fn handle_download(&self, resp: reqwest::Response) -> Result<FileDownload> {
        let status = resp.status();
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let ext_meta = if resp.headers().get("X-Blackbook-External").is_some() {
            resp.headers()
                .get("X-Blackbook-External-Meta")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
                .or(Some(String::new()))
        } else {
            None
        };
        let key_component = resp
            .headers()
            .get("X-Blackbook-Key-Component")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let resident = resp.headers().get("X-Blackbook-Resident").is_some();
        let key_id = resp
            .headers()
            .get("X-Blackbook-Key-Id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        if status.is_success() {
            return Ok(FileDownload {
                bytes: resp.bytes().await?.to_vec(),
                content_type: ct,
                external_meta: ext_meta,
                key_component,
                resident,
                key_id,
            });
        }
        let body = resp.text().await.unwrap_or_default();
        Err(api_error(status, body))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.server, path)
    }

    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut rb = self.http.request(method, self.url(path));
        if let Some(t) = &self.token {
            rb = rb.bearer_auth(t);
        }
        if let Some(c) = &self.mfa {
            rb = rb.header("X-Blackbook-MFA", c);
        }
        rb
    }

    /// Append `?domain=` if the current domain isn't `default`.
    fn req_in_domain(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        if self.domain == "default" {
            self.req(method, path)
        } else {
            let sep = if path.contains('?') { '&' } else { '?' };
            let url = format!(
                "{}{}{}domain={}",
                self.server,
                path,
                sep,
                urlencoding_simple(&self.domain)
            );
            let mut rb = self.http.request(method, url);
            if let Some(t) = &self.token {
                rb = rb.bearer_auth(t);
            }
            if let Some(c) = &self.mfa {
                rb = rb.header("X-Blackbook-MFA", c);
            }
            rb
        }
    }

    pub async fn health(&self) -> Result<Health> {
        let resp = self.req(reqwest::Method::GET, "/health").send().await?;
        self.handle(resp).await
    }

    pub async fn whoami(&self) -> Result<Whoami> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/whoami")
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn store(
        &self,
        name: &str,
        data: &str,
        description: Option<&str>,
        flags: Option<&ResourceFlagsRequest>,
        policy: Option<&AccessPolicyRequest>,
        overwrite: bool,
    ) -> Result<StoreResponse> {
        self.store_inner(
            name,
            data,
            description,
            flags,
            policy,
            overwrite,
            None,
            None,
            None,
        )
        .await
    }

    /// Store a client-side ("external") secret: `envelope_b64` is the opaque
    /// blob the server keeps but can't open. `data` is empty/ignored.
    /// `key_id` is the id of the envelope's data key when it's sealed under
    /// the CMK, so the key can be shared.
    pub async fn store_external(
        &self,
        name: &str,
        envelope_b64: &str,
        key_id: Option<&str>,
        flags: Option<&ResourceFlagsRequest>,
        policy: Option<&AccessPolicyRequest>,
        overwrite: bool,
    ) -> Result<StoreResponse> {
        self.store_inner(
            name,
            "",
            None,
            flags,
            policy,
            overwrite,
            Some(envelope_b64),
            key_id,
            None,
        )
        .await
    }

    /// Store an external secret's new envelope as the rotation of the key
    /// `rotates`, which it replaces. Overwrites only if the secret still has
    /// that key.
    pub async fn store_rotated(
        &self,
        name: &str,
        envelope_b64: &str,
        key_id: &str,
        rotates: &str,
    ) -> Result<StoreResponse> {
        self.store_inner(
            name,
            "",
            None,
            None,
            None,
            true,
            Some(envelope_b64),
            Some(key_id),
            Some(rotates),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn store_inner(
        &self,
        name: &str,
        data: &str,
        description: Option<&str>,
        flags: Option<&ResourceFlagsRequest>,
        policy: Option<&AccessPolicyRequest>,
        overwrite: bool,
        external: Option<&str>,
        key_id: Option<&str>,
        rotates: Option<&str>,
    ) -> Result<StoreResponse> {
        let body = serde_json::json!({
            "resource_name": name,
            "data": data,
            "description": description,
            "flags": flags,
            "access_policy": policy,
            "overwrite": overwrite,
            "external": external,
            "key_id": key_id,
            "rotates": rotates,
        });
        let resp = self
            .req_in_domain(reqwest::Method::POST, "/api/v1/store")
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    /// Retrieve, optionally presenting an approved access-request id via
    /// the `X-Blackbook-Request-Id` header.
    pub async fn retrieve_with_request(
        &self,
        id_or_name: &str,
        request_id: Option<&str>,
    ) -> Result<RetrieveResponse> {
        self.retrieve_holding(id_or_name, request_id, None).await
    }

    /// [`Self::retrieve_with_request`], naming the key id this client holds
    /// for the secret (`"none"` for none), so the server can answer
    /// `KeyNeeded` before the read counts if it's the wrong one.
    pub async fn retrieve_holding(
        &self,
        id_or_name: &str,
        request_id: Option<&str>,
        held_key: Option<&str>,
    ) -> Result<RetrieveResponse> {
        let body = serde_json::json!({"resource_id": id_or_name});
        let mut rb = self
            .req_in_domain(reqwest::Method::POST, "/api/v1/retrieve")
            .json(&body);
        if let Some(rid) = request_id {
            rb = rb.header("X-Blackbook-Request-Id", rid);
        }
        if let Some(k) = held_key {
            rb = rb.header(crate::share_api::HELD_KEY_HEADER, k);
        }
        let resp = rb.send().await?;
        self.handle(resp).await
    }

    /// Retrieve an external secret this client sealed, to rotate its key
    /// `key_id`: a read the server doesn't count against the secret's limits.
    pub async fn retrieve_rotating(&self, name: &str, key_id: &str) -> Result<RetrieveResponse> {
        let resp = self
            .req_in_domain(reqwest::Method::POST, "/api/v1/retrieve")
            .json(&serde_json::json!({"resource_id": name}))
            .header(crate::share_api::ROTATE_HEADER, key_id)
            .send()
            .await?;
        self.handle(resp).await
    }

    // --- key sharing (share_api.rs) ------------------------------------------

    /// The rotations due on items this client sealed.
    pub async fn share_rotations(&self) -> Result<Vec<crate::share_api::RotationView>> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/share/rotations")
            .send()
            .await?;
        #[derive(Deserialize)]
        struct List {
            rotations: Vec<crate::share_api::RotationView>,
        }
        let l: List = self.handle(resp).await?;
        Ok(l.rotations)
    }

    /// Publishes this client's share identity, signed with its certificate.
    pub async fn share_publish_identity(
        &self,
        identity: &crate::share_crypto::ShareIdentity,
        cert_pem: &str,
        cert_sig_b64: &str,
    ) -> Result<serde_json::Value> {
        let body = serde_json::json!({
            "identity": identity,
            "cert_pem": cert_pem,
            "cert_sig": cert_sig_b64,
        });
        let resp = self
            .req(reqwest::Method::PUT, "/api/v1/share/identity")
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    /// Asks the sealer of an item in this client's domain for its key.
    /// Returns the sealer's name.
    pub async fn share_request(&self, kind: &str, name: &str) -> Result<String> {
        let resp = self
            .req_in_domain(reqwest::Method::POST, "/api/v1/share/request")
            .json(&serde_json::json!({"kind": kind, "name": name}))
            .send()
            .await?;
        let v: serde_json::Value = self.handle(resp).await?;
        Ok(v["sealer"].as_str().unwrap_or_default().to_string())
    }

    /// The share waiting for this client for an item's current key, if any.
    pub async fn share_pickup(
        &self,
        kind: &str,
        name: &str,
    ) -> Result<Option<crate::share_api::PickupResponse>> {
        let resp = self
            .req_in_domain(reqwest::Method::GET, "/api/v1/share/pickup")
            .query(&[("kind", kind), ("name", name)])
            .send()
            .await?;
        match self.handle(resp).await {
            Ok(p) => Ok(Some(p)),
            Err(ClientError::Api {
                status: 404,
                message,
            }) if message.ends_with("[no_share]") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Confirms a share's key is stored, so the server deletes the share.
    pub async fn share_ack(&self, share_id: &str) -> Result<()> {
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/share/ack")
            .json(&serde_json::json!({"share_id": share_id}))
            .send()
            .await?;
        let _: serde_json::Value = self.handle(resp).await?;
        Ok(())
    }

    /// The requests waiting on this client, for items it sealed.
    pub async fn share_requests(&self) -> Result<Vec<crate::share_api::RequestView>> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/share/requests")
            .send()
            .await?;
        #[derive(Deserialize)]
        struct List {
            requests: Vec<crate::share_api::RequestView>,
        }
        let l: List = self.handle(resp).await?;
        Ok(l.requests)
    }

    pub async fn share_deliver(
        &self,
        request_id: &str,
        key_id: &str,
        share_b64: &str,
    ) -> Result<()> {
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/share/deliver")
            .json(&serde_json::json!({
                "request_id": request_id,
                "key_id": key_id,
                "share": share_b64,
            }))
            .send()
            .await?;
        let _: serde_json::Value = self.handle(resp).await?;
        Ok(())
    }

    pub async fn share_reject(&self, request_id: &str) -> Result<()> {
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/share/reject")
            .json(&serde_json::json!({"request_id": request_id}))
            .send()
            .await?;
        let _: serde_json::Value = self.handle(resp).await?;
        Ok(())
    }

    /// Approve someone else's pending access request.
    pub async fn approve_request(&self, id: &str) -> Result<serde_json::Value> {
        let url = format!("/api/v1/access-requests/{}/approve", urlencoding_simple(id));
        let resp = self.req(reqwest::Method::POST, &url).send().await?;
        self.handle(resp).await
    }

    /// List access requests visible to the caller (theirs + ones they sign).
    pub async fn list_access_requests(&self) -> Result<AccessRequestList> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/access-requests")
            .send()
            .await?;
        self.handle(resp).await
    }

    /// Fetch a single access request by id (caller must be requester,
    /// signatory, or admin).
    pub async fn get_access_request(&self, id: &str) -> Result<AccessRequestSummary> {
        let url = format!("/api/v1/access-requests/{}", urlencoding_simple(id));
        let resp = self.req(reqwest::Method::GET, &url).send().await?;
        self.handle(resp).await
    }

    /// Create an advance-approval grant (caller is the signatory).
    pub async fn create_access_grant(
        &self,
        grantee: &str,
        pattern: &str,
        opts: &GrantAddOpts,
    ) -> Result<serde_json::Value> {
        let body = serde_json::json!({
            "grantee": grantee,
            "pattern": pattern,
            "resource_kind": if opts.resource_kind.is_empty() { "secret" } else { &opts.resource_kind },
            "max_uses": opts.max_uses,
            "ttl_hours": opts.ttl_hours,
            "expires_at": opts.expires_at,
            "not_before": opts.not_before,
        });
        let resp = self
            .req_in_domain(reqwest::Method::POST, "/api/v1/access-grants")
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    /// List advance grants the caller created or benefits from.
    pub async fn list_access_grants(&self) -> Result<AccessGrantList> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/access-grants")
            .send()
            .await?;
        self.handle(resp).await
    }

    /// Revoke an advance grant by id.
    pub async fn revoke_access_grant(&self, id: &str) -> Result<serde_json::Value> {
        let url = format!("/api/v1/access-grants/{}", urlencoding_simple(id));
        let resp = self.req(reqwest::Method::DELETE, &url).send().await?;
        self.handle(resp).await
    }

    pub async fn mfa_enroll(&self) -> Result<MfaEnrollResponse> {
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/mfa/enroll")
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn mfa_verify(&self, code: &str) -> Result<serde_json::Value> {
        let body = serde_json::json!({"code": code});
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/mfa/verify")
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    /// Admin-only: require MFA of a client or group, exempt a client, or clear.
    pub async fn mfa_set_rule(&self, rule: &crate::mfa_policy::SetRule) -> Result<()> {
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/mfa/rules")
            .json(rule)
            .send()
            .await?;
        let _: serde_json::Value = self.handle(resp).await?;
        Ok(())
    }

    /// Admin-only: who must have MFA: the server's baseline, and the rules.
    pub async fn mfa_rules(&self) -> Result<serde_json::Value> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/mfa/rules")
            .send()
            .await?;
        self.handle(resp).await
    }

    /// Admin-only: clear another client's MFA so it can enroll afresh.
    pub async fn mfa_reset_client(&self, name: &str) -> Result<serde_json::Value> {
        let url = format!("/api/v1/clients/{}/mfa-reset", urlencoding_simple(name));
        let resp = self.req(reqwest::Method::POST, &url).send().await?;
        self.handle(resp).await
    }

    /// Admin-only: purge tombstoned secrets in the current domain. Returns
    /// the count deleted, the count of preserve_on_cleanup rows that were
    /// kept, and the names of every row that was removed.
    pub async fn cleanup(&self) -> Result<CleanupResponse> {
        let resp = self
            .req_in_domain(reqwest::Method::POST, "/api/v1/cleanup")
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn delete(&self, id_or_name: &str) -> Result<DeleteResponse> {
        let body = serde_json::json!({"resource_id": id_or_name, "confirm": true});
        let resp = self
            .req_in_domain(reqwest::Method::POST, "/api/v1/delete")
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn list(&self) -> Result<ListResources> {
        let resp = self
            .req_in_domain(reqwest::Method::GET, "/api/v1/list")
            .send()
            .await?;
        self.handle(resp).await
    }

    // Files

    pub async fn file_put(
        &self,
        name: &str,
        body: Vec<u8>,
        opts: &FilePutOpts<'_>,
    ) -> Result<FileSummary> {
        let url = format!("/api/v1/files/{}", urlencoding_simple(name));
        // Flags, the quorum and key ids ride as query params (the body is the
        // raw file). Key material and client names go in headers, below: a
        // URL ends up in logs, and the server refuses them there.
        let mut qs: Vec<(String, String)> = Vec::new();
        if self.domain != "default" {
            qs.push(("domain".into(), self.domain.clone()));
        }
        if opts.mfa_required {
            qs.push(("mfa_required".into(), "true".into()));
        }
        if opts.delete_on_read {
            qs.push(("delete_on_read".into(), "true".into()));
        }
        if let Some(n) = opts.max_reads {
            qs.push(("max_reads".into(), n.to_string()));
        }
        if opts.rotate_on_read {
            qs.push(("rotate_on_read".into(), "true".into()));
        }
        if opts.preserve_on_cleanup {
            qs.push(("preserve_on_cleanup".into(), "true".into()));
        }
        if opts.no_overwrite {
            qs.push(("no_overwrite".into(), "true".into()));
        }
        if opts.overwrite {
            qs.push(("overwrite".into(), "true".into()));
        }
        if let Some(k) = opts.quorum {
            qs.push(("quorum".into(), k.to_string()));
        }
        if opts.external {
            qs.push(("external".into(), "true".into()));
        }
        if opts.resident {
            qs.push(("resident".into(), "true".into()));
        }
        if opts.server_copy {
            qs.push(("server_copy".into(), "true".into()));
        }
        if let Some(k) = &opts.key_id {
            qs.push(("key_id".into(), k.clone()));
        }
        if let Some(k) = &opts.rotates {
            qs.push(("rotates".into(), k.clone()));
        }
        let mut rb = self.req(reqwest::Method::PUT, &url).query(&qs).body(body);
        if let Some(m) = opts.mime {
            rb = rb.header(reqwest::header::CONTENT_TYPE, m);
        }
        if !opts.signatories.is_empty() {
            rb = rb.header(
                crate::server::SIGNATORIES_HEADER,
                sensitive_header(&crate::server::encode_signatories_header(&opts.signatories))?,
            );
        }
        if let Some(m) = &opts.external_meta {
            rb = rb.header(crate::server::EXTERNAL_META_HEADER, sensitive_header(m)?);
        }
        if let Some(kc) = &opts.key_component {
            rb = rb.header(crate::server::KEY_COMPONENT_HEADER, sensitive_header(kc)?);
        }
        let resp = rb.send().await?;
        self.handle(resp).await
    }

    /// Download a file (optionally presenting an approved K-of-N request id),
    /// returning the full [`FileDownload`] including the resident key component.
    /// `held_key` names the key id this client holds for the file (`"none"`
    /// for none), so the server can answer `KeyNeeded` before the read counts
    /// if it's the wrong one; `None` sends no header.
    pub async fn file_get_holding(
        &self,
        name: &str,
        request_id: Option<&str>,
        held_key: Option<&str>,
    ) -> Result<FileDownload> {
        let url = format!("/api/v1/files/{}", urlencoding_simple(name));
        let mut rb = self.req_in_domain(reqwest::Method::GET, &url);
        if let Some(rid) = request_id {
            rb = rb.header("X-Blackbook-Request-Id", rid);
        }
        if let Some(k) = held_key {
            rb = rb.header(crate::share_api::HELD_KEY_HEADER, k);
        }
        let resp = rb.send().await?;
        self.handle_download(resp).await
    }

    /// Download an external file this client sealed, to rotate its key
    /// `key_id`: a read the server doesn't count against the file's limits.
    pub async fn file_get_rotating(&self, name: &str, key_id: &str) -> Result<FileDownload> {
        let url = format!("/api/v1/files/{}", urlencoding_simple(name));
        let resp = self
            .req_in_domain(reqwest::Method::GET, &url)
            .header(crate::share_api::ROTATE_HEADER, key_id)
            .send()
            .await?;
        self.handle_download(resp).await
    }

    pub async fn file_delete(&self, name: &str) -> Result<serde_json::Value> {
        let url = format!("/api/v1/files/{}", urlencoding_simple(name));
        let resp = self
            .req_in_domain(reqwest::Method::DELETE, &url)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn file_list(&self) -> Result<FileList> {
        let resp = self
            .req_in_domain(reqwest::Method::GET, "/api/v1/files")
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn file_rotate(&self, name: &str) -> Result<serde_json::Value> {
        let url = format!("/api/v1/files/{}/rotate", urlencoding_simple(name));
        let resp = self
            .req_in_domain(reqwest::Method::POST, &url)
            .send()
            .await?;
        self.handle(resp).await
    }

    // Domains

    pub async fn create_domain(
        &self,
        name: &str,
        description: Option<&str>,
    ) -> Result<serde_json::Value> {
        let body = serde_json::json!({"name": name, "description": description});
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/domains")
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn list_domains(&self) -> Result<DomainList> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/domains")
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn add_domain_member(
        &self,
        domain: &str,
        client_name: &str,
        role: &str,
    ) -> Result<serde_json::Value> {
        let body = serde_json::json!({"client_name": client_name, "role": role});
        let url = format!("/api/v1/domains/{}/members", urlencoding_simple(domain));
        let resp = self
            .req(reqwest::Method::POST, &url)
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn list_domain_members(&self, domain: &str) -> Result<MemberList> {
        let url = format!("/api/v1/domains/{}/members", urlencoding_simple(domain));
        let resp = self.req(reqwest::Method::GET, &url).send().await?;
        self.handle(resp).await
    }

    pub async fn remove_domain_member(
        &self,
        domain: &str,
        client_name: &str,
    ) -> Result<serde_json::Value> {
        let url = format!(
            "/api/v1/domains/{}/members/{}",
            urlencoding_simple(domain),
            urlencoding_simple(client_name)
        );
        let resp = self.req(reqwest::Method::DELETE, &url).send().await?;
        self.handle(resp).await
    }

    // Clients / ACL / Audit

    pub async fn create_client(
        &self,
        name: &str,
        role: &str,
        ttl_days: Option<i64>,
    ) -> Result<NewClient> {
        let body = serde_json::json!({"name": name, "role": role, "ttl_days": ttl_days});
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/clients")
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn rotate_my_or_client(
        &self,
        name: &str,
        ttl_days: Option<i64>,
    ) -> Result<NewClient> {
        let url = format!("/api/v1/clients/{}/rotate", urlencoding_simple(name));
        let body = serde_json::json!({"ttl_days": ttl_days});
        let resp = self
            .req(reqwest::Method::POST, &url)
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn list_clients(&self) -> Result<ClientList> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/clients")
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn revoke_client(&self, name: &str) -> Result<serde_json::Value> {
        let url = format!("/api/v1/clients/{}/revoke", urlencoding_simple(name));
        let resp = self.req(reqwest::Method::POST, &url).send().await?;
        self.handle(resp).await
    }

    pub async fn grant_acl(
        &self,
        pattern: &str,
        actions: &[&str],
        opts: GrantOpts,
    ) -> Result<serde_json::Value> {
        let actions: Vec<String> = actions.iter().map(|s| (*s).to_string()).collect();
        let body = serde_json::json!({
            "client_name":     opts.client_name,
            "group_domain":    opts.group_domain,
            "domain":          opts.domain,
            "resource_pattern": pattern,
            "actions":         actions,
            "expires_at":      opts.expires_at,
            "not_before":      opts.not_before,
            "max_uses":        opts.max_uses,
            "rate_max":        opts.rate_max,
            "rate_period_secs": opts.rate_period_secs,
            "schedule":        opts.schedule,
        });
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/acl")
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn list_acl(&self) -> Result<AclList> {
        let resp = self.req(reqwest::Method::GET, "/api/v1/acl").send().await?;
        self.handle(resp).await
    }

    pub async fn revoke_acl(&self, id: &str) -> Result<serde_json::Value> {
        let url = format!("/api/v1/acl/{id}");
        let resp = self.req(reqwest::Method::DELETE, &url).send().await?;
        self.handle(resp).await
    }

    pub async fn audit(&self, limit: i64) -> Result<AuditList> {
        let url = format!("/api/v1/audit?limit={limit}");
        let resp = self.req(reqwest::Method::GET, &url).send().await?;
        self.handle(resp).await
    }

    /// Verify the audit log: hash chain, archive anchor, head checkpoint.
    /// Returns the server's verdict as a raw JSON value: `{ok: true,
    /// verified_through: N, anchor_through_id, head_checkpoint}` or `{ok:
    /// false, verified_through: N, first_bad_id (if a row), reason: "…"}`.
    pub async fn audit_verify(&self) -> Result<serde_json::Value> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/audit/verify")
            .send()
            .await?;
        self.handle(resp).await
    }

    /// Accept the latest archive anchor without proof (admin; audited).
    pub async fn audit_accept_anchor(&self) -> Result<serde_json::Value> {
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/audit/anchor/accept")
            .send()
            .await?;
        self.handle(resp).await
    }

    /// Archive old audit rows to a compressed, encrypted, chain-verifiable file
    /// on the server's data volume. One of `keep_last`/`before` is required.
    pub async fn audit_archive(
        &self,
        keep_last: Option<i64>,
        before: Option<&str>,
        prune: bool,
    ) -> Result<serde_json::Value> {
        let mut qs: Vec<(String, String)> = vec![("prune".into(), prune.to_string())];
        if let Some(k) = keep_last {
            qs.push(("keep_last".into(), k.to_string()));
        }
        if let Some(b) = before {
            qs.push(("before".into(), b.to_string()));
        }
        let resp = self
            .req(reqwest::Method::POST, "/api/v1/audit/archive")
            .query(&qs)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn audit_archive_verify(&self, file: &str) -> Result<serde_json::Value> {
        let url = format!(
            "/api/v1/audit/archive/verify?file={}",
            urlencoding_simple(file)
        );
        let resp = self.req(reqwest::Method::GET, &url).send().await?;
        self.handle(resp).await
    }

    pub async fn audit_archives(&self) -> Result<serde_json::Value> {
        let resp = self
            .req(reqwest::Method::GET, "/api/v1/audit/archives")
            .send()
            .await?;
        self.handle(resp).await
    }

    // Managed keys

    /// Create a managed key; `import_b64` imports existing material (BYOK).
    pub async fn key_create(
        &self,
        name: &str,
        key_type: &str,
        mfa_required: bool,
        import_b64: Option<&str>,
    ) -> Result<KeySummary> {
        let body = serde_json::json!({
            "name": name, "key_type": key_type, "mfa_required": mfa_required,
            "import_material": import_b64,
        });
        let resp = self
            .req_in_domain(reqwest::Method::POST, "/api/v1/keys")
            .json(&body)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn key_list(&self) -> Result<KeyList> {
        let resp = self
            .req_in_domain(reqwest::Method::GET, "/api/v1/keys")
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn key_show(&self, name: &str) -> Result<KeySummary> {
        let url = format!("/api/v1/keys/{}", urlencoding_simple(name));
        let resp = self
            .req_in_domain(reqwest::Method::GET, &url)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn key_jwks(&self, name: &str) -> Result<serde_json::Value> {
        let url = format!("/api/v1/keys/{}/jwks", urlencoding_simple(name));
        let resp = self
            .req_in_domain(reqwest::Method::GET, &url)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn key_rotate(&self, name: &str) -> Result<KeySummary> {
        let url = format!("/api/v1/keys/{}/rotate", urlencoding_simple(name));
        let resp = self
            .req_in_domain(reqwest::Method::POST, &url)
            .send()
            .await?;
        self.handle(resp).await
    }

    pub async fn key_delete(&self, name: &str) -> Result<serde_json::Value> {
        let url = format!("/api/v1/keys/{}", urlencoding_simple(name));
        let resp = self
            .req_in_domain(reqwest::Method::DELETE, &url)
            .send()
            .await?;
        self.handle(resp).await
    }

    /// Run an operation on a managed key: `op` is `encrypt`, `decrypt`,
    /// `datakey`, `sign`, `hmac`, `verify`, `token` or `token/verify`, and
    /// `body` is that endpoint's JSON request (binary fields base64).
    pub async fn key_op(
        &self,
        name: &str,
        op: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let url = format!("/api/v1/keys/{}/{op}", urlencoding_simple(name));
        let resp = self
            .req_in_domain(reqwest::Method::POST, &url)
            .json(body)
            .send()
            .await?;
        self.handle(resp).await
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeyVersionView {
    pub version: i32,
    pub created_at: String,
    #[serde(default)]
    pub public_key: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeySummary {
    pub name: String,
    pub key_type: String,
    pub latest_version: i32,
    #[serde(default)]
    pub mfa_required: bool,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<KeyVersionView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_pem: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeyList {
    pub keys: Vec<KeySummary>,
    pub count: usize,
}

/// The TLS policy for every connection to a Blackbook server, REST calls and
/// the tunnel WebSocket alike:
/// - TLS 1.3 only.
/// - Key exchange: the hybrid post-quantum X25519MLKEM768 only, so recorded
///   traffic can't be decrypted later by a quantum computer. There is no
///   classical fallback: a server without it (built on OpenSSL < 3.5) fails
///   the handshake.
/// - The server's chain must lead to `ca_pem`, the profile's pinned Blackbook
///   CA. No public roots are trusted.
/// - The profile's mTLS client identity, if it has one. The private key's DER
///   copy is wiped as soon as aws-lc has loaded it.
fn tls_config(
    ca_pem: &str,
    cert_pem: Option<&str>,
    key_pem: Option<&str>,
) -> Result<rustls::ClientConfig> {
    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use std::sync::Arc;

    let bad =
        |what: &str, e: &dyn std::fmt::Display| ClientError::TlsConfig(format!("{what}: {e}"));

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];

    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots
            .add(cert.map_err(|e| bad("ca cert", &e))?)
            .map_err(|e| bad("ca cert", &e))?;
    }
    if roots.is_empty() {
        return Err(ClientError::TlsConfig(
            "ca cert: no certificate in the profile's CA PEM".into(),
        ));
    }

    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| bad("tls", &e))?
        .with_root_certificates(roots);
    let mut config = match (cert_pem, key_pem) {
        (Some(cert), Some(key)) => {
            let chain = CertificateDer::pem_slice_iter(cert.as_bytes())
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| bad("client cert", &e))?;
            let mut key =
                PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|e| bad("client key", &e))?;
            let signer = aws_lc_rs::sign::any_supported_type(&key);
            key.zeroize();
            let identity = CertifiedKey::new(chain, signer.map_err(|e| bad("client key", &e))?);
            identity
                .keys_match()
                .map_err(|e| bad("client identity", &e))?;
            builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(identity)))
        }
        _ => builder.with_no_client_auth(),
    };
    // reqwest is built without HTTP/2, and the tunnel's WebSocket upgrade
    // needs HTTP/1.1 anyway.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Names the server to reach in place of a loopback address; see
/// [`redirect_loopback`]. `scripts/bbk` sets it when it runs the CLI in a
/// container next to a local server.
const LOOPBACK_SERVER_ENV: &str = "BLACKBOOK_LOOPBACK_SERVER";

/// If `server` points at a loopback address (`127.0.0.0/8`, `::1`, or
/// `localhost`) and `alias` names a `host[:port]` (or a full URL), return the
/// URL with that host, and that port if one is given, in its place.
///
/// Bundles name `https://127.0.0.1:8443` by default, which is right on the
/// server's host but means the container itself when the CLI runs in Docker.
/// Swapping the address is safe: the server is still authenticated against the
/// profile's pinned CA, so its certificate must name the new host.
fn redirect_loopback(server: &str, alias: Option<&str>) -> String {
    let server = server.trim_end_matches('/');
    let Some(alias) = alias.map(str::trim).filter(|a| !a.is_empty()) else {
        return server.to_string();
    };
    let Ok(mut url) = reqwest::Url::parse(server) else {
        return server.to_string();
    };
    let loopback = match url.host_str() {
        Some("localhost") => true,
        Some(host) => host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    };
    if !loopback {
        return server.to_string();
    }
    let alias_url = if alias.contains("://") {
        alias.to_string()
    } else {
        format!("https://{alias}")
    };
    let target = match reqwest::Url::parse(&alias_url) {
        Ok(t) if t.host_str().is_some() => t,
        _ => {
            log::warn!("ignoring ${LOOPBACK_SERVER_ENV}={alias:?}: expected host[:port]");
            return server.to_string();
        }
    };
    if url.set_host(target.host_str()).is_err() {
        return server.to_string();
    }
    if let Some(port) = target.port() {
        let _ = url.set_port(Some(port));
    }
    url.as_str().trim_end_matches('/').to_string()
}

/// Percent-encode a path segment (handles spaces, slashes-in-name, etc.).
/// Pulled in-line to avoid yet another crate.
fn urlencoding_simple(s: &str) -> String {
    const ALLOWED: &[u8] = b"-_.~";
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || ALLOWED.contains(b) {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// A request header value marked sensitive, for key material and names:
/// `Debug` hides it, and HTTP/2 would never add it to its compression table.
/// An invalid value is refused here rather than sent; the error doesn't echo
/// it.
fn sensitive_header(value: &str) -> Result<reqwest::header::HeaderValue> {
    let mut v = reqwest::header::HeaderValue::from_str(value).map_err(|_| {
        ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "an upload header value is not valid ASCII",
        ))
    })?;
    v.set_sensitive(true);
    Ok(v)
}

#[cfg(test)]
mod upload_header_tests {
    use super::sensitive_header;

    #[test]
    fn sensitive_header_hides_its_value() {
        let v = sensitive_header("S2V5SGFsZg==").unwrap();
        assert!(v.is_sensitive());
        assert_eq!(v.to_str().unwrap(), "S2V5SGFsZg==");
        assert!(!format!("{v:?}").contains("S2V5"));
        assert!(sensitive_header("caf\u{e9}").is_err());
        assert!(sensitive_header("a\nb").is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        redirect_loopback, server_url_problem, tls_config, BlackbookClient, ClientError, Session,
    };
    use crate::tls::{issue_client_cert, issue_server_cert, Ca, CertBundle};
    use rustls::crypto::{aws_lc_rs, SupportedKxGroup};
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    use std::sync::Arc;

    /// A server for `localhost`, with a cert from `ca`, that requires a client
    /// cert from `ca` and offers only `groups` for key exchange.
    fn server(ca: &Ca, groups: Vec<&'static dyn SupportedKxGroup>) -> rustls::ServerConnection {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let provider = Arc::new(provider);
        let leaf = issue_server_cert(ca, &["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).unwrap())
            .unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(leaf.cert_pem.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(leaf.key_pem.as_bytes()).unwrap(),
            )
            .unwrap();
        rustls::ServerConnection::new(Arc::new(config)).unwrap()
    }

    fn client(ca_pem: &str, id: &CertBundle) -> rustls::ClientConnection {
        let config = tls_config(ca_pem, Some(&id.cert_pem), Some(&id.key_pem)).unwrap();
        rustls::ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap()
    }

    /// Run the handshake in memory; the first side to fail returns its error.
    fn handshake(
        c: &mut rustls::ClientConnection,
        s: &mut rustls::ServerConnection,
    ) -> Result<(), rustls::Error> {
        let mut buf = Vec::new();
        for _ in 0..10 {
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(());
            }
            buf.clear();
            c.write_tls(&mut buf).unwrap();
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                s.read_tls(&mut rd).unwrap();
                s.process_new_packets()?;
            }
            buf.clear();
            s.write_tls(&mut buf).unwrap();
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                c.read_tls(&mut rd).unwrap();
                c.process_new_packets()?;
            }
        }
        panic!("handshake did not finish");
    }

    #[test]
    fn tls_negotiates_hybrid_pq_with_client_identity() {
        let ca = Ca::generate().unwrap();
        let alice = issue_client_cert(&ca, "alice", 1).unwrap();
        let (mut c, mut s) = (
            client(&ca.cert_pem, &alice),
            server(&ca, aws_lc_rs::ALL_KX_GROUPS.to_vec()),
        );
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(
            c.negotiated_key_exchange_group().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(
            s.peer_certificates().map(<[_]>::len),
            Some(1),
            "client cert presented"
        );
    }

    #[test]
    fn tls_refuses_classical_only_server() {
        let ca = Ca::generate().unwrap();
        let alice = issue_client_cert(&ca, "alice", 1).unwrap();
        let classical = vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ];
        let (mut c, mut s) = (client(&ca.cert_pem, &alice), server(&ca, classical));
        assert!(handshake(&mut c, &mut s).is_err());
    }

    /// Over a real connection, the CLI's message for that server says why
    /// instead of just "error sending request".
    #[tokio::test]
    async fn classical_only_server_error_explains_why() {
        let ca = Ca::generate().unwrap();
        let alice = issue_client_cert(&ca, "alice", 1).unwrap();
        let mut s = server(
            &ca,
            vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            assert!(s.complete_io(&mut sock).is_err());
        });
        let session = Session {
            server: format!("https://localhost:{port}"),
            token: Some("t".into()),
            cert_pem: Some(alice.cert_pem.clone()),
            key_pem: Some(alice.key_pem.clone()),
            ca_pem: Some(ca.cert_pem.clone()),
            cmk: None,
        };
        let err = BlackbookClient::from_session(&session)
            .unwrap()
            .health()
            .await
            .unwrap_err()
            .to_string();
        srv.join().unwrap();
        assert!(
            err.contains("HandshakeFailure") && err.contains("X25519MLKEM768"),
            "{err}"
        );
    }

    #[test]
    fn tls_refuses_server_from_another_ca() {
        let (ca, other) = (Ca::generate().unwrap(), Ca::generate().unwrap());
        let alice = issue_client_cert(&ca, "alice", 1).unwrap();
        let (mut c, mut s) = (
            client(&other.cert_pem, &alice),
            server(&ca, aws_lc_rs::ALL_KX_GROUPS.to_vec()),
        );
        let err = handshake(&mut c, &mut s).unwrap_err();
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(_)),
            "{err:?}"
        );
    }

    #[test]
    fn tls_config_policy_and_bad_material() {
        let ca = Ca::generate().unwrap();
        let (alice, bob) = (
            issue_client_cert(&ca, "alice", 1).unwrap(),
            issue_client_cert(&ca, "bob", 1).unwrap(),
        );
        let cfg = tls_config(&ca.cert_pem, None, None).unwrap();
        let groups: Vec<_> = cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups, [rustls::NamedGroup::X25519MLKEM768]);
        assert_eq!(cfg.alpn_protocols, [b"http/1.1".to_vec()]);
        assert!(!cfg.client_auth_cert_resolver.has_certs());
        assert!(
            tls_config(&ca.cert_pem, Some(&alice.cert_pem), Some(&alice.key_pem))
                .unwrap()
                .client_auth_cert_resolver
                .has_certs()
        );
        assert!(tls_config("not a pem", None, None).is_err(), "no CA");
        assert!(
            tls_config(&ca.cert_pem, Some(&alice.cert_pem), Some(&bob.key_pem)).is_err(),
            "key mismatch"
        );
        assert!(
            tls_config(&ca.cert_pem, Some(&alice.cert_pem), Some("junk")).is_err(),
            "bad key"
        );
    }

    #[test]
    fn profile_without_ca_is_refused() {
        let ca = Ca::generate().unwrap();
        let alice = issue_client_cert(&ca, "alice", 1).unwrap();
        let mut session = Session {
            server: "https://127.0.0.1:8443".into(),
            token: Some("t".into()),
            cert_pem: Some(alice.cert_pem.clone()),
            key_pem: Some(alice.key_pem.clone()),
            ca_pem: None,
            cmk: None,
        };
        assert!(BlackbookClient::from_session(&session).is_err());
        session.ca_pem = Some(ca.cert_pem.clone());
        assert!(BlackbookClient::from_session(&session).is_ok());
    }

    #[test]
    fn server_urls_must_be_https() {
        for ok in [
            "https://127.0.0.1:8443",
            "https://bb.example:8443/",
            "https://[::1]:8443",
            "HTTPS://Host:8443",
            " https://bb.example ",
        ] {
            assert_eq!(server_url_problem(ok), None, "{ok}");
        }
        for (bad, why) in [
            ("http://127.0.0.1:8443", "https://"),
            ("ws://bb.example:8443", "https://"),
            ("localhost:8443", "https://"),
            ("127.0.0.1:8443", "isn't a URL"),
            ("", "isn't a URL"),
            ("https://alice:pw@bb.example:8443", "user name or password"),
            ("https://alice@bb.example:8443", "user name or password"),
            ("https://bb.example:8443/?domain=x", "query or fragment"),
            ("https://bb.example:8443/#x", "query or fragment"),
        ] {
            let problem = server_url_problem(bad).unwrap_or_default();
            assert!(problem.contains(why), "{bad:?}: {problem:?}");
        }
    }

    /// A profile saved with a plain-HTTP URL by an older bbk sends nothing.
    #[test]
    fn profile_with_plain_http_server_is_refused() {
        let ca = Ca::generate().unwrap();
        let alice = issue_client_cert(&ca, "alice", 1).unwrap();
        let session = Session {
            server: "http://127.0.0.1:8443".into(),
            token: Some("t".into()),
            cert_pem: Some(alice.cert_pem.clone()),
            key_pem: Some(alice.key_pem.clone()),
            ca_pem: Some(ca.cert_pem.clone()),
            cmk: None,
        };
        let err = BlackbookClient::from_session(&session)
            .err()
            .expect("refused")
            .to_string();
        assert!(
            err.contains("https://") && err.contains("bbk login"),
            "{err}"
        );
    }

    /// A Blackbook server never redirects, so the client doesn't follow one:
    /// the caller gets the 302 itself, and nothing goes where it points.
    #[tokio::test]
    async fn redirects_are_not_followed() {
        use std::io::{Read, Write};
        let ca = Ca::generate().unwrap();
        let alice = issue_client_cert(&ca, "alice", 1).unwrap();
        let s = server(&ca, aws_lc_rs::ALL_KX_GROUPS.to_vec());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let mut tls = rustls::StreamOwned::new(s, sock);
            let mut req = Vec::new();
            let mut byte = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                tls.read_exact(&mut byte).unwrap();
                req.push(byte[0]);
            }
            tls.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/elsewhere\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            tls.flush().unwrap();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        });
        let session = Session {
            server: format!("https://localhost:{port}"),
            token: Some("t".into()),
            cert_pem: Some(alice.cert_pem.clone()),
            key_pem: Some(alice.key_pem.clone()),
            ca_pem: Some(ca.cert_pem.clone()),
            cmk: None,
        };
        let err = BlackbookClient::from_session(&session)
            .unwrap()
            .health()
            .await
            .unwrap_err();
        srv.join().unwrap();
        assert!(matches!(err, ClientError::Api { status: 302, .. }), "{err}");
    }

    #[test]
    fn loopback_redirect() {
        let alias = Some("blackbook-app:8443");
        // Unset or empty alias: unchanged (minus a trailing slash).
        assert_eq!(
            redirect_loopback("https://127.0.0.1:8443/", None),
            "https://127.0.0.1:8443"
        );
        assert_eq!(
            redirect_loopback("https://127.0.0.1:8443", Some(" ")),
            "https://127.0.0.1:8443"
        );
        // Every loopback spelling is redirected.
        for s in [
            "https://127.0.0.1:8443",
            "https://127.0.0.2:8443",
            "https://localhost:8443",
            "https://[::1]:8443",
        ] {
            assert_eq!(
                redirect_loopback(s, alias),
                "https://blackbook-app:8443",
                "{s}"
            );
        }
        // Anything else is left alone.
        for s in [
            "https://vault.example.com:8443",
            "https://10.0.0.5:8443",
            "https://blackbook-app:8443",
        ] {
            assert_eq!(redirect_loopback(s, alias), s);
        }
        // No port in the alias keeps the profile's; a path prefix survives;
        // a full URL works as the alias too.
        assert_eq!(
            redirect_loopback("https://localhost:9443", Some("bb")),
            "https://bb:9443"
        );
        assert_eq!(
            redirect_loopback("https://127.0.0.1:8443/bb", alias),
            "https://blackbook-app:8443/bb"
        );
        assert_eq!(
            redirect_loopback("https://127.0.0.1:8443", Some("https://bb:1234")),
            "https://bb:1234"
        );
        // A malformed alias is ignored rather than breaking the connection.
        assert_eq!(
            redirect_loopback("https://127.0.0.1:8443", Some("bad host:x")),
            "https://127.0.0.1:8443"
        );
    }
}
