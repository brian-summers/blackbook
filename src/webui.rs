//! Web console — a browser front-end that *is* the CLI.
//!
//! Design goal: as little new code as possible, and automatic consistency with
//! every future CLI change. So this does **not** re-implement any API. It serves
//! one page and a `POST /run` endpoint that executes *this very binary*
//! (`std::env::current_exe()`) with the words the user typed. Every command,
//! flag, completion, and behavior is therefore inherited from the CLI for free.
//!
//! It runs commands as whoever launched it, so it treats every request as
//! hostile until it proves otherwise:
//!
//! - **Launch token.** Each launch mints 256 random bits (OS CSPRNG) and prints
//!   them once, in the fragment of the address it shows
//!   (`http://127.0.0.1:8088/#token=…`). Browsers never send a fragment to the
//!   server; the page moves it into sessionStorage, strips it from the address
//!   bar, and sends it in the `X-Blackbook-Console-Token` header. Every route
//!   except the static page, its script and its style sheet requires it, and
//!   it is compared in constant time. It is never accepted from a query string
//!   or a cookie, and never logged.
//! - **Host and Origin.** A request must name a loopback host at the bound
//!   port (or the address the user deliberately bound), which defeats DNS
//!   rebinding. An `Origin`, when present, must be one of the same.
//! - **POST only** for every route that runs a command or returns data.
//! - **An allow-list decided on clap's own parse** of the command line (`vet`):
//!   nothing that starts a server or a long-running process, or changes the
//!   host's exposure or the console's own credentials.
//! - **Local paths stay in the working directory.** Every argument the CLI
//!   reads or writes as a local path must be relative, without `..`, drive
//!   letters, UNC prefixes or `:`, and must not lead out through a link.
//! - **A strict Content-Security-Policy** (scripts and styles from this origin
//!   only, no inline code, Trusted Types) on every response, and a page that
//!   builds its DOM with `textContent`, never from HTML strings.
//!
//! Passphrases travel in POST bodies and reach the child via the environment,
//! never on argv. No shell is ever invoked.

use actix_web::body::MessageBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use actix_web::http::Method;
use actix_web::middleware::{from_fn, Next};
use actix_web::{web, App, HttpResponse, HttpServer};
use clap::{ArgMatches, CommandFactory, FromArgMatches};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::any::TypeId;
use std::ffi::OsStr;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// The request header that carries the launch token.
const TOKEN_HEADER: &str = "x-blackbook-console-token";

/// Sent on every response. Scripts and styles come only from this origin (the
/// page has no inline code or style attributes), nothing may frame the page,
/// and Trusted Types makes any HTML-string DOM write throw.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

/// The static files, the only routes served without the token. They hold no
/// data: the page asks for everything through token-bearing POSTs.
const INDEX_HTML: &str = include_str!("webui/index.html");
const APP_JS: &str = include_str!("webui/app.js");
const APP_CSS: &str = include_str!("webui/app.css");
const PUBLIC_PATHS: &[&str] = &["/", "/app.js", "/app.css", "/favicon.ico"];

// ---------------------------------------------------------------------------
// Who may talk to the console
// ---------------------------------------------------------------------------

/// Per-launch state shared by every request.
struct Console {
    /// Random per launch. The token itself isn't kept: only its HMAC under
    /// this key, which `token_ok` recomputes for the presented value and
    /// compares in constant time.
    mac_key: [u8; 32],
    token_tag: Vec<u8>,
    /// Lowercase `host:port` values a request's Host may carry.
    hosts: Vec<String>,
    /// `http://host:port` values a request's Origin may carry.
    origins: Vec<String>,
    /// Where commands run, as given (handed to the child)...
    workdir: PathBuf,
    /// ...and, resolved, the bounds every local path must stay within.
    jail: Jail,
}

/// Where a command's local paths may lead: inside `root`, and never into
/// one of the `deny` trees (`~/.bbk`, as written and as resolved).
struct Jail {
    root: PathBuf,
    deny: Vec<PathBuf>,
}

#[derive(Debug, PartialEq)]
enum Denied {
    Host,
    Origin,
    Token,
}

impl Denied {
    fn response(&self) -> HttpResponse {
        match self {
            Denied::Host => HttpResponse::Forbidden()
                .content_type("text/plain; charset=utf-8")
                .body(
                    "This console answers only at the loopback address it printed (Host refused).",
                ),
            Denied::Origin => HttpResponse::Forbidden()
                .content_type("text/plain; charset=utf-8")
                .body("Requests from other sites are refused (Origin refused)."),
            Denied::Token => HttpResponse::Unauthorized().json(serde_json::json!({
                "ok": false,
                "error": "console token missing or wrong: open the address `bbk web` printed \
                          (it ends in #token=…)",
            })),
        }
    }
}

impl Console {
    fn new(token: &str, hosts: Vec<String>, workdir: PathBuf, jail: Jail) -> Self {
        use rand::RngCore;
        let mut mac_key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut mac_key);
        let token_tag = Self::tag(&mac_key, token.as_bytes());
        let origins = hosts.iter().map(|h| format!("http://{h}")).collect();
        Console {
            mac_key,
            token_tag,
            hosts,
            origins,
            workdir,
            jail,
        }
    }

    /// HMAC takes any key length; were that ever to fail, the empty tag
    /// matches nothing and every token is refused.
    fn tag(key: &[u8], msg: &[u8]) -> Vec<u8> {
        let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(key) else {
            return Vec::new();
        };
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    }

    /// Constant time: the presented value is MACed and the tags compared with
    /// `verify_slice`, so neither its length nor its content shows in timing.
    fn token_ok(&self, presented: Option<&[u8]>) -> bool {
        let Some(presented) = presented else {
            return false;
        };
        let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(&self.mac_key) else {
            return false;
        };
        mac.update(presented);
        mac.verify_slice(&self.token_tag).is_ok()
    }

    fn host_ok(&self, host: &str) -> bool {
        let host = host.trim().to_ascii_lowercase();
        self.hosts.contains(&host)
    }

    /// Decide whether a request may proceed. Host first (anti-rebinding), then
    /// Origin and Fetch metadata (cross-site), then the token unless the
    /// request is a GET of one of the static files.
    fn admit(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        authority: Option<&str>,
    ) -> Result<(), Denied> {
        // Exactly one Host header, and it must be one we answer to. An
        // absolute-form request target carries its own authority, which then
        // has to pass as well.
        let mut hosts = headers.get_all(header::HOST);
        let host = match (hosts.next(), hosts.next()) {
            (Some(h), None) => h.to_str().map_err(|_| Denied::Host)?,
            _ => return Err(Denied::Host),
        };
        if !self.host_ok(host) || authority.is_some_and(|a| !self.host_ok(a)) {
            return Err(Denied::Host);
        }

        for origin in headers.get_all(header::ORIGIN) {
            let origin = origin.to_str().map_err(|_| Denied::Origin)?;
            let origin = origin.trim().to_ascii_lowercase();
            if !self.origins.contains(&origin) {
                return Err(Denied::Origin);
            }
        }
        if let Some(site) = headers.get("sec-fetch-site") {
            if matches!(site.to_str(), Ok("cross-site" | "same-site") | Err(_)) {
                return Err(Denied::Origin);
            }
        }

        if *method == Method::GET && PUBLIC_PATHS.contains(&path) {
            return Ok(());
        }
        let mut tokens = headers.get_all(TOKEN_HEADER);
        let presented = match (tokens.next(), tokens.next()) {
            (Some(t), None) => Some(t.as_bytes()),
            _ => None,
        };
        if self.token_ok(presented) {
            Ok(())
        } else {
            Err(Denied::Token)
        }
    }
}

fn harden_headers(h: &mut HeaderMap) {
    for (name, value) in [
        ("content-security-policy", CSP),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        h.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
}

/// Every request passes through here, unknown routes included, so a route
/// added later is protected without having to remember to be.
async fn guard(
    req: ServiceRequest,
    next: Next<impl MessageBody + 'static>,
) -> Result<ServiceResponse, actix_web::Error> {
    let verdict = match req.app_data::<web::Data<Console>>() {
        Some(c) => c.admit(
            req.method(),
            req.path(),
            req.headers(),
            req.uri().authority().map(|a| a.as_str()),
        ),
        None => Err(Denied::Token),
    };
    let mut res = match verdict {
        // No clone of the request may be alive while the router runs: actix
        // sets the route's match info through `Rc::get_mut` and panics if
        // the request is shared, which drops the connection. An error the
        // inner services didn't turn into a response themselves goes to
        // actix to render (handlers' errors already arrive as responses).
        Ok(()) => match next.call(req).await {
            Ok(res) => res.map_into_boxed_body(),
            Err(e) => return Err(e),
        },
        Err(denied) => req.into_response(denied.response()),
    };
    harden_headers(res.headers_mut());
    Ok(res)
}

/// The `host:port` values a request may name. Loopback by name and address
/// always; the name given to `--bind` too when it's a name of its own (which
/// [`bind_problem`] lets through only if it resolves to loopback alone). A
/// wildcard bind (`0.0.0.0`, `[::]`: the Docker wrapper) adds nothing, because
/// a browser names the published loopback port. Each address actually bound
/// is allowed as a literal too, since that's what the printed URL names.
fn allowed_hosts(bind_host: &str, bound: &[SocketAddr]) -> Vec<String> {
    let bare = bind_bare(bind_host);
    let mut names: Vec<String> = vec!["127.0.0.1".into(), "localhost".into(), "[::1]".into()];
    if !is_wildcard(&bare) && !is_loopback(&bare) {
        names.push(if bare.contains(':') {
            format!("[{bare}]")
        } else {
            bare.clone()
        });
    }
    let mut hosts = Vec::new();
    let mut add = |name: &str, port: u16| {
        let h = format!("{name}:{port}");
        if !hosts.contains(&h) {
            hosts.push(h);
        }
        // Browsers leave out the default port.
        if port == 80 && !hosts.iter().any(|x| x == name) {
            hosts.push(name.to_string());
        }
    };
    for addr in bound {
        for n in &names {
            add(n, addr.port());
        }
        if !addr.ip().is_unspecified() {
            add(&ip_literal(addr.ip()), addr.port());
        }
    }
    hosts
}

/// An IP as it appears in a URL or Host header (`[…]` around IPv6).
fn ip_literal(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// The host part of `--bind`, lowercase, without IPv6 brackets.
fn bind_bare(bind_host: &str) -> String {
    bind_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn is_wildcard(bare: &str) -> bool {
    matches!(bare, "" | "0.0.0.0" | "::")
}

fn is_loopback(bare: &str) -> bool {
    matches!(bare, "localhost" | "::1")
        || bare
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.is_loopback())
}

/// Why the console won't listen on `addrs`, what `--bind`'s host resolved
/// to, or `None` if it will.
///
/// It speaks plain HTTP, so it listens only where its traffic stays on this
/// machine. On a network address the launch token, profile passphrases, and
/// every command and its answer would cross the network unencrypted. So:
/// - loopback addresses, given as such or as a name that resolves to nothing
///   else;
/// - every interface (`0.0.0.0`, `[::]`) only `in_container`. That is how the
///   Docker wrapper runs it, with the port published on the host's loopback
///   alone, and it still answers only requests that name a loopback address.
fn bind_problem(bind_host: &str, addrs: &[SocketAddr], in_container: bool) -> Option<String> {
    const FORWARD: &str = "To use the console from another machine, forward its port over SSH \
                           (`ssh -L 8088:127.0.0.1:8088 HOST`) and open the address it prints.";
    if is_wildcard(&bind_bare(bind_host)) {
        return (!in_container).then(|| {
            format!(
                "the console speaks plain HTTP, so it listens on every interface only inside \
                 a container, as the Docker wrapper runs it, where the port is published on \
                 the host's loopback alone. Bind 127.0.0.1 instead. {FORWARD}"
            )
        });
    }
    let off: Vec<String> = addrs
        .iter()
        .filter(|a| !a.ip().is_loopback())
        .map(|a| a.ip().to_string())
        .collect();
    (!off.is_empty()).then(|| {
        format!(
            "the console speaks plain HTTP, so it listens only on loopback (127.0.0.1, ::1, \
             localhost), not on {}. {FORWARD}",
            off.join(", ")
        )
    })
}

/// Whether this process runs in a container. Docker and Podman each leave a
/// marker file at the root.
pub(crate) fn in_container() -> bool {
    cfg!(target_os = "linux")
        && (std::path::Path::new("/.dockerenv").exists()
            || std::path::Path::new("/run/.containerenv").exists())
}

/// The console's origin, naming the literal IP it bound, never a name that
/// could resolve to some other listener (another user's on `127.0.0.1`
/// while the console holds `[::1]`, say). A wildcard bind prints `127.0.0.1`,
/// which is how the Docker wrapper's published port is reached.
fn console_origin(bind_host: &str, bound: SocketAddr) -> String {
    let host = if is_wildcard(&bind_bare(bind_host)) || bound.ip().is_unspecified() {
        "127.0.0.1".to_string()
    } else {
        ip_literal(bound.ip())
    };
    format!("http://{host}:{}", bound.port())
}

/// The address to open, the token in its fragment (browsers never send it).
fn launch_url(bind_host: &str, bound: SocketAddr, token: &str) -> String {
    format!("{}/#token={token}", console_origin(bind_host, bound))
}

/// Bind every address `bind` names, or none: a partial bind would leave the
/// rest of the name (say `127.0.0.1` of `localhost`) to whoever holds it.
fn bind_all(addrs: &[SocketAddr]) -> std::io::Result<Vec<std::net::TcpListener>> {
    if addrs.is_empty() {
        return Err(std::io::Error::other("the bind address names no address"));
    }
    addrs
        .iter()
        .map(|a| {
            std::net::TcpListener::bind(a).map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!("cannot bind {a}: {e} (the console binds every address it's given, or none)"),
                )
            })
        })
        .collect()
}

/// 256 bits from the OS CSPRNG, hex-encoded.
fn mint_token() -> Zeroizing<String> {
    use rand::RngCore;
    let mut b = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(b.as_mut_slice());
    Zeroizing::new(hex::encode(b.as_slice()))
}

// ---------------------------------------------------------------------------
// What the console may run
// ---------------------------------------------------------------------------

/// A command line the console has agreed to run. Only `vet` (and the fixed
/// completion call) make one, so nothing reaches `spawn_bbk` unchecked.
struct Vetted(Vec<String>);

enum Vet {
    Run(Vetted),
    /// Answered without running anything: help, version, or a usage error,
    /// exactly as clap renders it.
    Reply {
        stdout: String,
        stderr: String,
        code: i32,
    },
    Refuse(String),
}

/// Parse `argv` with the CLI's own clap definition and decide on the parsed
/// subcommand, never on a guess at which word is the subcommand.
fn vet(argv: &[String], jail: &Jail) -> Vet {
    let mut cmd = crate::Cli::command();
    cmd.build();
    let words = std::iter::once("bbk".to_string()).chain(argv.iter().cloned());
    let matches = match cmd.clone().try_get_matches_from(words) {
        Ok(m) => m,
        Err(e) => return clap_reply(&e),
    };
    let cli = match crate::Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => return clap_reply(&e),
    };
    // Only `server` and `health` read a database URL, and an arbitrary one is
    // a connection to wherever the caller likes.
    if matches.value_source("database_url") == Some(clap::parser::ValueSource::CommandLine) {
        return Vet::Refuse("--database-url is for the server, not the console.".into());
    }
    if let Some(why) = refusal(&cli.command, &matches) {
        return Vet::Refuse(why.into());
    }
    if let Err(e) = check_args(&cmd, &matches, &mut Vec::new(), jail) {
        return Vet::Refuse(e);
    }
    Vet::Run(Vetted(argv.to_vec()))
}

fn clap_reply(e: &clap::Error) -> Vet {
    let text = e.render().to_string();
    if e.use_stderr() {
        Vet::Reply {
            stdout: String::new(),
            stderr: text,
            code: e.exit_code(),
        }
    } else {
        Vet::Reply {
            stdout: text,
            stderr: String::new(),
            code: 0,
        }
    }
}

/// The allow-list. Every subcommand is named, so a new one fails to compile
/// until someone decides whether the console may run it.
///
/// Refused, and why:
/// - `server`, `web`, `mcp`, `tunnel …`, `sync --watch`, `get`/`file get
///   --wait`: they start servers, listeners or processes that outlive the
///   request (tunnels also open connections for a peer to any address);
/// - `sync --auto …`: turns on key sending that follows every later command,
///   from any process using the profile;
/// - `login`, `logout`, `passphrase`, `profile rm`: add, replace, re-seal or
///   delete the credentials the console itself runs on;
/// - `reset`: deletes every profile on this machine, and all else bbk keeps
///   here, beyond undoing;
/// - `unlock`: caches the profile key for every process on this host (the
///   console sends the passphrase with each command instead);
/// - `profile use`, `domain use NAME|--clear`: change which identity or
///   domain every later `bbk` (including `bbk mcp` started without `-P`)
///   uses; the console has its own selectors for both;
/// - `health`, `rekey-dek`: server maintenance, which reads the database URL
///   and master-key provider from the environment;
/// - `__complete`: internal; `/complete` calls it with a fixed shape.
fn refusal(command: &crate::Commands, m: &ArgMatches) -> Option<&'static str> {
    use crate::Commands as C;
    use crate::{DomainCmd, FileCmd, ProfileCmd};
    match command {
        C::Server { .. } => Some("`server` starts the API server; run it on its own."),
        C::Web { .. } => Some("`web` would start another console."),
        C::Mcp { .. } => {
            Some("`mcp` is a long-running server for AI agents; start it from your MCP client.")
        }
        C::Tunnel(_) => Some(
            "`tunnel` opens listeners and connections that outlive the request; run it in a terminal.",
        ),
        C::Health | C::RekeyDek { .. } | C::MfaRecover { .. } | C::RotateCa { .. } => {
            Some("server maintenance isn't run from the console.")
        }
        C::Login { .. } | C::Logout | C::Passphrase { .. } => Some(
            "the console doesn't change the credentials it runs on; run this in a terminal.",
        ),
        C::Reset { .. } => Some(
            "`reset` deletes every profile on this machine, and can't be undone; run it in a \
             terminal.",
        ),
        C::Unlock { .. } => Some(
            "`unlock` caches your profile key for every process on this machine. The console \
             sends the passphrase with each command instead (🔑 passphrases).",
        ),
        C::Profile(p) => match p {
            ProfileCmd::Ls | ProfileCmd::Show { .. } => None,
            ProfileCmd::Use { .. } => Some(
                "`profile use` changes the profile every other bbk process uses; pick one with \
                 the console's profile selector instead.",
            ),
            ProfileCmd::Rm { .. } => Some(
                "the console doesn't change the credentials it runs on; run this in a terminal.",
            ),
        },
        C::Domain(DomainCmd::Use { name, clear }) if name.is_some() || *clear => Some(
            "`domain use` changes where every later command lands; pick a domain with the \
             console's selector, or pass -D.",
        ),
        C::Get { wait: true, .. } | C::File(FileCmd::Get { wait: true, .. }) => Some(
            "--wait blocks until the request is approved; run it in a terminal, or pass \
             --request-id once it is.",
        ),
        C::Sync(_) => sync_refusal(m),
        C::Complete { .. } => Some("`__complete` is internal."),
        #[cfg(unix)]
        C::UnlockAgent { .. } => Some("`__unlock-agent` is internal."),
        C::Lock
        | C::Whoami
        | C::Completions { .. }
        | C::Put { .. }
        | C::Get { .. }
        | C::Ls { .. }
        | C::Rm { .. }
        | C::Rekey { .. }
        | C::File(_)
        | C::Key(_)
        | C::Crypto(_)
        | C::Share(_)
        | C::Client(_)
        | C::Acl(_)
        | C::Domain(_)
        | C::Mfa(_)
        | C::Approve { .. }
        | C::Requests { .. }
        | C::Grants(_)
        | C::Audit { .. }
        | C::Cleanup => None,
    }
}

/// `sync` once, `--yes`, `--dry-run` and `--to` are fine; `--watch` runs
/// until stopped and `--auto` changes what every later command does. If the
/// options can't be read (renamed, say), refuse.
fn sync_refusal(m: &ArgMatches) -> Option<&'static str> {
    const UNREADABLE: &str = "the console couldn't read sync's options, so it won't run it.";
    let Some(s) = m.subcommand_matches("sync") else {
        return Some(UNREADABLE);
    };
    let watch = match s.try_get_one::<bool>("watch") {
        Ok(w) => w.copied().unwrap_or(false),
        Err(_) => return Some(UNREADABLE),
    };
    let auto = match s.try_contains_id("auto") {
        Ok(a) => a,
        Err(_) => return Some(UNREADABLE),
    };
    if watch {
        Some("`sync --watch` keeps running until stopped; run it in a terminal.")
    } else if auto {
        Some(
            "`sync --auto` changes what every later command does; set it in a terminal \
             (`bbk sync --auto` shows the setting).",
        )
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Local paths
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Clone, Copy)]
enum ArgKind {
    /// Read or written as a local file or directory.
    LocalPath,
    /// Names a saved profile: `~/.bbk/profiles/<name>.json`.
    ProfileName,
    Other,
}

/// Arguments typed `String` whose value the CLI nevertheless opens as a local
/// path, as (subcommand path, arg id). Arguments typed `PathBuf` are found
/// from their type and need no entry; `tests::every_string_argument_is_classified`
/// fails when a new `String` argument appears without being placed here or
/// declared not to be a path.
const STRING_PATHS: &[(&str, &str)] = &[
    ("login", "bundle"),
    // "base64/hex, or a PEM / JWK / keygen file"
    ("crypto verify", "public_key"),
    ("crypto token verify", "public_key"),
];

/// Arguments that name a saved profile. `""` is the root (the global `-P`).
const PROFILE_NAMES: &[(&str, &str)] = &[
    ("", "profile"),
    ("profile use", "name"),
    ("profile show", "name"),
    ("profile rm", "name"),
];

/// (subcommand, arg, unless): `arg` becomes the local output path when
/// `unless` is absent. `file get NAME` with no PATH writes to `./NAME`.
const OUTPUT_DEFAULTS_TO: &[(&str, &str, &str)] = &[("file get", "name", "path")];

fn classify(cmd_path: &str, arg: &clap::Arg) -> ArgKind {
    if arg.get_value_parser().type_id() == TypeId::of::<PathBuf>() {
        return ArgKind::LocalPath;
    }
    // A global argument is copied into every subcommand; it is listed once,
    // under the root.
    let key = (
        if arg.is_global_set() { "" } else { cmd_path },
        arg.get_id().as_str(),
    );
    if STRING_PATHS.contains(&key) {
        ArgKind::LocalPath
    } else if PROFILE_NAMES.contains(&key) {
        ArgKind::ProfileName
    } else {
        ArgKind::Other
    }
}

/// Check every path and profile-name value along the parsed subcommand chain.
fn check_args(
    cmd: &clap::Command,
    m: &ArgMatches,
    chain: &mut Vec<String>,
    jail: &Jail,
) -> Result<(), String> {
    let here = chain.join(" ");
    for arg in cmd.get_arguments() {
        let kind = classify(&here, arg);
        if kind == ArgKind::Other {
            continue;
        }
        for v in raw_values(m, arg.get_id().as_str())? {
            let checked = match kind {
                ArgKind::LocalPath => confine_path(v, jail),
                ArgKind::ProfileName => check_profile_name(v),
                ArgKind::Other => Ok(()),
            };
            checked.map_err(|e| format!("{}: {e}", arg_label(arg)))?;
        }
    }
    for &(at, id, unless) in OUTPUT_DEFAULTS_TO {
        if at == here && raw_values(m, unless)?.is_empty() {
            for v in raw_values(m, id)? {
                confine_path(v, jail).map_err(|e| {
                    format!("{e} (with no PATH, `{at}` writes to NAME; give a relative PATH)")
                })?;
            }
        }
    }
    if let Some((name, sub_m)) = m.subcommand() {
        let sub = cmd
            .find_subcommand(name)
            .ok_or_else(|| format!("unknown subcommand `{name}`"))?;
        chain.push(name.to_string());
        check_args(sub, sub_m, chain, jail)?;
    }
    Ok(())
}

fn raw_values<'a>(m: &'a ArgMatches, id: &str) -> Result<Vec<&'a OsStr>, String> {
    m.try_get_raw(id)
        .map(|v| v.map(|v| v.collect()).unwrap_or_default())
        .map_err(|e| format!("couldn't read `{id}`: {e}"))
}

fn arg_label(arg: &clap::Arg) -> String {
    match arg.get_long() {
        Some(l) => format!("--{l}"),
        None => format!("<{}>", arg.get_id().as_str().to_uppercase()),
    }
}

/// A local path the console lets a command read or write: relative to its
/// working directory and staying inside it. `-` (stdin/stdout) is fine.
fn confine_path(raw: &OsStr, jail: &Jail) -> Result<(), String> {
    let s = raw.to_str().ok_or("the path isn't valid UTF-8")?;
    if s == "-" {
        return Ok(());
    }
    lexical_check(s, cfg!(windows)).map_err(|why| {
        format!(
            "`{s}` {why}. The console reads and writes files only under its working directory \
             ({}); give a relative path without `..`.",
            shown_dir(&jail.root)
        )
    })?;
    within(s, jail).map_err(|why| format!("`{s}` {why}"))
}

/// The checks that need no filesystem: no absolute, rooted, UNC or
/// drive-letter path, no `..` (nor the dot-and-space forms Windows trims to
/// it), no `:` (drive letters, URLs, NTFS streams), no control characters,
/// and on Windows no device names.
fn lexical_check(s: &str, windows: bool) -> Result<(), &'static str> {
    if s.is_empty() {
        return Err("is empty");
    }
    if s.chars().any(char::is_control) {
        return Err("contains control characters");
    }
    if s.contains(':') {
        return Err("contains `:` (a drive letter, URL or stream)");
    }
    if s.starts_with(['/', '\\']) {
        return Err("is absolute");
    }
    for part in s.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part.trim_end_matches(['.', ' ']).is_empty() {
            return Err("climbs out with `..`");
        }
        if windows && is_windows_device(part) {
            return Err("names a Windows device");
        }
    }
    Ok(())
}

/// `CON`, `NUL`, `COM1`, `LPT¹`, `CONIN$`… with or without an extension.
fn is_windows_device(part: &str) -> bool {
    let stem = part
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let mut chars = stem.chars();
    let head: String = chars.by_ref().take(3).collect();
    let rest: String = chars.collect();
    (head == "COM" || head == "LPT")
        && matches!(
            rest.as_str(),
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
}

/// Best effort against links: the deepest part of the path that exists now
/// must resolve inside the working directory. (A link swapped in after this
/// check isn't caught; making one needs write access to the directory.)
fn within(rel: &str, jail: &Jail) -> Result<(), String> {
    // Component by component, split the way this OS splits (a resolved
    // Windows path is in `\\?\` verbatim form, which doesn't split on `/`),
    // dropping the trailing dots and spaces Windows ignores.
    let mut probe = jail.root.clone();
    for part in rel.split(std::path::is_separator) {
        let part = if cfg!(windows) {
            part.trim_end_matches(['.', ' '])
        } else {
            part
        };
        if !part.is_empty() && part != "." {
            probe.push(part);
        }
    }
    while probe.symlink_metadata().is_err() {
        if !probe.pop() {
            break;
        }
    }
    let real = probe
        .canonicalize()
        .map_err(|e| format!("can't be resolved ({e})"))?;
    if jail.deny.iter().any(|d| real.starts_with(d)) {
        Err("leads into ~/.bbk, which holds your credentials".into())
    } else if real.starts_with(&jail.root) {
        Ok(())
    } else {
        Err("leads outside the console's working directory through a link".into())
    }
}

/// Files in a directory that mean it isn't one to hand a token holder: a
/// home directory, a Blackbook checkout or deployment (`secrets/`, `.env`),
/// a profile store, or a git repository (whose hooks run on the next git
/// command).
const UNSAFE_MARKERS: &[&str] = &[".bbk", "secrets", ".env", ".git", ".ssh"];

/// Refuse a working directory that would put credentials or code-execution
/// paths within reach of the console's commands: `home` itself, anything
/// inside or above a `deny` tree (`~/.bbk`), or one holding an
/// `UNSAFE_MARKERS` entry. `real` is resolved; `home` and `deny` as well.
fn check_workdir(real: &Path, home: Option<&Path>, deny: &[PathBuf]) -> Result<(), String> {
    let shown = shown_dir(real);
    if home.is_some_and(|h| real == h) {
        return Err(format!("{shown} is your home directory"));
    }
    if let Some(d) = deny
        .iter()
        .find(|d| real.starts_with(d) || d.starts_with(real))
    {
        return Err(format!("{shown} is inside or contains {}", shown_dir(d)));
    }
    if let Some(m) = UNSAFE_MARKERS
        .iter()
        .find(|m| real.join(m).symlink_metadata().is_ok())
    {
        return Err(format!("{shown} holds `{m}`"));
    }
    Ok(())
}

/// The console's file directory: `--dir`, else `~/bbk-web`. Created if
/// missing (owner-only on Unix), resolved, then vetted by `check_workdir`.
fn prepare_workdir(dir: Option<PathBuf>) -> std::io::Result<(PathBuf, Jail)> {
    let home = dirs::home_dir().and_then(|h| h.canonicalize().ok());
    let dir = match dir {
        Some(d) => d,
        None => home
            .as_ref()
            .map(|h| h.join("bbk-web"))
            .ok_or_else(|| std::io::Error::other("no home directory; pass --dir"))?,
    };
    if dir.symlink_metadata().is_err() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&dir)?;
    }
    let root = dir.canonicalize()?;
    // ~/.bbk as written under the resolved home, and resolved too if it is a
    // link elsewhere.
    let mut deny = Vec::new();
    if let Ok(bbk) = crate::client::Session::bbk_dir() {
        if let Some(h) = &home {
            deny.push(h.join(".bbk"));
        }
        if let Ok(real) = bbk.canonicalize() {
            deny.push(real);
        }
        deny.push(bbk);
    }
    check_workdir(&root, home.as_deref(), &deny).map_err(|why| {
        std::io::Error::other(format!(
            "the console won't work in that directory: {why}. Pick an empty one with --dir \
             (the default is ~/bbk-web)."
        ))
    })?;
    Ok((dir, Jail { root, deny }))
}

/// The working directory as people write it (without Windows' `\\?\`).
fn shown_dir(p: &Path) -> String {
    let s = p.display().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) => rest.to_string(),
        None => s,
    }
}

/// A profile name becomes a file name under `~/.bbk/profiles`, so it must be
/// one plain component.
fn check_profile_name(raw: &OsStr) -> Result<(), String> {
    let s = raw.to_str().ok_or("the profile name isn't valid UTF-8")?;
    if s.is_empty()
        || s.contains("..")
        || s.chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
        || s.trim_end_matches(['.', ' ']).is_empty()
    {
        return Err(format!("`{s}` isn't a profile name"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Running the CLI
// ---------------------------------------------------------------------------

/// Run the binary with vetted args and optional passphrases (via env, never
/// argv), in the console's working directory, off the async workers.
async fn spawn_bbk(
    console: &Console,
    argv: Vetted,
    profile_pass: Option<String>,
    external_pass: Option<String>,
) -> Result<std::process::Output, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate the bbk binary: {e}"))?;
    let dir = console.workdir.clone();
    let profile_pass = profile_pass.map(Zeroizing::new);
    let external_pass = external_pass.map(Zeroizing::new);
    web::block(move || {
        let mut cmd = Command::new(exe);
        cmd.args(&argv.0).current_dir(dir);
        // Forbid interactive passphrase prompts: a child that tried to prompt
        // would grab the terminal `bbk web` runs in and hang the request
        // (rpassword reads the console directly, so closing stdin isn't
        // enough). With this set, the passphrase sites return a clear error
        // the UI turns into a "set your passphrase" prompt instead.
        cmd.env("BLACKBOOK_NO_PROMPT", "1");
        // Empty → unset, so the child falls through to its own env/agent logic.
        if let Some(p) = profile_pass.as_deref().filter(|s| !s.is_empty()) {
            cmd.env("BLACKBOOK_PASSPHRASE", p.as_str());
        }
        if let Some(p) = external_pass.as_deref().filter(|s| !s.is_empty()) {
            cmd.env("BLACKBOOK_EXTERNAL_PASSPHRASE", p.as_str());
        }
        cmd.stdin(Stdio::null());
        cmd.output()
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("failed to run: {e}"))
}

/// Vet then run, for the dashboard routes: (ok, stdout, stderr).
async fn run_checked(
    console: &Console,
    argv: Vec<String>,
    profile_pass: Option<String>,
    external_pass: Option<String>,
) -> (bool, String, String) {
    match vet(&argv, &console.jail) {
        Vet::Run(v) => match spawn_bbk(console, v, profile_pass, external_pass).await {
            Ok(o) => (
                o.status.success(),
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            ),
            Err(e) => (false, String::new(), e),
        },
        Vet::Reply {
            stdout,
            stderr,
            code,
        } => (code == 0, stdout, stderr),
        Vet::Refuse(why) => (
            false,
            String::new(),
            format!("refused by the web console: {why}"),
        ),
    }
}

/// `--profile=P --domain=D` (the `=` form, so a value can't be read as a flag).
fn ctx_args(profile: Option<&str>, domain: Option<&str>) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(p) = profile.filter(|s| !s.is_empty()) {
        v.push(format!("--profile={p}"));
    }
    if let Some(d) = domain.filter(|s| !s.is_empty()) {
        v.push(format!("--domain={d}"));
    }
    v
}

// ---------------------------------------------------------------------------
// Structured dashboard API — used by the visual dashboard. Each endpoint
// re-invokes this binary (through the same `vet` as /run) and interprets the
// output as structured data. All are POST; passphrases ride in the body.
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct UiCtx {
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    passphrase: Option<String>,
}

/// POST /api/ui/profiles — list saved profiles + which is active.
async fn ui_profiles(console: web::Data<Console>) -> HttpResponse {
    let (_, out, _) = run_checked(&console, vec!["profile".into(), "ls".into()], None, None).await;
    let mut profiles: Vec<String> = Vec::new();
    let mut active: Option<String> = None;
    for raw in out.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('(') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("* ") {
            let name = rest.trim().to_string();
            active = Some(name.clone());
            profiles.push(name);
        } else {
            profiles.push(line.to_string());
        }
    }
    HttpResponse::Ok().json(serde_json::json!({ "profiles": profiles, "active": active }))
}

/// POST /api/ui/domains — list domain names visible to a given profile.
async fn ui_domains(console: web::Data<Console>, ctx: web::Json<UiCtx>) -> HttpResponse {
    let ctx = ctx.into_inner();
    let mut argv = ctx_args(ctx.profile.as_deref(), None);
    argv.extend(["domain".into(), "ls".into()]);
    let (ok, out, err) = run_checked(&console, argv, ctx.passphrase, None).await;
    if !ok {
        return HttpResponse::Ok()
            .json(serde_json::json!({ "ok": false, "error": err, "domains": [] }));
    }
    // Output: header line + separator + rows of "{name}  {created_at}  {desc}"
    let domains: Vec<String> = out
        .lines()
        .skip(2) // skip "NAME  CREATED  DESCRIPTION" header and "---" separator
        .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('('))
        .filter_map(|l| {
            let name = l.split("  ").next()?.trim().to_string();
            if name.is_empty() {
                None
            } else {
                Some(name)
            }
        })
        .collect();
    HttpResponse::Ok().json(serde_json::json!({ "ok": true, "domains": domains }))
}

/// POST /api/ui/secrets — list secrets as JSON (calls `ls --json`).
async fn ui_secrets(console: web::Data<Console>, ctx: web::Json<UiCtx>) -> HttpResponse {
    let ctx = ctx.into_inner();
    let mut argv = ctx_args(ctx.profile.as_deref(), ctx.domain.as_deref());
    argv.extend(["ls".into(), "--json".into()]);
    let (ok, out, err) = run_checked(&console, argv, ctx.passphrase, None).await;
    if !ok {
        return HttpResponse::Ok().json(serde_json::json!({ "ok": false, "error": err }));
    }
    let data: serde_json::Value = serde_json::from_str(&out)
        .unwrap_or_else(|_| serde_json::json!({ "resources": [], "count": 0 }));
    HttpResponse::Ok().json(serde_json::json!({ "ok": true, "data": data }))
}

/// POST /api/ui/files — list files as JSON (calls `file ls --json`).
async fn ui_files(console: web::Data<Console>, ctx: web::Json<UiCtx>) -> HttpResponse {
    let ctx = ctx.into_inner();
    let mut argv = ctx_args(ctx.profile.as_deref(), ctx.domain.as_deref());
    argv.extend(["file".into(), "ls".into(), "--json".into()]);
    let (ok, out, err) = run_checked(&console, argv, ctx.passphrase, None).await;
    if !ok {
        return HttpResponse::Ok().json(serde_json::json!({ "ok": false, "error": err }));
    }
    let data: serde_json::Value = serde_json::from_str(&out)
        .unwrap_or_else(|_| serde_json::json!({ "files": [], "count": 0 }));
    HttpResponse::Ok().json(serde_json::json!({ "ok": true, "data": data }))
}

/// POST /api/ui/commands — the full command catalog, walked from the live clap
/// command tree (the same `Cli::command()` the shell completion uses), so the
/// palette can never drift from the real CLI surface. Returns one entry per
/// non-hidden (sub)command with its path + one-line description.
async fn ui_commands() -> HttpResponse {
    let root = crate::Cli::command();
    let mut out: Vec<serde_json::Value> = Vec::new();
    walk_commands(&root, &[], &mut out);
    HttpResponse::Ok().json(serde_json::json!({ "commands": out }))
}

fn walk_commands(cmd: &clap::Command, prefix: &[String], out: &mut Vec<serde_json::Value>) {
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        let name = sub.get_name().to_string();
        if name == "help" {
            continue;
        }
        let mut path = prefix.to_vec();
        path.push(name);
        let about = sub
            .get_about()
            .map(|s| {
                s.to_string()
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
            .unwrap_or_default();
        // Does this node have any visible subcommands? If so it's a group the
        // user drills into; otherwise it's a runnable leaf.
        let has_subs = sub
            .get_subcommands()
            .any(|s| !s.is_hide_set() && s.get_name() != "help");
        out.push(serde_json::json!({
            "path":  path.join(" "),
            "about": about,
            "leaf":  !has_subs,
            "group": prefix.first().cloned().unwrap_or_default(),
        }));
        if has_subs {
            walk_commands(sub, &path, out);
        }
    }
}

#[derive(Deserialize)]
struct RevealReq {
    name: String,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    passphrase: Option<String>,
    #[serde(default)]
    external_passphrase: Option<String>,
    #[serde(default)]
    mfa: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
}

/// POST /api/ui/reveal — read one secret value via `get NAME`.
async fn ui_reveal(console: web::Data<Console>, req: web::Json<RevealReq>) -> HttpResponse {
    let req = req.into_inner();
    let mut argv = ctx_args(req.profile.as_deref(), req.domain.as_deref());
    if let Some(m) = req.mfa.as_deref().filter(|s| !s.is_empty()) {
        argv.push(format!("--mfa={m}"));
    }
    argv.push("get".into());
    if let Some(rid) = req.request_id.as_deref().filter(|s| !s.is_empty()) {
        argv.push(format!("--request-id={rid}"));
    }
    // `--` so a name that starts with `-` stays a name.
    argv.extend(["--".into(), req.name]);
    let (ok, stdout, stderr) =
        run_checked(&console, argv, req.passphrase, req.external_passphrase).await;
    HttpResponse::Ok().json(serde_json::json!({
        "ok": ok,
        "value": stdout.trim_end_matches('\n'),
        "stderr": stderr,
    }))
}

// ---------------------------------------------------------------------------
// The terminal view
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RunRequest {
    /// The full command line the user typed (without a leading "bbk").
    line: String,
    /// Optional passphrases, passed to the child via env so they never hit argv
    /// or the process list. `profile` → $BLACKBOOK_PASSPHRASE (unlock),
    /// `external` → $BLACKBOOK_EXTERNAL_PASSPHRASE (client-side items).
    #[serde(default)]
    profile_passphrase: Option<String>,
    #[serde(default)]
    external_passphrase: Option<String>,
}

#[derive(Serialize)]
struct RunResponse {
    ok: bool,
    code: i32,
    stdout: String,
    stderr: String,
}

impl RunResponse {
    fn failed(stderr: String) -> Self {
        RunResponse {
            ok: false,
            code: -1,
            stdout: String::new(),
            stderr,
        }
    }
}

/// Split a command line into argv the way a POSIX-ish shell would, honoring
/// single and double quotes and backslash escapes — but performing **no**
/// expansion, globbing, piping, or substitution. The tokens go straight to
/// `Command` (no shell is ever invoked), so this can't run anything but the
/// blackbook binary with literal arguments.
fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut started = false;
    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => {
                in_single = !in_single;
                started = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                started = true;
            }
            '\\' if !in_single => {
                if let Some(&n) = chars.peek() {
                    cur.push(n);
                    chars.next();
                    started = true;
                }
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            c => {
                cur.push(c);
                started = true;
            }
        }
    }
    if in_single || in_double {
        return Err("unterminated quote".into());
    }
    if started {
        out.push(cur);
    }
    Ok(out)
}

/// POST /run — run a vetted blackbook command by re-invoking this binary.
async fn run(console: web::Data<Console>, req: web::Json<RunRequest>) -> HttpResponse {
    let req = req.into_inner();
    let argv = match tokenize(&req.line) {
        Ok(v) => v,
        Err(e) => return HttpResponse::Ok().json(RunResponse::failed(format!("parse error: {e}"))),
    };
    if argv.is_empty() {
        return HttpResponse::Ok().json(RunResponse {
            ok: true,
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
        });
    }
    let vetted = match vet(&argv, &console.jail) {
        Vet::Run(v) => v,
        Vet::Reply {
            stdout,
            stderr,
            code,
        } => {
            return HttpResponse::Ok().json(RunResponse {
                ok: code == 0,
                code,
                stdout,
                stderr,
            });
        }
        Vet::Refuse(why) => {
            return HttpResponse::Ok().json(RunResponse::failed(format!(
                "refused by the web console: {why}"
            )));
        }
    };
    match spawn_bbk(
        &console,
        vetted,
        req.profile_passphrase,
        req.external_passphrase,
    )
    .await
    {
        Ok(o) => HttpResponse::Ok().json(RunResponse {
            ok: o.status.success(),
            code: o.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }),
        Err(e) => HttpResponse::Ok().json(RunResponse::failed(e)),
    }
}

#[derive(Deserialize)]
struct CompleteRequest {
    line: String,
}

#[derive(Serialize)]
struct CompleteResponse {
    candidates: Vec<String>,
}

/// POST /complete — tab-completion: reuse the CLI's own `__complete` brain so
/// suggestions can never drift from the real command surface. It reads only
/// local names and makes no network calls; the words go after `--`.
async fn complete(console: web::Data<Console>, req: web::Json<CompleteRequest>) -> HttpResponse {
    let mut words = vec!["__complete".to_string(), "--".into(), "bbk".into()];
    if let Ok(v) = tokenize(&req.line) {
        words.extend(v);
    }
    // If the line ends in whitespace, the user is starting a new word.
    if req.line.ends_with(char::is_whitespace) || req.line.is_empty() {
        words.push(String::new());
    }
    let candidates = match spawn_bbk(&console, Vetted(words), None, None).await {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => vec![],
    };
    HttpResponse::Ok().json(CompleteResponse { candidates })
}

// ---------------------------------------------------------------------------
// Static files and launch
// ---------------------------------------------------------------------------

async fn index() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(INDEX_HTML)
}

async fn app_js() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/javascript; charset=utf-8")
        .body(APP_JS)
}

async fn app_css() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/css; charset=utf-8")
        .body(APP_CSS)
}

async fn favicon() -> HttpResponse {
    HttpResponse::NoContent().finish()
}

/// Launch the web console. Plain HTTP, on loopback only (see
/// [`bind_problem`]). It drives the local CLI with the user's own profiles,
/// so only a request that names the address it printed and carries this
/// launch's token gets anywhere.
pub async fn run_web(bind: &str, dir: Option<PathBuf>) -> std::io::Result<()> {
    use std::net::ToSocketAddrs;

    // Every address the name resolves to, or fail. All of them must keep the
    // console's traffic on this machine.
    let mut addrs: Vec<SocketAddr> = bind.to_socket_addrs()?.collect();
    addrs.sort();
    addrs.dedup();
    let bind_host = bind.rsplit_once(':').map_or(bind, |(h, _)| h);
    if let Some(why) = bind_problem(bind_host, &addrs, in_container()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("--bind {bind}: {why}"),
        ));
    }

    // Not the current directory: that is often $HOME or a checkout, next to
    // credentials. A dedicated one, vetted.
    let (workdir, jail) = prepare_workdir(dir)?;

    let listeners = bind_all(&addrs)?;
    let bound = listeners
        .iter()
        .map(|l| l.local_addr())
        .collect::<std::io::Result<Vec<SocketAddr>>>()?;

    let token = mint_token();
    let console = web::Data::new(Console::new(
        &token,
        allowed_hosts(bind_host, &bound),
        workdir,
        jail,
    ));

    // The log line names the address only, never the token.
    log::info!(
        "Blackbook web console on {} (drives the local CLI), files in {}",
        console_origin(bind_host, bound[0]),
        shown_dir(&console.jail.root)
    );
    // The token goes to this terminal and nowhere else.
    println!(
        "\n  🕮  Blackbook web console → {}\n     \
         The part after # is this launch's key: open that exact address, and keep it to \
         yourself.\n     Commands read and write files only in {}\n",
        launch_url(bind_host, bound[0], &token),
        shown_dir(&console.jail.root)
    );
    drop(token);

    let mut server = HttpServer::new(move || {
        App::new()
            .app_data(console.clone())
            .wrap(from_fn(guard))
            .route("/", web::get().to(index))
            .route("/app.js", web::get().to(app_js))
            .route("/app.css", web::get().to(app_css))
            .route("/favicon.ico", web::get().to(favicon))
            .route("/run", web::post().to(run))
            .route("/complete", web::post().to(complete))
            // Dashboard structured API
            .route("/api/ui/profiles", web::post().to(ui_profiles))
            .route("/api/ui/domains", web::post().to(ui_domains))
            .route("/api/ui/secrets", web::post().to(ui_secrets))
            .route("/api/ui/files", web::post().to(ui_files))
            .route("/api/ui/commands", web::post().to(ui_commands))
            .route("/api/ui/reveal", web::post().to(ui_reveal))
    })
    // HTTP/1.1 only: a browser never speaks cleartext HTTP/2, and HTTP/1.1
    // always carries the Host header the rebinding check reads.
    .auto_h2c(false);
    for l in listeners {
        server = server.listen(l)?;
    }
    server.run().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::http::header::HeaderValue;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn console(bind_host: &str) -> Console {
        let dir = std::env::temp_dir();
        let real = dir.canonicalize().unwrap();
        Console::new(
            TOKEN,
            allowed_hosts(bind_host, &[sa(&format!("{bind_host}:8088"))]),
            dir,
            Jail {
                root: real,
                deny: vec![],
            },
        )
    }

    /// Through the real middleware and router, as the server runs them: an
    /// admitted request reaches its route (the guard once held a clone of
    /// the request across routing, which made actix panic and drop the
    /// connection), and the hardened headers are on the response.
    #[actix_web::test]
    async fn admitted_requests_reach_their_routes() {
        use actix_web::test;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(console("127.0.0.1")))
                .wrap(from_fn(guard))
                .route("/", web::get().to(index))
                .route("/api/ui/commands", web::post().to(ui_commands)),
        )
        .await;
        let page = test::TestRequest::get()
            .uri("/")
            .insert_header(("Host", "127.0.0.1:8088"))
            .to_request();
        let res = test::call_service(&app, page).await;
        assert_eq!(res.status(), 200);
        assert!(res.headers().contains_key("content-security-policy"));
        let api = |token: &str| {
            test::TestRequest::post()
                .uri("/api/ui/commands")
                .insert_header(("Host", "127.0.0.1:8088"))
                .insert_header(("X-Blackbook-Console-Token", token.to_string()))
                .to_request()
        };
        assert_eq!(test::call_service(&app, api(TOKEN)).await.status(), 200);
        let wrong = "f".repeat(64);
        assert_eq!(test::call_service(&app, api(&wrong)).await.status(), 401);
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn post_run(c: &Console, pairs: &[(&str, &str)]) -> Result<(), Denied> {
        c.admit(&Method::POST, "/run", &headers(pairs), None)
    }

    // ---- token ----------------------------------------------------------

    #[test]
    fn token_must_match_exactly() {
        let c = console("127.0.0.1");
        assert!(c.token_ok(Some(TOKEN.as_bytes())));
        assert!(!c.token_ok(None));
        assert!(!c.token_ok(Some(b"")));
        assert!(!c.token_ok(Some(&TOKEN.as_bytes()[..63])));
        assert!(!c.token_ok(Some(format!("{TOKEN}0").as_bytes())));
        assert!(!c.token_ok(Some(TOKEN.to_uppercase().as_bytes())));
        assert!(!c.token_ok(Some(format!("Bearer {TOKEN}").as_bytes())));
    }

    #[test]
    fn minted_tokens_are_256_bit_hex_and_differ() {
        let a = mint_token();
        let b = mint_token();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(*a, *b);
    }

    #[test]
    fn every_route_but_the_static_files_needs_the_token() {
        let c = console("127.0.0.1");
        let host = ("host", "127.0.0.1:8088");
        let ok = [host, (TOKEN_HEADER, TOKEN)];
        for path in [
            "/run",
            "/complete",
            "/api/ui/profiles",
            "/api/ui/domains",
            "/api/ui/secrets",
            "/api/ui/files",
            "/api/ui/commands",
            "/api/ui/reveal",
            "/anything-else",
        ] {
            let h = headers(&[host]);
            assert_eq!(c.admit(&Method::POST, path, &h, None), Err(Denied::Token));
            assert_eq!(c.admit(&Method::GET, path, &h, None), Err(Denied::Token));
            assert_eq!(c.admit(&Method::POST, path, &headers(&ok), None), Ok(()));
        }
        for path in PUBLIC_PATHS {
            assert_eq!(c.admit(&Method::GET, path, &headers(&[host]), None), Ok(()));
            // Only a GET of them is free.
            assert_eq!(
                c.admit(&Method::POST, path, &headers(&[host]), None),
                Err(Denied::Token)
            );
        }
        // Wrong, duplicated, or in a cookie or query string: no.
        assert_eq!(
            post_run(&c, &[host, (TOKEN_HEADER, "nope")]),
            Err(Denied::Token)
        );
        assert_eq!(
            post_run(&c, &[host, (TOKEN_HEADER, TOKEN), (TOKEN_HEADER, TOKEN)]),
            Err(Denied::Token)
        );
        let cookie = format!("token={TOKEN}");
        assert_eq!(
            post_run(&c, &[host, ("cookie", cookie.as_str())]),
            Err(Denied::Token)
        );
        assert_eq!(
            c.admit(
                &Method::POST,
                &format!("/run?token={TOKEN}"),
                &headers(&[host]),
                None
            ),
            Err(Denied::Token)
        );
    }

    // ---- Host / Origin ---------------------------------------------------

    #[test]
    fn host_must_be_loopback_at_the_bound_port() {
        let c = console("127.0.0.1");
        let tok = (TOKEN_HEADER, TOKEN);
        for good in [
            "127.0.0.1:8088",
            "localhost:8088",
            "LOCALHOST:8088",
            "[::1]:8088",
        ] {
            assert_eq!(post_run(&c, &[("host", good), tok]), Ok(()), "{good}");
        }
        for bad in [
            "evil.example:8088",
            "127.0.0.1.nip.io:8088",
            "127.0.0.1:9999",
            "127.0.0.1",
            "localhost",
            "0.0.0.0:8088",
            "blackbook-web:8088",
            "",
        ] {
            assert_eq!(
                post_run(&c, &[("host", bad), tok]),
                Err(Denied::Host),
                "{bad}"
            );
        }
        // Missing, or two of them.
        assert_eq!(post_run(&c, &[tok]), Err(Denied::Host));
        assert_eq!(
            post_run(
                &c,
                &[("host", "127.0.0.1:8088"), ("host", "evil:8088"), tok]
            ),
            Err(Denied::Host)
        );
        // An absolute-form target's authority must pass too.
        assert_eq!(
            c.admit(
                &Method::POST,
                "/run",
                &headers(&[("host", "127.0.0.1:8088"), tok]),
                Some("evil.example:8088")
            ),
            Err(Denied::Host)
        );
        // The static page is checked as well.
        assert_eq!(
            c.admit(
                &Method::GET,
                "/",
                &headers(&[("host", "evil.example:8088")]),
                None
            ),
            Err(Denied::Host)
        );
    }

    #[test]
    fn allowed_hosts_follow_the_bind_address() {
        // Wildcard (the Docker wrapper): loopback names only.
        let wild = allowed_hosts("0.0.0.0", &[sa("0.0.0.0:8088")]);
        assert!(wild.contains(&"127.0.0.1:8088".to_string()));
        assert!(!wild.iter().any(|h| h.starts_with("0.0.0.0")));
        assert_eq!(wild, allowed_hosts("[::]", &[sa("[::]:8088")]));
        // Another loopback address adds that address; a name of its own
        // (one that resolves to loopback alone) adds that name.
        assert!(allowed_hosts("127.0.0.2", &[sa("127.0.0.2:9000")])
            .contains(&"127.0.0.2:9000".to_string()));
        assert!(allowed_hosts("MyHost.lan", &[sa("127.0.1.1:8088")])
            .contains(&"myhost.lan:8088".to_string()));
        // Port 80: browsers omit it.
        assert!(
            allowed_hosts("127.0.0.1", &[sa("127.0.0.1:80")]).contains(&"localhost".to_string())
        );
        assert!(
            !allowed_hosts("127.0.0.1", &[sa("127.0.0.1:8088")]).contains(&"localhost".to_string())
        );

        let c = console("127.0.0.2");
        assert_eq!(
            post_run(&c, &[("host", "127.0.0.2:8088"), (TOKEN_HEADER, TOKEN)]),
            Ok(())
        );
        assert_eq!(
            post_run(
                &c,
                &[
                    ("host", "127.0.0.2:8088"),
                    ("origin", "http://127.0.0.2:8088"),
                    (TOKEN_HEADER, TOKEN)
                ]
            ),
            Ok(())
        );
    }

    #[test]
    fn binds_only_where_its_traffic_stays_on_this_machine() {
        // Loopback, by address or by a name that resolves to nothing else.
        for (host, addrs) in [
            ("127.0.0.1", vec![sa("127.0.0.1:8088")]),
            ("[::1]", vec![sa("[::1]:8088")]),
            ("localhost", vec![sa("127.0.0.1:8088"), sa("[::1]:8088")]),
            ("myhost", vec![sa("127.0.1.1:8088")]),
        ] {
            for in_container in [false, true] {
                assert_eq!(bind_problem(host, &addrs, in_container), None, "{host}");
            }
        }
        // A network address, or a name that reaches one, never, container or not.
        for (host, addrs) in [
            ("192.168.1.5", vec![sa("192.168.1.5:8088")]),
            ("[fe80::1]", vec![sa("[fe80::1]:8088")]),
            ("myhost", vec![sa("127.0.1.1:8088"), sa("10.0.0.7:8088")]),
        ] {
            for in_container in [false, true] {
                let why = bind_problem(host, &addrs, in_container).expect(host);
                assert!(
                    why.contains("plain HTTP")
                        && why.contains("ssh -L")
                        && !why.contains("127.0.1.1"),
                    "{why}"
                );
            }
        }
        // Every interface: only inside a container, as the Docker wrapper runs it.
        for (host, addr) in [("0.0.0.0", "0.0.0.0:8088"), ("[::]", "[::]:8088")] {
            assert_eq!(bind_problem(host, &[sa(addr)], true), None, "{host}");
            let why = bind_problem(host, &[sa(addr)], false).expect(host);
            assert!(why.contains("container"), "{why}");
        }
    }

    #[test]
    fn launch_url_names_the_literal_address_bound() {
        assert_eq!(
            launch_url("0.0.0.0", sa("0.0.0.0:8088"), "t"),
            "http://127.0.0.1:8088/#token=t"
        );
        assert_eq!(
            launch_url("[::1]", sa("[::1]:8088"), "t"),
            "http://[::1]:8088/#token=t"
        );
        // A name never: `localhost` could reach another user's listener.
        assert_eq!(
            launch_url("localhost", sa("127.0.0.1:8088"), "t"),
            "http://127.0.0.1:8088/#token=t"
        );
        assert_eq!(
            launch_url("localhost", sa("[::1]:8088"), "t"),
            "http://[::1]:8088/#token=t"
        );
        // ...and that literal is a Host the console answers to.
        assert!(allowed_hosts("myhost.lan", &[sa("127.0.1.1:8088")])
            .contains(&"127.0.1.1:8088".to_string()));
        assert!(allowed_hosts("localhost", &[sa("[::1]:8088")]).contains(&"[::1]:8088".to_string()));
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn binding_is_all_or_nothing() {
        // Another listener (another user, say) already holds one address.
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = held.local_addr().unwrap();
        let free = sa("127.0.0.1:0");
        assert!(bind_all(&[free, taken]).is_err());
        assert!(bind_all(&[taken]).is_err());
        assert!(bind_all(&[]).is_err());
        let ok = bind_all(&[free]).unwrap();
        assert_eq!(ok.len(), 1);
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bbk-webui-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    #[test]
    fn an_unsafe_working_directory_is_refused() {
        // A stand-in home with its ~/.bbk; the real ones are never touched.
        let home = scratch("home");
        let bbk = home.join(".bbk");
        std::fs::create_dir_all(bbk.join("profiles")).unwrap();
        let deny = vec![bbk.clone()];
        let h = Some(home.as_path());
        assert!(check_workdir(&home, h, &deny).is_err(), "home itself");
        assert!(check_workdir(&bbk, h, &deny).is_err(), "~/.bbk");
        assert!(
            check_workdir(&bbk.join("profiles"), h, &deny).is_err(),
            "inside ~/.bbk"
        );
        let parent = home.parent().unwrap().to_path_buf();
        assert!(
            check_workdir(&parent, None, &deny).is_err(),
            "contains ~/.bbk"
        );
        for marker in UNSAFE_MARKERS {
            let d = scratch(&format!("m{}", marker.trim_start_matches('.')));
            std::fs::create_dir(d.join(marker)).unwrap();
            assert!(check_workdir(&d, h, &deny).is_err(), "holds {marker}");
        }
        let env = scratch("dotenv");
        std::fs::write(env.join(".env"), b"").unwrap();
        assert!(check_workdir(&env, h, &deny).is_err(), "a .env file");
        // A dedicated directory under home is fine.
        let web = home.join("bbk-web");
        std::fs::create_dir_all(&web).unwrap();
        assert!(check_workdir(&web.canonicalize().unwrap(), h, &deny).is_ok());
        assert!(check_workdir(&scratch("empty"), h, &deny).is_ok());
    }

    #[test]
    fn paths_never_resolve_into_bbk() {
        let root = scratch("deny");
        // A jail whose own tree holds the denied directory (a link to it, in
        // practice): even inside the root, ~/.bbk is out of reach.
        std::fs::create_dir_all(root.join("dotbbk").join("profiles")).unwrap();
        let j = Jail {
            deny: vec![root.join("dotbbk")],
            root: root.clone(),
        };
        assert!(confine_path(OsStr::new("dotbbk/profiles/admin.json"), &j).is_err());
        assert!(confine_path(OsStr::new("dotbbk"), &j).is_err());
        assert!(confine_path(OsStr::new("notes.txt"), &j).is_ok());
        let argv = tokenize("file put dotbbk/profiles/admin.json").unwrap();
        assert!(matches!(vet(&argv, &j), Vet::Refuse(_)));
    }

    #[test]
    fn a_foreign_origin_is_refused() {
        let c = console("127.0.0.1");
        let base = [("host", "127.0.0.1:8088"), (TOKEN_HEADER, TOKEN)];
        let with = |extra: (&'static str, &'static str)| {
            let mut v = base.to_vec();
            v.push(extra);
            post_run(&c, &v)
        };
        assert_eq!(with(("origin", "http://127.0.0.1:8088")), Ok(()));
        assert_eq!(with(("origin", "http://localhost:8088")), Ok(()));
        assert_eq!(with(("sec-fetch-site", "same-origin")), Ok(()));
        assert_eq!(with(("sec-fetch-site", "none")), Ok(()));
        for bad in [
            "http://evil.example",
            "http://127.0.0.1:3000",
            "https://127.0.0.1:8088",
            "null",
            "http://127.0.0.1:8088.evil.example",
        ] {
            assert_eq!(with(("origin", bad)), Err(Denied::Origin), "{bad}");
        }
        assert_eq!(with(("sec-fetch-site", "cross-site")), Err(Denied::Origin));
        assert_eq!(with(("sec-fetch-site", "same-site")), Err(Denied::Origin));
        // Origin is checked before the token, and on the static files too.
        assert_eq!(
            c.admit(
                &Method::GET,
                "/",
                &headers(&[
                    ("host", "127.0.0.1:8088"),
                    ("origin", "http://evil.example")
                ]),
                None
            ),
            Err(Denied::Origin)
        );
    }

    #[test]
    fn every_response_gets_the_hardening_headers() {
        let mut h = HeaderMap::new();
        harden_headers(&mut h);
        let get = |k: &str| h.get(k).unwrap().to_str().unwrap().to_string();
        let csp = get("content-security-policy");
        for part in [
            "default-src 'none'",
            "script-src 'self'",
            "style-src 'self'",
            "frame-ancestors 'none'",
            "require-trusted-types-for 'script'",
        ] {
            assert!(csp.contains(part), "{part}");
        }
        assert!(!csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"));
        assert_eq!(get("x-content-type-options"), "nosniff");
        assert_eq!(get("x-frame-options"), "DENY");
        assert_eq!(get("referrer-policy"), "no-referrer");
        assert_eq!(get("cache-control"), "no-store");
    }

    #[test]
    fn the_page_has_no_inline_code_or_html_sinks() {
        // CSP blocks inline handlers and styles; keep the page free of them so
        // it doesn't break, and of HTML-string sinks, which Trusted Types
        // would make throw.
        let lower = INDEX_HTML.to_lowercase();
        assert!(!regex_like_handler(&lower), "an on…= handler attribute");
        assert!(!lower.contains("<script>") && !lower.contains("<style"));
        assert!(!lower.contains("style=\""));
        assert!(lower.contains("<script src=\"/app.js\""));
        for sink in [
            "innerhtml",
            "outerhtml",
            "insertadjacenthtml",
            "document.write",
            "eval(",
            "new function",
        ] {
            assert!(!APP_JS.to_lowercase().contains(sink), "app.js uses {sink}");
        }
        // Never a token in a URL the page builds, nor any query string.
        assert!(!APP_JS.contains("?token") && !APP_JS.contains("URLSearchParams"));
    }

    /// An ` onclick=`-style attribute anywhere in the markup.
    fn regex_like_handler(html: &str) -> bool {
        html.match_indices(" on").any(|(i, _)| {
            let rest = &html[i + 3..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect();
            !name.is_empty() && rest[name.len()..].trim_start().starts_with('=')
        })
    }

    // ---- the allow-list --------------------------------------------------

    fn workdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("bbk-webui-test-{}", std::process::id()));
        std::fs::create_dir_all(d.join("sub")).unwrap();
        d.canonicalize().unwrap()
    }

    fn jail() -> Jail {
        Jail {
            root: workdir(),
            deny: vec![],
        }
    }

    fn line(l: &str) -> Vet {
        vet(&tokenize(l).unwrap(), &jail())
    }

    fn runs(l: &str) -> bool {
        matches!(line(l), Vet::Run(_))
    }

    fn refused(l: &str) -> bool {
        matches!(line(l), Vet::Refuse(_))
    }

    #[test]
    fn servers_and_long_running_commands_are_refused_however_written() {
        for l in [
            "web",
            "web -b 0.0.0.0:9999",
            // The old heuristic took `x` for the subcommand.
            "-P x web -b 0.0.0.0:9999",
            "--profile x web",
            "--profile=x web",
            "-D d -m 123456 web",
            "-L debug server",
            "-P x server -b 0.0.0.0:8443",
            "mcp",
            "-P agent mcp --allow-write",
            "tunnel forward bob --listen 0.0.0.0:5432 --to 10.0.0.5:5432",
            "tunnel accept --from bob --allow 127.0.0.1:8088",
            "tunnel ls",
            "sync --watch",
            "sync --auto on",
            "sync --auto off",
            "sync --auto",
            "sync --auto on --every 0",
            "get x --wait",
            "file get x out --wait",
            "login bundle.json",
            "login -",
            "logout",
            "unlock",
            "unlock -t 600",
            "passphrase --old a --new b",
            "profile use admin",
            "profile rm admin -y",
            "reset",
            "reset --yes",
            "-P alice reset -y",
            "domain use prod",
            "domain use --clear",
            "health",
            "rekey-dek",
            "__complete -- bbk",
            // A database URL is for the server.
            "-d postgres://evil/db ls",
            "--database-url=postgres://evil/db whoami",
        ] {
            assert!(refused(l), "should refuse: {l}");
        }
    }

    #[test]
    fn everyday_commands_run() {
        for l in [
            "ls",
            "whoami",
            "-P alice -D e2e ls --json",
            "--profile=alice --domain=e2e get x",
            "put a b",
            "put -- -dash value",
            "get x -r 123",
            "rm x -y",
            "file ls --json",
            "file get x sub/out.txt",
            "file put notes.txt",
            "file put ./sub/notes.txt --name n",
            "key create k --import key.json",
            "crypto encrypt in.txt -p -o out.env",
            "crypto keygen -o k.json",
            "crypto keygen -o -",
            "crypto verify --public-key AAAA -s sig in.txt",
            "client create bob -o bob.json",
            "acl grant bob 'app-*' --read",
            "sync",
            "sync --yes",
            "sync --dry-run",
            "sync --to bob --yes",
            "profile ls",
            "profile show alice",
            "domain use",
            "lock",
            "share ls",
            "audit --verify-archive audit-1.json.gz.enc",
            "completions bash",
        ] {
            assert!(runs(l), "should run: {l}");
        }
    }

    #[test]
    fn help_and_usage_errors_are_answered_without_running() {
        match line("--help") {
            Vet::Reply { stdout, code, .. } => {
                assert_eq!(code, 0);
                assert!(stdout.contains("Usage"));
                assert!(!stdout.contains('\u{1b}'), "no ANSI escapes");
            }
            _ => panic!("--help should be answered in-process"),
        }
        assert!(matches!(line("web --help"), Vet::Reply { code: 0, .. }));
        assert!(matches!(line("help server"), Vet::Reply { code: 0, .. }));
        assert!(matches!(line("--version"), Vet::Reply { code: 0, .. }));
        match line("no-such-command") {
            Vet::Reply { stderr, code, .. } => {
                assert_ne!(code, 0);
                assert!(stderr.contains("no-such-command"));
            }
            _ => panic!("a usage error should be answered in-process"),
        }
    }

    // ---- path confinement ------------------------------------------------

    #[test]
    fn local_paths_stay_in_the_working_directory() {
        for l in [
            "file put /etc/passwd",
            "file put ../secret.txt",
            "file put sub/../../secret.txt",
            "file put 'C:\\Users\\me\\x'",
            "file put C:x",
            "file put '\\\\server\\share\\x'",
            "file put //server/share/x",
            "file put '\\x'",
            "file put 'notes.txt:stream'",
            "file put '.. /x'",
            "file put '.../x'",
            "file get x /tmp/out",
            "file get x ../out",
            // No PATH: the name is the output path.
            "file get ../../x",
            "file get /etc/cron.d/x",
            "file get 'C:\\Users\\Public\\x.cmd'",
            "key create k --import /etc/shadow",
            "key create k --import=../k",
            "crypto encrypt /etc/passwd -p",
            "crypto encrypt in.txt -p -o /tmp/x",
            "crypto encrypt in.txt --key-file ../k.bin",
            "crypto decrypt in.txt --key-file /k -o out",
            "crypto sign --key-file ~/../k in",
            "crypto hash /etc/passwd",
            "crypto fingerprint ../x",
            "crypto keygen -o ../k.json",
            "crypto keygen -o /home/u/.ssh/authorized_keys",
            "crypto token issue --key-file /k --sub s",
            "crypto token verify t --public-key /etc/key.pem",
            "crypto verify --public-key ../k.pem -s s in",
            "client create bob -o /tmp/bob.json",
            "client rotate bob -o ../bob.json",
            // Profile names become file names.
            "-P ../../x ls",
            "--profile=a/b ls",
            "--profile=C:x ls",
            "profile show ../x",
        ] {
            assert!(refused(l), "should refuse: {l}");
        }
        // clap itself rejects an empty path; either way nothing runs.
        assert!(!runs("file put ''"));
        // The dashboard's own routes go through the same checks.
        let mut argv = ctx_args(Some("../../evil"), Some("d"));
        argv.extend(["ls".into(), "--json".into()]);
        assert!(matches!(vet(&argv, &jail()), Vet::Refuse(_)));
        let mut argv = ctx_args(Some("alice"), Some("--help"));
        argv.extend(["get".into(), "--".into(), "--overwrite".into()]);
        assert!(matches!(vet(&argv, &jail()), Vet::Run(_)));
    }

    #[test]
    fn lexical_rules() {
        for ok in ["a", "a/b", "./a", "a.txt", "dir/sub/f", "~x", "a..b", "-"] {
            assert!(lexical_check(ok, true).is_ok() || ok == "-", "{ok}");
        }
        for bad in [
            "/a", "\\a", "C:a", "c:\\a", "..", "a/..", "a\\..\\b", "...", ".. ", ". .", "a\nb",
            "a\0b", "",
        ] {
            assert!(lexical_check(bad, false).is_err(), "{bad}");
        }
        for dev in [
            "CON", "nul.txt", "Com1", "LPT9.log", "aux", "CONIN$", "com¹",
        ] {
            assert!(lexical_check(dev, true).is_err(), "{dev}");
            assert!(is_windows_device(dev), "{dev}");
        }
        assert!(lexical_check("aux.c", false).is_ok(), "only on Windows");
        for name in ["console", "com", "com10", "lpt", "nulled"] {
            assert!(!is_windows_device(name), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_working_directory_is_refused() {
        let root = workdir().join("links");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let j = Jail {
            root: root.clone(),
            deny: vec![],
        };
        std::os::unix::fs::symlink("/etc", root.join("out")).unwrap();
        std::os::unix::fs::symlink("/nonexistent-target", root.join("dangling")).unwrap();
        std::fs::create_dir(root.join("in")).unwrap();
        std::os::unix::fs::symlink(root.join("in"), root.join("inside")).unwrap();
        assert!(confine_path(OsStr::new("out/passwd"), &j).is_err());
        assert!(confine_path(OsStr::new("out"), &j).is_err());
        assert!(confine_path(OsStr::new("dangling"), &j).is_err());
        assert!(confine_path(OsStr::new("inside/x"), &j).is_ok());
        assert!(confine_path(OsStr::new("new/dir/x"), &j).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    // ---- classification can't drift ---------------------------------------

    /// String-typed arguments that are not local paths: names on the server,
    /// patterns, timestamps, inline values. A new `String` argument must be
    /// added here or to STRING_PATHS / PROFILE_NAMES / OUTPUT_DEFAULTS_TO.
    const NOT_PATHS: &[(&str, &str)] = &[
        ("", "database_url"),
        ("", "log_level"),
        ("", "domain"),
        ("", "mfa"),
        ("server", "bind"),
        ("web", "bind"),
        ("login", "server"),
        ("passphrase", "old"),
        ("passphrase", "new"),
        ("completions", "shell"),
        ("__complete", "words"),
        ("put", "name"),
        ("put", "value"),
        ("put", "signatories"),
        ("put", "external_passphrase"),
        ("get", "name"),
        ("get", "request_id"),
        ("get", "external_passphrase"),
        ("rm", "name"),
        ("rekey", "name"),
        ("rekey", "old_external_passphrase"),
        ("rekey", "external_passphrase"),
        ("file put", "name"),
        ("file put", "mime"),
        ("file put", "signatories"),
        ("file put", "external_passphrase"),
        ("file get", "request_id"),
        ("file get", "external_passphrase"),
        ("file rm", "name"),
        ("file rotate", "name"),
        ("file rekey", "name"),
        ("file rekey", "old_external_passphrase"),
        ("file rekey", "external_passphrase"),
        ("key create", "name"),
        ("key create", "key_type"),
        ("key show", "name"),
        ("key jwks", "name"),
        ("key rotate", "name"),
        ("key rm", "name"),
        ("crypto encrypt", "text"),
        ("crypto encrypt", "key"),
        ("crypto encrypt", "aad"),
        ("crypto decrypt", "text"),
        ("crypto decrypt", "key"),
        ("crypto decrypt", "aad"),
        ("crypto sign", "text"),
        ("crypto sign", "key"),
        ("crypto verify", "text"),
        ("crypto verify", "signature"),
        ("crypto verify", "key"),
        ("crypto verify", "algorithm"),
        ("crypto hash", "text"),
        ("crypto hash", "algorithm"),
        ("crypto hash", "key"),
        ("crypto hash", "encoding"),
        ("crypto token issue", "key"),
        ("crypto token issue", "sub"),
        ("crypto token issue", "aud"),
        ("crypto token issue", "iss"),
        ("crypto token issue", "ttl"),
        ("crypto token issue", "nbf"),
        ("crypto token issue", "claims"),
        ("crypto token issue", "claims_json"),
        ("crypto token verify", "token"),
        ("crypto token verify", "key"),
        ("crypto token verify", "aud"),
        ("crypto keygen", "key_type"),
        ("crypto keygen", "format"),
        ("crypto datakey", "key"),
        ("crypto random", "encoding"),
        ("crypto derive-key", "algorithm"),
        ("crypto derive-key", "salt"),
        ("crypto password-verify", "hash"),
        ("crypto fingerprint", "text"),
        ("tunnel forward", "peer"),
        ("tunnel forward", "listen"),
        ("tunnel forward", "target"),
        ("tunnel accept", "from"),
        ("tunnel accept", "allow"),
        ("share reject", "id"),
        ("share trust", "client"),
        ("share trust", "fingerprint"),
        ("sync", "to"),
        ("sync", "every"),
        ("client create", "name"),
        ("client create", "role"),
        ("client rotate", "name"),
        ("client mfa-reset", "name"),
        ("client revoke", "name"),
        ("acl grant", "subject"),
        ("acl grant", "pattern"),
        ("acl grant", "expires_at"),
        ("acl grant", "not_before"),
        ("acl grant", "rate"),
        ("acl grant", "schedule"),
        ("acl revoke", "id"),
        ("domain create", "name"),
        ("domain create", "description"),
        ("domain use", "name"),
        ("domain members", "domain"),
        ("domain add-member", "domain"),
        ("domain add-member", "client"),
        ("domain add-member", "role"),
        ("domain rm-member", "domain"),
        ("domain rm-member", "client"),
        ("mfa verify", "code"),
        ("mfa require", "subject"),
        ("mfa exempt", "client"),
        ("mfa clear", "subject"),
        ("mfa-recover", "name"),
        ("rotate-ca", "admin"),
        ("login", "new_ca"),
        ("approve", "request_id"),
        ("requests", "id"),
        ("grants add", "grantee"),
        ("grants add", "pattern"),
        ("grants add", "kind"),
        ("grants add", "expires_at"),
        ("grants add", "not_before"),
        ("grants rm", "id"),
        ("audit", "before"),
        ("audit", "verify_archive"),
    ];

    fn walk_args(cmd: &clap::Command, path: &str, out: &mut Vec<(String, String, ArgKind, bool)>) {
        for arg in cmd.get_arguments() {
            if !arg.get_action().takes_values() {
                continue;
            }
            if !path.is_empty() && arg.is_global_set() {
                continue;
            }
            let ty = arg.get_value_parser().type_id();
            let typed_non_path = [
                TypeId::of::<bool>(),
                TypeId::of::<i8>(),
                TypeId::of::<i16>(),
                TypeId::of::<i32>(),
                TypeId::of::<i64>(),
                TypeId::of::<u8>(),
                TypeId::of::<u16>(),
                TypeId::of::<u32>(),
                TypeId::of::<u64>(),
                TypeId::of::<usize>(),
            ]
            .iter()
            .any(|t| ty == *t)
                || arg.get_value_parser().possible_values().is_some();
            out.push((
                path.to_string(),
                arg.get_id().as_str().to_string(),
                classify(path, arg),
                typed_non_path,
            ));
        }
        for sub in cmd.get_subcommands() {
            let p = if path.is_empty() {
                sub.get_name().to_string()
            } else {
                format!("{path} {}", sub.get_name())
            };
            walk_args(sub, &p, out);
        }
    }

    fn all_args() -> Vec<(String, String, ArgKind, bool)> {
        let mut cmd = crate::Cli::command();
        cmd.build();
        let mut out = Vec::new();
        walk_args(&cmd, "", &mut out);
        out
    }

    #[test]
    fn every_string_argument_is_classified() {
        let mut unclassified = Vec::new();
        for (path, id, kind, typed_non_path) in all_args() {
            if kind != ArgKind::Other || typed_non_path {
                continue;
            }
            let key = (path.as_str(), id.as_str());
            let known = NOT_PATHS.contains(&key)
                || OUTPUT_DEFAULTS_TO
                    .iter()
                    .any(|&(at, arg, _)| (at, arg) == key);
            if !known {
                unclassified.push(format!("(\"{path}\", \"{id}\"),"));
            }
        }
        assert!(
            unclassified.is_empty(),
            "New String-typed CLI arguments the web console hasn't classified. If one is read \
             or written as a local file, make it a PathBuf or add it to STRING_PATHS in \
             src/webui.rs; otherwise add it to NOT_PATHS in its tests:\n{}",
            unclassified.join("\n")
        );
    }

    #[test]
    fn the_known_path_arguments_are_found() {
        let found: Vec<(String, String)> = all_args()
            .into_iter()
            .filter(|(_, _, k, _)| *k == ArgKind::LocalPath)
            .map(|(p, i, _, _)| (p, i))
            .collect();
        for (p, i) in [
            ("file put", "path"),
            ("file get", "path"),
            ("key create", "import"),
            ("crypto encrypt", "input"),
            ("crypto encrypt", "out"),
            ("crypto encrypt", "key_file"),
            ("crypto decrypt", "out"),
            ("crypto keygen", "out"),
            ("crypto token issue", "key_file"),
            ("crypto verify", "public_key"),
            ("client create", "out"),
            ("client rotate", "out"),
            ("login", "bundle"),
        ] {
            assert!(
                found.contains(&(p.to_string(), i.to_string())),
                "{p} {i} should be a local path"
            );
        }
    }

    #[test]
    fn the_hand_listed_entries_still_exist() {
        let args: Vec<(String, String)> =
            all_args().into_iter().map(|(p, i, _, _)| (p, i)).collect();
        let has = |p: &str, i: &str| args.contains(&(p.to_string(), i.to_string()));
        for &(p, i) in STRING_PATHS.iter().chain(PROFILE_NAMES).chain(NOT_PATHS) {
            assert!(has(p, i), "stale entry: ({p:?}, {i:?})");
        }
        for &(p, i, unless) in OUTPUT_DEFAULTS_TO {
            assert!(has(p, i) && has(p, unless), "stale entry: {p} {i} {unless}");
        }
    }

    // ---- tokenizer ---------------------------------------------------------

    #[test]
    fn tokenize_honours_quotes_without_expanding() {
        assert_eq!(
            tokenize(r#"put 'a b' "c d" e\ f $HOME `x`"#).unwrap(),
            vec!["put", "a b", "c d", "e f", "$HOME", "`x`"]
        );
        assert_eq!(tokenize("put 'it'\\''s'").unwrap(), vec!["put", "it's"]);
        assert!(tokenize("put 'open").is_err());
    }
}
