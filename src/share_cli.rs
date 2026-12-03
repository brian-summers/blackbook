//! Key sharing, client side: the local key store, the flows that send an
//! external item's key to another client or receive one, the key checks of
//! `bbk sync` ([`KeyWork`]), and `bbk share`.
//! The cryptography is in [`crate::share_crypto`], the server's part in
//! [`crate::share_api`].
//!
//! The local key store, `~/.bbk/share/<profile>.json`, holds:
//! - this profile's share identity, private keys included;
//! - the identity fingerprints pinned for other clients, and those the user
//!   trusted to receive keys (see [`send_trust`]);
//! - the data keys this client has received from other clients' items.
//!
//! The whole file is sealed with AES-256-GCM under a purpose-bound subkey of
//! the profile's client master key, so it's protected exactly as well as the
//! external items themselves: opening it takes the profile passphrase, or the
//! unlock agent's cached key.

use base64::Engine as _;
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use zeroize::{Zeroize, Zeroizing};

use crate::blackbook_core::{aead_open, aead_open_aad, aead_seal_aad};
use crate::client::{self, BlackbookClient, ClientError, Session};
use crate::share_api::{
    AccessChange, ItemKind, ItemName, PickupResponse, PublishedIdentity, RequestView, RotationView,
};
use crate::share_crypto::{self, ShareContext, ShareIdentity, ShareSecret, StoredShareSecret};
use crate::{AppError, Result};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const STORE_LABEL: &[u8] = b"blackbook/share-store/v1";

fn crypto_err(e: share_crypto::ShareError) -> AppError {
    AppError::Crypto(e.to_string())
}

/// `one` when `n` is 1, else `n` followed by `many`.
fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        one.to_string()
    } else {
        format!("{n} {many}")
    }
}

/// Names for a report: "bob", "bob and carol", "bob, carol and 2 others".
fn people(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, b, c] => format!("{a}, {b} and {c}"),
        [a, b, rest @ ..] => format!("{a}, {b} and {} others", rest.len()),
    }
}

#[derive(Default, Serialize, Deserialize)]
struct StoreData {
    #[serde(default)]
    identity: Option<StoredShareSecret>,
    /// What was last published (identity fingerprint, certificate
    /// fingerprint, server), so publishing is skipped until one changes.
    #[serde(default)]
    published: Option<String>,
    /// Client name → pinned identity fingerprint: the first one seen, or
    /// the one the user trusted. A different one is refused.
    #[serde(default)]
    pins: BTreeMap<String, String>,
    /// Client name → the identity fingerprint the user trusted to receive
    /// keys: with `bbk share trust`, or by confirming it in `bbk sync`. Keys
    /// to items this client sealed go only to these. A pin made on receiving
    /// a key isn't one: the server could have chosen it.
    #[serde(default)]
    trusted: BTreeMap<String, String>,
    /// [`item_slot`] → the key received for that item.
    #[serde(default)]
    keys: BTreeMap<String, ReceivedKey>,
}

#[derive(Serialize, Deserialize)]
struct ReceivedKey {
    key_id: String,
    /// base64 of the data key.
    dek: String,
    from: String,
}

impl Drop for ReceivedKey {
    fn drop(&mut self) {
        self.dek.zeroize();
    }
}

/// The file on disk: the sealed [`StoreData`].
#[derive(Serialize, Deserialize)]
struct SealedStore {
    v: u8,
    ct: String,
}

fn item_slot(kind: ItemKind, domain: &str, name: &str) -> String {
    format!("{}\n{domain}\n{name}", kind.as_str())
}

/// This profile's local key store (see the module docs).
pub struct KeyStore {
    path: PathBuf,
    cmk: Zeroizing<[u8; 32]>,
    /// Associated data: the label and the profile name, so a store copied
    /// into another profile's place doesn't open.
    aad: Vec<u8>,
    data: StoreData,
}

impl KeyStore {
    /// The store of the active profile.
    pub fn open(session: &Session) -> Result<Self> {
        Self::open_named(session, &client::active_profile())
    }

    /// The store of the named profile, whose session `session` is.
    pub fn open_named(session: &Session, profile: &str) -> Result<Self> {
        let cmk = Zeroizing::new(session.cmk_bytes().ok_or_else(|| {
            AppError::Config(
                "this profile has no client master key, which key sharing needs; run `bbk login` again"
                    .into(),
            )
        })?);
        let path = Session::profile_file("share", profile, ".json")?;
        let aad = [STORE_LABEL, profile.as_bytes()].concat();
        let key = crate::crypto_ops::cmk_subkey(cmk.as_slice(), "share-store");
        let data = match std::fs::read(&path) {
            Ok(bytes) => {
                let opened = serde_json::from_slice::<SealedStore>(&bytes)
                    .ok()
                    .and_then(|s| B64.decode(s.ct).ok())
                    .and_then(|ct| aead_open_aad(&ct, key.as_slice(), &aad).ok())
                    .map(Zeroizing::new);
                match opened {
                    Some(pt) => serde_json::from_slice(&pt)?,
                    None => {
                        // Sealed under another CMK (the profile was set up
                        // again) or damaged. Keep it, out of the way.
                        let secs = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let aside = path.with_extension(format!("json.unreadable-{secs}"));
                        std::fs::rename(&path, &aside)?;
                        eprintln!(
                            "warning: the key store {} doesn't open with this profile's client master \
                             key (was the profile set up again?). Moved it to {} and starting a new one: \
                             keys shared with you before will be asked for again.",
                            path.display(),
                            aside.display()
                        );
                        StoreData::default()
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StoreData::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path,
            cmk,
            aad,
            data,
        })
    }

    fn save(&self) -> Result<()> {
        let pt = Zeroizing::new(serde_json::to_vec(&self.data)?);
        let key = crate::crypto_ops::cmk_subkey(self.cmk.as_slice(), "share-store");
        let ct = aead_seal_aad(&pt, key.as_slice(), &self.aad)
            .map_err(|e| AppError::Crypto(e.to_string()))?;
        let out = serde_json::to_vec(&SealedStore {
            v: 1,
            ct: B64.encode(ct),
        })?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Write then rename, so an interrupted write can't leave half a store.
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, out)?;
        Session::harden(&tmp)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// This profile's share identity, created on first use.
    fn identity(&mut self) -> Result<ShareSecret> {
        if let Some(s) = &self.data.identity {
            return ShareSecret::from_stored(s).map_err(crypto_err);
        }
        let s = ShareSecret::generate().map_err(crypto_err)?;
        self.data.identity = Some(s.to_stored().map_err(crypto_err)?);
        self.data.published = None;
        self.save()?;
        Ok(s)
    }

    /// The id of the key held for the item, or `"none"`: the value of the
    /// held-key header on a read.
    pub fn held_key_id(&self, kind: ItemKind, domain: &str, name: &str) -> String {
        self.data
            .keys
            .get(&item_slot(kind, domain, name))
            .map(|k| k.key_id.clone())
            .unwrap_or_else(|| "none".into())
    }

    /// The key held for the item, if it's the one with `key_id`.
    pub fn key_for(
        &self,
        kind: ItemKind,
        domain: &str,
        name: &str,
        key_id: &str,
    ) -> Option<Zeroizing<[u8; 32]>> {
        let k = self.data.keys.get(&item_slot(kind, domain, name))?;
        if k.key_id != key_id {
            return None;
        }
        let raw = Zeroizing::new(B64.decode(&k.dek).ok()?);
        let dek: [u8; 32] = raw.as_slice().try_into().ok()?;
        Some(Zeroizing::new(dek))
    }

    /// Checks a peer's identity against the certificate the server vouches
    /// for, and returns its fingerprint. The server issues certificates, so
    /// this alone doesn't show the identity is the peer's: the pins do.
    fn verify_peer(peer: &PublishedIdentity) -> Result<String> {
        let name = &peer.client;
        let sig = B64.decode(&peer.cert_sig).map_err(|_| {
            AppError::Crypto(format!("{name}'s share identity has a malformed signature"))
        })?;
        share_crypto::verify_identity(
            name,
            &peer.cert_pem,
            &peer.cert_fingerprint,
            &peer.identity,
            &sig,
        )
        .map_err(|e| AppError::Crypto(format!("{name}'s share identity: {e}")))
    }

    /// Checks the identity of a client that sent this one a key, pinning it
    /// on first use. Refuses an identity that differs from the pinned one.
    /// Receiving stays trust-on-first-use; sending never is ([`send_trust`]).
    fn trust_sender(&mut self, peer: &PublishedIdentity) -> Result<ShareIdentity> {
        let name = &peer.client;
        let fp = Self::verify_peer(peer)?;
        let was = [self.data.pins.get(name), self.data.trusted.get(name)]
            .into_iter()
            .flatten()
            .find(|p| **p != fp);
        if let Some(was) = was {
            return Err(changed_identity(name, was, &fp));
        }
        if !self.data.pins.contains_key(name) {
            eprintln!(
                "pinned {name}'s share identity {} (first use)",
                share_crypto::display_fingerprint(&fp)
            );
            self.data.pins.insert(name.clone(), fp);
            self.save()?;
        }
        Ok(peer.identity.clone())
    }

    /// Trusts `fp` as `name`'s identity, to send keys to and to receive
    /// them from: after the user checked it with them.
    fn trust_identity(&mut self, name: &str, fp: &str) -> Result<Option<String>> {
        let old = self.data.pins.insert(name.to_string(), fp.to_string());
        let old_trusted = self.data.trusted.insert(name.to_string(), fp.to_string());
        self.save()?;
        Ok(old_trusted.or(old).filter(|o| o != fp))
    }
}

/// The error for a peer whose identity isn't the one pinned or trusted.
fn changed_identity(name: &str, was: &str, fp: &str) -> AppError {
    let name = shown(name);
    AppError::Crypto(format!(
        "{name}'s share identity has changed: you pinned {}, and the server now has {}. \
         If {name} set up their profile again, check the new fingerprint with them \
         (they run `bbk share whoami`), then run `bbk share trust {name} {fp}`.",
        share_crypto::display_fingerprint(was),
        share_crypto::display_fingerprint(fp),
    ))
}

/// Whether this client may send a key to a peer whose identity has the
/// fingerprint `fp`.
#[derive(Debug, PartialEq, Eq)]
enum SendTrust {
    /// The user trusted this identity for the name: send.
    Trusted,
    /// The user hasn't trusted an identity for the name yet, and is at a
    /// terminal in `bbk sync` to be asked.
    Ask,
    /// Not trusted yet, with no one to ask: send nothing. The request stays
    /// pending until the user trusts the identity.
    Untrusted,
    /// Another identity is pinned or trusted for the name: refuse.
    Changed { was: String },
}

/// Decides [`SendTrust`] from the name's pin, the identity the user trusted
/// for it, and whether the user can be asked (`attended`: by hand, in
/// `bbk sync` without `--yes`).
///
/// An identity is trusted only by the user: with `bbk share trust`, or by
/// answering yes in `bbk sync`. A pin made on first use when receiving a key
/// doesn't count, since the server chose the identity it showed. Only a name
/// of printable ASCII is asked about: one with control characters, spaces or
/// look-alike letters could pass for another. Others can still be trusted
/// with `bbk share trust`.
fn send_trust(
    name: &str,
    fp: &str,
    pinned: Option<&str>,
    trusted: Option<&str>,
    attended: bool,
) -> SendTrust {
    if let Some(was) = [trusted, pinned].into_iter().flatten().find(|p| *p != fp) {
        return SendTrust::Changed {
            was: was.to_string(),
        };
    }
    if trusted == Some(fp) {
        SendTrust::Trusted
    } else if attended && !name.is_empty() && name.chars().all(|c| c.is_ascii_graphic()) {
        SendTrust::Ask
    } else {
        SendTrust::Untrusted
    }
}

/// A server-supplied name, safe to print: anything but printable ASCII is
/// escaped, so it can't pass for another name.
fn shown(name: &str) -> String {
    if name.chars().all(|c| c.is_ascii_graphic()) {
        name.to_string()
    } else {
        name.escape_default().to_string()
    }
}

/// Asks the user at the terminal whether to trust `name`'s identity `fp` and
/// send it keys. Anything but yes is no, and so is having no terminal.
fn ask_trust(name: &str, fp: &str) -> bool {
    use std::io::IsTerminal;
    if crate::credstore::prompts_suppressed() || !std::io::stdin().is_terminal() {
        return false;
    }
    eprintln!(
        "{name}'s share identity is new to you: you haven't trusted it to receive keys yet.\n    \
         {}\n\
         Check this fingerprint with {name} out of band, not through Blackbook (they run \
         `bbk share whoami`): a compromised server could show its own identity as {name}'s.",
        share_crypto::display_fingerprint(fp)
    );
    eprint!("Does it match? Trust it, and send {name} keys? [y/N] ");
    let answer = crate::read_stdin_line();
    matches!(answer.trim(), "y" | "Y" | "yes")
}

/// The report line for keys not sent because the user hasn't trusted their
/// recipient's identity yet. Says how to check it and trust it.
fn untrusted_line(name: &str, fp: &str, items: &[String]) -> String {
    let name = shown(name);
    let fp = share_crypto::display_fingerprint(fp);
    let (waits, sends) = if items.len() == 1 {
        ("its request waits", "it")
    } else {
        ("their requests wait", "them")
    };
    format!(
        "{} to {name}: you haven't trusted {name}'s share identity yet, so {waits}. \
         Check its fingerprint with {name} out of band (they run `bbk share whoami`); \
         if it matches, run `bbk share trust {name} \"{fp}\"`, and the next sync sends {sends}",
        people(items)
    )
}

/// This client's identity, published unless the server already has this
/// identity with this certificate. Returns it with this client's name.
async fn ensure_published(
    bb: &BlackbookClient,
    session: &Session,
    store: &mut KeyStore,
    force: bool,
) -> Result<(ShareSecret, String)> {
    let me = store.identity()?;
    let name = bb.whoami().await?.name;
    let (Some(cert_pem), Some(key_pem)) = (session.cert_pem.as_deref(), session.key_pem.as_deref())
    else {
        return Err(AppError::Config(
            "this profile has no client certificate to sign a share identity with".into(),
        ));
    };
    let cert_fp = crate::tunnel_crypto::cert_fingerprint(cert_pem)
        .map_err(|e| AppError::Crypto(e.to_string()))?;
    let marker = format!(
        "{}:{cert_fp}:{}",
        me.identity().fingerprint().map_err(crypto_err)?,
        bb.server_url()
    );
    if force || store.data.published.as_deref() != Some(marker.as_str()) {
        let sig = share_crypto::sign_identity(key_pem, cert_pem, &name, me.identity())
            .map_err(crypto_err)?;
        bb.share_publish_identity(me.identity(), cert_pem, &B64.encode(sig))
            .await?;
        store.data.published = Some(marker);
        store.save()?;
    }
    Ok((me, name))
}

/// Publishes this profile's share identity, best effort: called after login so
/// that others can share keys with this client before it first asks.
pub async fn publish_after_login(bb: &BlackbookClient, session: &Session, profile: &str) {
    let result = async {
        let mut store = KeyStore::open_named(session, profile)?;
        ensure_published(bb, session, &mut store, true).await
    }
    .await;
    if let Err(e) = result {
        eprintln!("note: couldn't publish a share identity yet ({e}); it will be published when first needed");
    }
}

/// Publishes this profile's share identity (`force`: even if it was
/// published before), for `bbk sync`.
pub async fn publish(bb: &BlackbookClient, session: &Session, force: bool) -> Result<()> {
    let mut store = KeyStore::open(session)?;
    ensure_published(bb, session, &mut store, force).await?;
    Ok(())
}

/// Says what's waiting on this client, if anything: after a login, when it
/// doesn't sync on its own.
pub async fn print_waiting(bb: &BlackbookClient) {
    let rotations = bb.share_rotations().await.unwrap_or_default();
    let requests = bb.share_requests().await.unwrap_or_default();
    let keys = rotations.iter().filter(|r| r.key_id.is_some()).count();
    let phrases = rotations.len() - keys;
    let mut waiting = Vec::new();
    if keys > 0 {
        waiting.push(count(keys, "one key to rotate", "keys to rotate"));
    }
    if !requests.is_empty() {
        waiting.push(count(requests.len(), "one key request", "key requests"));
    }
    if phrases > 0 {
        waiting.push(count(
            phrases,
            "one passphrase to change",
            "passphrases to change",
        ));
    }
    if !waiting.is_empty() {
        let next = if keys > 0 || !requests.is_empty() {
            "Run `bbk sync`"
        } else {
            "See `bbk share ls`"
        };
        eprintln!("waiting on you: {}. {next}", waiting.join(", "));
    }
}

// ---------------------------------------------------------------------------
// Reading an item sealed by someone else
// ---------------------------------------------------------------------------

/// The held-key header value for reading the item, or `None` when this
/// profile can't take part in sharing (no CMK), in which case reads behave
/// as before key sharing.
pub fn held_key(session: &Session, kind: ItemKind, domain: &str, name: &str) -> Option<String> {
    session.cmk_bytes()?;
    KeyStore::open(session)
        .ok()
        .map(|s| s.held_key_id(kind, domain, name))
}

/// The received key for the item, if this client holds the one with `key_id`.
pub fn received_key(
    session: &Session,
    kind: ItemKind,
    domain: &str,
    name: &str,
    key_id: Option<&str>,
) -> Option<Zeroizing<[u8; 32]>> {
    KeyStore::open(session)
        .ok()?
        .key_for(kind, domain, name, key_id?)
}

/// What happened after the server said the key was needed.
pub enum KeyOutcome {
    /// The waiting share was collected: read again.
    Received,
    /// No share was waiting; the sealer has been asked for one.
    Requested { sealer: String },
}

/// Handles a `KeyNeeded` answer: collects the waiting share if there is one,
/// otherwise asks the sealer for one. `sealer` is the client the answer says
/// sealed the item: a share from anyone else is refused.
pub async fn on_key_needed(
    bb: &BlackbookClient,
    session: &Session,
    kind: ItemKind,
    name: &str,
    share_ready: bool,
    sealer: &str,
) -> Result<KeyOutcome> {
    let mut store = KeyStore::open(session)?;
    let (me, my_name) = ensure_published(bb, session, &mut store, false).await?;
    if share_ready {
        if let Some(p) = bb.share_pickup(kind.as_str(), name).await? {
            // The signature covers the item the share is for, so a share for
            // another item couldn't pass as this one; still, refuse it rather
            // than file it away.
            if p.kind != kind || p.name != name || p.domain != bb.domain() {
                return Err(AppError::Crypto(format!(
                    "the server returned a key share for {} '{}' in '{}' when asked for '{name}'",
                    p.kind.as_str(),
                    p.name,
                    p.domain
                )));
            }
            // Only the item's sealer can deliver its key, so a share signed
            // by anyone else isn't one to accept.
            if p.sender.client != sealer {
                return Err(AppError::Crypto(format!(
                    "the server returned a key share for '{name}' from {}, but says {} sealed it; \
                     not accepting it",
                    shown(&p.sender.client),
                    shown(sealer)
                )));
            }
            receive(&mut store, &me, &my_name, &p)?;
            bb.share_ack(&p.share_id).await?;
            return Ok(KeyOutcome::Received);
        }
    }
    let sealer = match bb.share_request(kind.as_str(), name).await {
        Ok(s) => s,
        // The server lost the identity (a database restore, say): publish
        // it again and retry once.
        Err(ClientError::Api {
            status: 409,
            message,
        }) if message.ends_with("[no_identity]") => {
            ensure_published(bb, session, &mut store, true).await?;
            bb.share_request(kind.as_str(), name).await?
        }
        Err(e) => return Err(e.into()),
    };
    Ok(KeyOutcome::Requested { sealer })
}

/// Opens a collected share and keeps its key.
fn receive(
    store: &mut KeyStore,
    me: &ShareSecret,
    my_name: &str,
    p: &PickupResponse,
) -> Result<()> {
    let sender = store.trust_sender(&p.sender)?;
    let ctx = ShareContext {
        domain: &p.domain,
        kind: p.kind.as_str(),
        name: &p.name,
        key_id: &p.key_id,
        sender: &p.sender.client,
        recipient: my_name,
    };
    let blob = B64
        .decode(&p.share)
        .map_err(|_| AppError::Crypto("the key share isn't valid base64".into()))?;
    let dek = share_crypto::open(me, &sender, &ctx, &blob).map_err(crypto_err)?;
    store.data.keys.insert(
        item_slot(p.kind, &p.domain, &p.name),
        ReceivedKey {
            key_id: p.key_id.clone(),
            dek: B64.encode(dek.as_slice()),
            from: p.sender.client.clone(),
        },
    );
    store.save()?;
    eprintln!("received the key to '{}' from {}", p.name, p.sender.client);
    Ok(())
}

// ---------------------------------------------------------------------------
// Sending keys for items this client sealed
// ---------------------------------------------------------------------------

/// Unwraps an item's data key from its envelope header with this profile's
/// CMK (envelope mode 0: the CMK wraps the key directly; see main.rs).
fn unwrap_with_cmk(header: &[u8], cmk: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let bad = || AppError::Crypto("malformed envelope header".into());
    match crate::share_api::envelope_seal(header) {
        Some((crate::share_api::Seal::Cmk, end)) => {
            let salt_len = header[14] as usize;
            let wrapped = header.get(15 + salt_len + 4..end).ok_or_else(bad)?;
            let dek = Zeroizing::new(aead_open(wrapped, cmk).map_err(|_| {
                AppError::Crypto(
                    "this profile's client master key doesn't open the item's key (was it sealed from another profile?)"
                        .into(),
                )
            })?);
            let dek: [u8; 32] = dek.as_slice().try_into().map_err(|_| bad())?;
            Ok(Zeroizing::new(dek))
        }
        _ => Err(bad()),
    }
}

#[derive(Default)]
struct DeliverReport {
    sent: Vec<String>,
    skipped: Vec<String>,
}

/// What became of one request.
enum Delivered {
    Sent,
    /// Not sent: the user hasn't trusted the recipient's identity, which has
    /// this fingerprint. The request stays pending.
    Untrusted(String),
}

/// Delivers the given requests: unwraps each item's key, encrypts it to the
/// recipient's identity, and hands it to the server. Only to an identity the
/// user trusted ([`send_trust`]): when `attended`, the user is asked about
/// one they haven't, at the terminal; otherwise its requests are left
/// pending, and the report says how to trust it.
async fn deliver(
    bb: &BlackbookClient,
    session: &Session,
    store: &mut KeyStore,
    requests: &[RequestView],
    attended: bool,
) -> Result<DeliverReport> {
    let (me, my_name) = ensure_published(bb, session, store, false).await?;
    let mut report = DeliverReport::default();
    // (recipient, fingerprint) → the items not sent to it, in order.
    let mut untrusted: Vec<((String, String), Vec<String>)> = Vec::new();
    // Recipients the user said no to, so each is asked once.
    let mut declined = std::collections::BTreeSet::new();
    for r in requests {
        let what = format!("'{}' to {}", r.name, r.recipient);
        let result: Result<Delivered> = async {
            if let Some(why) = &r.blocked {
                return Err(AppError::Client(why.clone()));
            }
            let peer = r.recipient_identity.as_ref().ok_or_else(|| {
                AppError::Client(format!(
                    "{} hasn't published a share identity yet; it's published when they log in or read the item",
                    r.recipient
                ))
            })?;
            // The identity in the request is the server's word; the one sent
            // to must be named in the request too, or a pin could be checked
            // for one name and the key sealed to another.
            if peer.client != r.recipient {
                return Err(AppError::Crypto(format!(
                    "the server gave {}'s share identity for a request from {}",
                    shown(&peer.client),
                    shown(&r.recipient)
                )));
            }
            let fp = KeyStore::verify_peer(peer)?;
            let name = r.recipient.as_str();
            let decision = send_trust(
                name,
                &fp,
                store.data.pins.get(name).map(String::as_str),
                store.data.trusted.get(name).map(String::as_str),
                attended && !declined.contains(name),
            );
            match decision {
                SendTrust::Trusted => {}
                SendTrust::Changed { was } => return Err(changed_identity(name, &was, &fp)),
                SendTrust::Ask if ask_trust(name, &fp) => {
                    store.trust_identity(name, &fp)?;
                }
                SendTrust::Ask | SendTrust::Untrusted => return Ok(Delivered::Untrusted(fp)),
            }
            let recipient = peer.identity.clone();
            let header = B64
                .decode(r.header.as_deref().unwrap_or_default())
                .map_err(|_| AppError::Crypto("malformed envelope header".into()))?;
            let dek = unwrap_with_cmk(&header, store.cmk.as_slice())?;
            if share_crypto::key_id(dek.as_slice()) != r.key_id {
                return Err(AppError::Crypto(
                    "the item's key doesn't match its recorded key id".into(),
                ));
            }
            let ctx = ShareContext {
                domain: &r.domain,
                kind: r.kind.as_str(),
                name: &r.name,
                key_id: &r.key_id,
                sender: &my_name,
                recipient: &r.recipient,
            };
            let blob = share_crypto::seal(&me, &recipient, &ctx, &dek).map_err(crypto_err)?;
            bb.share_deliver(&r.id, &r.key_id, &B64.encode(blob)).await?;
            Ok(Delivered::Sent)
        }
        .await;
        match result {
            Ok(Delivered::Sent) => report.sent.push(what),
            Ok(Delivered::Untrusted(fp)) => {
                if attended {
                    declined.insert(r.recipient.clone());
                }
                let who = (r.recipient.clone(), fp);
                let item = format!("'{}'", r.name);
                match untrusted.iter_mut().find(|(k, _)| *k == who) {
                    Some((_, items)) => items.push(item),
                    None => untrusted.push((who, vec![item])),
                }
            }
            Err(e) => report.skipped.push(format!("{what}: {e}")),
        }
    }
    report.skipped.extend(
        untrusted
            .iter()
            .map(|((name, fp), items)| untrusted_line(name, fp, items)),
    );
    Ok(report)
}

fn print_report(report: &DeliverReport) {
    for s in &report.sent {
        eprintln!("shared the key to {s}");
    }
    for s in &report.skipped {
        eprintln!("not shared yet: {s}");
    }
}

/// After a store or a grant: delivers the requests the server says this
/// client should fulfil now. Failures are reported, not returned: the store
/// or grant itself succeeded, and `bbk sync` can finish the job.
///
/// The server chose these requests, and no one is asked: a key goes only to
/// an identity the user already trusted. The others are reported and left
/// pending.
pub async fn deliver_now(bb: &BlackbookClient, session: &Session, ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    let result = async {
        let mut store = KeyStore::open(session)?;
        let pending: Vec<RequestView> = bb
            .share_requests()
            .await?
            .into_iter()
            .filter(|r| ids.contains(&r.id))
            .collect();
        deliver(bb, session, &mut store, &pending, false).await
    }
    .await;
    match result {
        Ok(report) => print_report(&report),
        Err(e) => eprintln!("couldn't share the key yet ({e}); run `bbk sync` to retry"),
    }
}

/// Prints what granting a read rule found among external items. Then, for
/// the items the granting client sealed itself, rotates their keys and
/// delivers the new ones.
pub async fn after_grant(bb: &BlackbookClient, session: &Session, sharing: &serde_json::Value) {
    let Ok(s) = serde_json::from_value::<crate::share_api::GrantSharing>(sharing.clone()) else {
        return;
    };
    let n = count;
    if s.already > 0 {
        eprintln!(
            "external items: {} already held",
            n(s.already, "one key is", "keys are")
        );
    }
    for w in &s.waiting {
        eprintln!(
            "external items: {} waiting on {}, who runs `bbk sync` to rotate {} and send {}",
            n(w.requests, "one key request is", "key requests are"),
            w.sealer,
            if w.requests == 1 {
                "its key"
            } else {
                "their keys"
            },
            if w.requests == 1 {
                "the new one"
            } else {
                "the new ones"
            }
        );
    }
    if s.out_of_band > 0 {
        eprintln!(
            "external items: {} sealed with a passphrase; {} owner changes {} (`bbk rekey NAME`) and gives the new {} to its readers",
            n(s.out_of_band, "one is", "are"),
            if s.out_of_band == 1 { "its" } else { "their" },
            if s.out_of_band == 1 { "it" } else { "them" },
            if s.out_of_band == 1 { "one" } else { "ones" }
        );
    }
    if s.immutable > 0 {
        eprintln!(
            "external items: {} immutable, so {} shared without a new key",
            n(s.immutable, "one is", "are"),
            if s.immutable == 1 {
                "its key is"
            } else {
                "their keys are"
            }
        );
    }
    if s.resident > 0 {
        eprintln!(
            "external items: {} resident {}, whose ciphertext is only on the owner's disk; they can't be shared through the server",
            n(s.resident, "one is a", "are"),
            if s.resident == 1 { "file" } else { "files" }
        );
    }
    if s.legacy > 0 {
        eprintln!(
            "external items: {} sealed before key sharing; whoever stored {} runs `bbk rekey NAME` (or `bbk file rekey NAME`) to make {} shareable",
            n(s.legacy, "one was", "were"),
            if s.legacy == 1 { "it" } else { "them" },
            if s.legacy == 1 { "it" } else { "them" }
        );
    }
    if !s.yours.is_empty() {
        // The clients just granted are new readers: they get keys made after
        // the grant, so the items are rotated before anything is sent.
        let mine: Vec<ItemName> = bb
            .share_requests()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|r| s.yours.contains(&r.id))
            .map(|r| ItemName {
                domain: r.domain,
                kind: r.kind,
                name: r.name,
            })
            .collect();
        rotate_now(bb, session, &mine).await;
    }
    deliver_now(bb, session, &s.yours).await;
}

/// Prints what a change to who may read external items (a rule revoked, a
/// membership changed, a client revoked) calls for. Then rotates the keys of
/// the items the client that made the change sealed itself.
pub async fn after_access_change(
    bb: &BlackbookClient,
    session: &Session,
    sharing: Option<&serde_json::Value>,
) {
    let Some(v) = sharing.filter(|v| !v.is_null()) else {
        return;
    };
    let Ok(c) = serde_json::from_value::<AccessChange>(v.clone()) else {
        return;
    };
    for w in &c.waiting {
        eprintln!(
            "external items: {} must be rotated by {}, who runs `bbk sync`",
            count(w.count, "one key", "keys"),
            w.sealer
        );
    }
    for p in &c.by_hand {
        let one = p.count == 1;
        eprintln!(
            "external items: {} {} sealed with a passphrase {} a new one; {} changes {} (`bbk rekey NAME`) and gives the new {} to those who still read {}",
            count(p.count, "one item", "items"),
            p.sealer,
            if one { "needs" } else { "need" },
            p.sealer,
            if one { "it" } else { "them" },
            if one { "one" } else { "ones" },
            if one { "it" } else { "them" }
        );
    }
    if c.immutable > 0 {
        eprintln!(
            "external items: {} immutable, so {} can't be rotated",
            count(c.immutable, "one is", "are"),
            if c.immutable == 1 {
                "its key"
            } else {
                "their keys"
            }
        );
    }
    if !c.yours.is_empty() {
        eprintln!(
            "external items: {} you sealed {} a new key; rotating now",
            count(c.yours.len(), "one item", "items"),
            if c.yours.len() == 1 { "needs" } else { "need" }
        );
        rotate_now(bb, session, &c.yours).await;
    }
}

/// Rotates the keys due on the named items, which this client sealed, and
/// delivers the new keys to the clients that held the old ones. Failures are
/// reported: `bbk sync` finishes the job.
async fn rotate_now(bb: &BlackbookClient, session: &Session, items: &[ItemName]) {
    if items.is_empty() {
        return;
    }
    let rotations = match bb.share_rotations().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("couldn't rotate the keys yet ({e}); run `bbk sync` to retry");
            return;
        }
    };
    let due: Vec<&RotationView> = rotations
        .iter()
        .filter(|r| {
            r.key_id.is_some()
                && items
                    .iter()
                    .any(|i| i.domain == r.domain && i.kind == r.kind && i.name == r.name)
        })
        .collect();
    let report = rotate(session, None, &due).await;
    print_rotations_done(&report);
    deliver_now(bb, session, &report.requests).await;
}

#[derive(Default)]
struct RotateReport {
    rotated: Vec<String>,
    skipped: Vec<String>,
    /// Requests for the new keys from the clients that held the old ones.
    requests: Vec<String>,
}

/// Why a rotation's read was refused, when the user has to act on it.
#[derive(Debug, PartialEq, Eq)]
enum ReadGate {
    /// The read takes an MFA code: none was given, it was wrong or already
    /// used, or the client hasn't enrolled.
    Mfa,
    /// The read takes K-of-N approval: none was asked for, or it's pending.
    Approval,
}

/// The [`ReadGate`] an error from a rotation's read names, if any.
fn read_gate(message: &str) -> Option<ReadGate> {
    let has = |codes: &[&str]| codes.iter().any(|c| message.contains(c));
    if has(&["[mfa_required]", "[mfa_failed]", "[mfa_not_enrolled]"]) {
        Some(ReadGate::Mfa)
    } else if has(&["[approval_pending]", "[approval_required]"]) {
        Some(ReadGate::Approval)
    } else {
        None
    }
}

/// Rotates the keys of the given items, which this client sealed.
///
/// After the first read refused for MFA, it tries no more in this pass: a
/// code works once, and each further read could use up K-of-N approvals
/// before failing the same way. It says so once.
async fn rotate(session: &Session, mfa: Option<String>, due: &[&RotationView]) -> RotateReport {
    let mut report = RotateReport::default();
    let mut mfa_stop: Option<String> = None;
    let mut after_stop = 0usize;
    for r in due {
        let what = format!("'{}'", r.name);
        if let Some(why) = &r.blocked {
            report.skipped.push(format!("{what}: {why}"));
            continue;
        }
        if mfa_stop.is_some() {
            after_stop += 1;
            continue;
        }
        match crate::rotate_item(session, mfa.clone(), r).await {
            Ok(ids) => {
                report.rotated.push(what);
                report.requests.extend(ids);
            }
            Err(e) => {
                let m = e.to_string();
                match read_gate(&m) {
                    Some(ReadGate::Mfa) => mfa_stop = Some(what),
                    Some(ReadGate::Approval) => report.skipped.push(format!(
                        "{what}: reading it takes K-of-N approval; once you have an advance grant for it, run `bbk sync`"
                    )),
                    None => report.skipped.push(format!("{what}: {m}")),
                }
            }
        }
    }
    if let Some(what) = mfa_stop {
        let more = match after_stop {
            0 => String::new(),
            n => format!(
                ", and {} until then",
                count(n, "one more waits", "more wait")
            ),
        };
        report.skipped.push(format!(
            "{what}: reading it takes an MFA code, and each code is good for one read, so \
             this pass rotated no more{more}; run `bbk --mfa CODE sync` with a new code (no \
             verified authenticator yet? `bbk mfa verify CODE` if you enrolled one, else \
             `bbk mfa enroll`)"
        ));
    }
    report
}

fn print_rotations_done(report: &RotateReport) {
    for s in &report.rotated {
        eprintln!("rotated the key of {s}");
    }
    for s in &report.skipped {
        eprintln!("not rotated yet: {s}");
    }
}

// ---------------------------------------------------------------------------
// The key checks of `bbk sync`
// ---------------------------------------------------------------------------

/// What the key checks found waiting on this client: rotations due on items
/// it sealed, and other clients' requests for their keys.
pub struct KeyWork {
    rotations: Vec<RotationView>,
    requests: Vec<RequestView>,
}

/// What running the key checks did, one line each.
#[derive(Default)]
pub struct KeyReport {
    /// "rotated the key of 'x'", "shared the key to 'x' to bob".
    pub done: Vec<String>,
    /// "not rotated yet: …", "not shared yet: …".
    pub not_yet: Vec<String>,
}

impl KeyWork {
    /// Lists the work. `to` keeps only the requests from that client: every
    /// rotation that's due is still made.
    pub async fn list(bb: &BlackbookClient, to: Option<&str>) -> Result<Self> {
        let rotations = bb.share_rotations().await?;
        let requests = bb
            .share_requests()
            .await?
            .into_iter()
            .filter(|r| to.map_or(true, |t| r.recipient == t))
            .collect();
        Ok(Self {
            rotations,
            requests,
        })
    }

    /// The rotations this client makes. Passphrase changes are listed too,
    /// but only their owner can make them.
    fn due(&self) -> Vec<&RotationView> {
        self.rotations
            .iter()
            .filter(|r| r.key_id.is_some())
            .collect()
    }

    /// Whether there's nothing to rotate or send.
    pub fn is_empty(&self) -> bool {
        self.due().is_empty() && self.requests.is_empty()
    }

    /// Lists the rotations, passphrase changes and requests.
    pub fn print(&self) {
        print_rotations(&self.rotations);
        print_requests(&self.requests);
    }

    /// The confirmation to ask for: "Rotate 2 keys, then send one key to bob?".
    pub fn question(&self) -> String {
        let due = self.due();
        let recipients: std::collections::BTreeSet<&str> =
            self.requests.iter().map(|r| r.recipient.as_str()).collect();
        let rotate_what = count(due.len(), "one key", "keys");
        let send_what = format!(
            "{} to {}",
            count(self.requests.len(), "one key", "keys"),
            recipients.into_iter().collect::<Vec<_>>().join(", ")
        );
        match (due.is_empty(), self.requests.is_empty()) {
            (false, false) => format!("Rotate {rotate_what}, then send {send_what}?"),
            (false, true) => format!("Rotate {rotate_what}?"),
            _ => format!("Send {send_what}?"),
        }
    }

    /// The passphrase changes waiting on the owner, one line each, for a sync
    /// that runs on its own and so doesn't list them.
    pub fn by_hand(&self) -> Vec<String> {
        self.rotations
            .iter()
            .filter(|r| r.key_id.is_none())
            .map(|r| {
                format!(
                    "change the passphrase of {} {}/{} ({}), then give the new one to those who still read it",
                    r.kind.as_str(),
                    r.domain,
                    r.name,
                    why(r)
                )
            })
            .collect()
    }

    /// Rotates the keys that are due, then sends the keys asked for: those of
    /// the requests listed, and those of the clients that held a rotated key.
    /// Keys go only to identities the user trusted. `attended` (by hand, at a
    /// terminal, without `--yes`): the user is asked about the others.
    /// Otherwise their requests are left pending, and the report says how to
    /// trust them.
    pub async fn run(
        &self,
        bb: &BlackbookClient,
        session: &Session,
        mfa: Option<String>,
        attended: bool,
    ) -> KeyReport {
        // Rotations first: no key goes out while one is due on it.
        let rotated = rotate(session, mfa, &self.due()).await;
        let mut report = KeyReport::default();
        report.done.extend(
            rotated
                .rotated
                .iter()
                .map(|s| format!("rotated the key of {s}")),
        );
        report.not_yet.extend(
            rotated
                .skipped
                .iter()
                .map(|s| format!("not rotated yet: {s}")),
        );
        // Then the requests, as they are now: a rotated item's request names
        // its new key.
        let ids: Vec<&str> = rotated
            .requests
            .iter()
            .map(String::as_str)
            .chain(self.requests.iter().map(|r| r.id.as_str()))
            .collect();
        if ids.is_empty() {
            return report;
        }
        let sent = async {
            let pending: Vec<RequestView> = bb
                .share_requests()
                .await?
                .into_iter()
                .filter(|r| ids.contains(&r.id.as_str()))
                .collect();
            if pending.is_empty() {
                return Ok(DeliverReport::default());
            }
            let mut store = KeyStore::open(session)?;
            deliver(bb, session, &mut store, &pending, attended).await
        }
        .await;
        match sent {
            Ok(d) => {
                report
                    .done
                    .extend(d.sent.iter().map(|s| format!("shared the key to {s}")));
                report
                    .not_yet
                    .extend(d.skipped.iter().map(|s| format!("not shared yet: {s}")));
            }
            Err(e) => report.not_yet.push(format!("couldn't send the keys: {e}")),
        }
        report
    }
}

// ---------------------------------------------------------------------------
// `bbk share`
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum ShareCmd {
    /// Show this client's share identity fingerprint, for others to check
    /// against what they pinned. Also publishes it.
    Whoami,
    /// List what's waiting on you: items you sealed whose keys must be
    /// rotated, or whose passphrases changed, because who may read them
    /// changed; and others who may read items you sealed and need their keys.
    /// `bbk sync` rotates and sends them.
    Ls,
    /// Decline a key request (its id is in `bbk share ls`).
    Reject { id: String },
    /// Trust CLIENT's share identity, after checking FINGERPRINT with them out
    /// of band (they run `bbk share whoami`). Keys to items you sealed are
    /// sent only to identities you trusted, with this or by answering yes in
    /// `bbk sync`. Also needed when a client set up its profile again.
    Trust { client: String, fingerprint: String },
}

/// Why a rotation is due: "bob lost access; new reader: carol".
fn why(r: &RotationView) -> String {
    let mut parts = Vec::new();
    if !r.revoked.is_empty() {
        parts.push(format!("{} lost access", people(&r.revoked)));
    }
    if !r.granted.is_empty() {
        let label = if r.granted.len() == 1 {
            "new reader"
        } else {
            "new readers"
        };
        parts.push(format!("{label}: {}", people(&r.granted)));
    }
    parts.join("; ")
}

fn print_rotations(rotations: &[RotationView]) {
    let (keys, phrases): (Vec<&RotationView>, Vec<&RotationView>) =
        rotations.iter().partition(|r| r.key_id.is_some());
    let line = |r: &RotationView| {
        let note = match &r.blocked {
            Some(reason) => format!("  [blocked: {reason}]"),
            None => String::new(),
        };
        println!(
            "  {} {}/{}  ({}){note}",
            r.kind.as_str(),
            r.domain,
            r.name,
            why(r)
        );
    };
    if !keys.is_empty() {
        println!("key rotations due (`bbk sync` rotates them):");
        keys.into_iter().for_each(line);
    }
    if !phrases.is_empty() {
        println!(
            "passphrases to change (`bbk rekey NAME` or `bbk file rekey NAME`, then give the new one to those who still read it):"
        );
        phrases.into_iter().for_each(line);
    }
}

fn print_requests(requests: &[RequestView]) {
    if requests.is_empty() {
        println!("(no key requests waiting on you)");
        return;
    }
    for r in requests {
        let note = match (&r.blocked, &r.recipient_identity) {
            (Some(why), _) => format!("  [blocked: {why}]"),
            (None, None) => "  [waiting for them to publish a share identity]".to_string(),
            (None, Some(_)) => String::new(),
        };
        println!(
            "{}  {} {}/{} → {}  ({}){note}",
            r.id,
            r.kind.as_str(),
            r.domain,
            r.name,
            r.recipient,
            &r.created_at[..r.created_at.len().min(19)]
        );
    }
}

pub async fn cmd_share(cmd: ShareCmd) -> Result<()> {
    let session = Session::load()?;
    let bb = crate::build_client(&session, None, None)?;
    match cmd {
        ShareCmd::Whoami => {
            let mut store = KeyStore::open(&session)?;
            let (me, name) = ensure_published(&bb, &session, &mut store, true).await?;
            let fp = me.identity().fingerprint().map_err(crypto_err)?;
            println!("{name}: {}", share_crypto::display_fingerprint(&fp));
        }
        ShareCmd::Ls => {
            print_rotations(&bb.share_rotations().await?);
            print_requests(&bb.share_requests().await?);
        }
        ShareCmd::Reject { id } => {
            bb.share_reject(&id).await?;
            println!("rejected request {id}");
        }
        ShareCmd::Trust {
            client: name,
            fingerprint,
        } => {
            let fp = share_crypto::parse_fingerprint(&fingerprint).ok_or_else(|| {
                AppError::Config("a fingerprint is 64 hex digits (spaces allowed)".into())
            })?;
            let mut store = KeyStore::open(&session)?;
            match store.trust_identity(&name, &fp)? {
                Some(o) => println!(
                    "{name}: now trusting {} (was {})",
                    share_crypto::display_fingerprint(&fp),
                    share_crypto::display_fingerprint(&o)
                ),
                None => println!(
                    "{name}: trusting {}",
                    share_crypto::display_fingerprint(&fp)
                ),
            }
            eprintln!("any keys waiting for {name} go out at your next sync");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn report_wording() {
        assert_eq!(people(&names(&["bob"])), "bob");
        assert_eq!(people(&names(&["bob", "carol"])), "bob and carol");
        assert_eq!(people(&names(&["a", "b", "c"])), "a, b and c");
        assert_eq!(people(&names(&["a", "b", "c", "d"])), "a, b and 2 others");
        assert_eq!(count(1, "one key", "keys"), "one key");
        assert_eq!(count(3, "one key", "keys"), "3 keys");
        let mut r = RotationView {
            domain: "team".into(),
            kind: ItemKind::Secret,
            name: "db-password".into(),
            key_id: None,
            granted: names(&["carol"]),
            revoked: names(&["bob"]),
            created_at: String::new(),
            blocked: None,
        };
        assert_eq!(why(&r), "bob lost access; new reader: carol");
        r.revoked.clear();
        r.granted = names(&["carol", "dave"]);
        assert_eq!(why(&r), "new readers: carol and dave");
    }

    #[test]
    fn a_rotation_read_refused_for_mfa_or_approval_is_recognised() {
        for code in ["mfa_required", "mfa_failed", "mfa_not_enrolled"] {
            assert_eq!(
                read_gate(&format!("api error (401): code needed [{code}]")),
                Some(ReadGate::Mfa),
                "{code}"
            );
        }
        // The 412 without a request id says approval_required; with one
        // that isn't approved yet, approval_pending.
        for code in ["approval_required", "approval_pending"] {
            assert_eq!(
                read_gate(&format!("api error (412): needs approval [{code}]")),
                Some(ReadGate::Approval),
                "{code}"
            );
        }
        assert_eq!(read_gate("api error (403): no [forbidden]"), None);
        assert_eq!(read_gate("mfa_required without brackets"), None);
    }

    const FP: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const OTHER: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn a_key_goes_only_to_an_identity_the_user_trusted() {
        for attended in [false, true] {
            // Trusted, by `share trust` or a yes in `bbk sync`.
            assert_eq!(
                send_trust("bob", FP, Some(FP), Some(FP), attended),
                SendTrust::Trusted
            );
            // Trusted before this store kept pins (or a pin was lost): still
            // the user's choice.
            assert_eq!(
                send_trust("bob", FP, None, Some(FP), attended),
                SendTrust::Trusted
            );
            // Changed: a different identity was trusted, or pinned on
            // receiving, and the server now shows another. Refused, asked
            // or not.
            for (pinned, trusted) in [
                (Some(OTHER), Some(OTHER)),
                (Some(OTHER), None),
                (None, Some(OTHER)),
                (Some(FP), Some(OTHER)),
                (Some(OTHER), Some(FP)),
            ] {
                assert_eq!(
                    send_trust("bob", FP, pinned, trusted, attended),
                    SendTrust::Changed {
                        was: OTHER.to_string()
                    },
                    "pinned {pinned:?}, trusted {trusted:?}, attended {attended}"
                );
            }
        }
        // First contact, or pinned only on receiving a key from them (the
        // server chose that identity): asked by hand at a terminal, never
        // sent to otherwise.
        for pinned in [None, Some(FP)] {
            assert_eq!(send_trust("bob", FP, pinned, None, true), SendTrust::Ask);
            assert_eq!(
                send_trust("bob", FP, pinned, None, false),
                SendTrust::Untrusted
            );
        }
        assert_eq!(
            send_trust("fc-carol.ops_2", FP, None, None, true),
            SendTrust::Ask
        );
        // A name that could print as another isn't asked about: control
        // characters, spaces, look-alike letters (Cyrillic 'о' here).
        for name in ["eve\r\x1b[2Kbob", "bob ", "b\u{43e}b", ""] {
            assert_eq!(
                send_trust(name, FP, None, None, true),
                SendTrust::Untrusted,
                "{name:?}"
            );
        }
    }

    #[test]
    fn an_untrusted_recipient_is_reported_with_how_to_trust_it() {
        let line = untrusted_line("bob", FP, &names(&["'db-password'"]));
        let shown_fp = share_crypto::display_fingerprint(FP);
        assert!(line.starts_with("'db-password' to bob: "), "{line}");
        assert!(line.contains("its request waits"), "{line}");
        assert!(line.contains("out of band"), "{line}");
        assert!(
            line.contains(&format!("`bbk share trust bob \"{shown_fp}\"`")),
            "{line}"
        );
        assert_eq!(
            share_crypto::parse_fingerprint(&shown_fp).as_deref(),
            Some(FP),
            "the command's fingerprint is one `share trust` reads"
        );
        let line = untrusted_line("bob", FP, &names(&["'a'", "'b'"]));
        assert!(line.starts_with("'a' and 'b' to bob: "), "{line}");
        assert!(line.contains("their requests wait"), "{line}");
        let line = untrusted_line("eve\nbob", FP, &names(&["'a'"]));
        assert!(
            !line.contains('\n'),
            "control characters are escaped: {line}"
        );
        let line = untrusted_line("b\u{43e}b", FP, &names(&["'a'"]));
        assert!(
            line.contains("b\\u{43e}b"),
            "look-alikes are escaped: {line}"
        );
    }
}
