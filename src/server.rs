// Blackbook Server Module
// HTTPS-only REST API with bearer-token + mTLS auth, per-resource ACLs, an
// append-only audit log, and file storage backed by encrypted blobs on disk.

use actix_web::http::StatusCode;
use actix_web::{middleware, web, App, HttpResponse, HttpServer, Result};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::RwLock;

use crate::audit_archive;
use crate::auth::{
    self, acl_check, action_name, audit, AclDecision, AuditStatus, AuthenticatedClient,
    PeerCertInfo, ResourceFlags,
};
use crate::blackbook_core::{
    aead_open, aead_seal, decrypt_aes_gcm, encrypt_aes_gcm, AclAction, BlackbookKey, Id,
};
use crate::keys_api;
use crate::share_api;
use crate::tls::SharedCa;
use sqlx::types::Json as SqlxJson;

// ---------------------------------------------------------------------------
// Request / response shapes (secrets — unchanged from prior round)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct StoreRequest {
    pub resource_name: String,
    pub description: Option<String>,
    pub data: String,
    /// Optional resource-policy flags — see [`auth::ResourceFlags`].
    #[serde(default)]
    pub flags: Option<auth::ResourceFlags>,
    /// Optional K-of-N approval policy. When set, reads require an open
    /// access-request with at least `threshold_k` distinct approvers from
    /// the named signatories.
    #[serde(default)]
    pub access_policy: Option<AccessPolicy>,
    /// If `false` (the default), storing a secret whose name already exists
    /// returns 409 Conflict. Set to `true` to intentionally replace the
    /// existing value; the caller must also hold `update` permission.
    #[serde(default)]
    pub overwrite: bool,
    /// Client-side ("external") storage: a base64 opaque envelope the client
    /// produced ({salt, wrapped_dek, ciphertext}). When set, the server stores
    /// it verbatim and never sees the plaintext or the data key — `data` is
    /// ignored. Decryption requires the client passphrase, which never leaves
    /// the client.
    #[serde(default)]
    pub external: Option<String>,
    /// For an external envelope sealed under the client's master key: the id
    /// of its data key ([`crate::share_crypto::key_id`]), which names it in
    /// key shares. Ignored for any other value.
    #[serde(default)]
    pub key_id: Option<String>,
    /// A rotation of an external secret's key by its sealer: the id of the
    /// key the new envelope replaces. The store must overwrite the secret as
    /// it is now (see [`share_api::check_rotation_store`]).
    #[serde(default)]
    pub rotates: Option<String>,
}

/// K-of-N approval policy attached to a resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessPolicy {
    /// Number of distinct signatories whose approval is required before the
    /// resource can be read. Must be 1..=signatories.len().
    pub threshold_k: i32,
    /// Who may approve. In a store request: client *names*. As stored with
    /// the resource: the client ids those names resolved to at store time,
    /// so the JSONB never holds plaintext identifiers.
    pub signatories: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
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
    pub status: String, // "pending" | "ready" | "consumed" | "expired"
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct StoreResponse {
    pub resource_id: String,
    pub resource_name: String,
    pub created_at: String,
    pub encryption_method: String,
    pub status: String,
    /// Key-share requests the storing client should fulfil now: clients that
    /// held the item's previous key and are asked for the new one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub share_requests: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RetrieveRequest {
    pub resource_id: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RetrieveResponse {
    pub resource_id: String,
    pub resource_name: String,
    pub data: String,
    pub created_at: String,
    pub updated_at: String,
    /// True when this is a client-side ("external") secret: `data` is empty
    /// and `envelope` carries the base64 opaque blob for the client to
    /// decrypt with its passphrase.
    #[serde(default)]
    pub external: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<String>,
    /// For an envelope sealed under a client master key: its data key's id,
    /// so a client holding a shared key can tell whether it's the right one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DeleteRequest {
    pub resource_id: String,
    pub confirm: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DeleteResponse {
    pub deleted: bool,
    pub resource_id: String,
    pub deleted_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
    pub message: String,
    pub request_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub database: String,
    pub version: String,
    pub uptime: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WhoamiResponse {
    pub id: String,
    pub name: String,
    pub role: String,
    pub auth_method: String,
    /// The caller's private user domain (`~<name>`), if it exists. Lets the CLI
    /// default a fresh profile to the user's own domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_domain: Option<String>,
    /// The caller must set up MFA before it can do anything else.
    #[serde(default)]
    pub mfa_setup_required: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateClientRequest {
    pub name: String,
    #[serde(default = "default_user_role")]
    pub role: String,
    pub ttl_days: Option<i64>,
}
fn default_user_role() -> String {
    "user".into()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RotateClientRequest {
    pub ttl_days: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ClientSummary {
    pub id: String,
    pub name: String,
    pub role: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GrantAclRequest {
    /// Either a client name (direct grant) or `null` if `group_domain` is set.
    pub client_name: Option<String>,
    /// Either a domain name (group grant — applies to every member of that
    /// domain) or `null` if `client_name` is set.
    pub group_domain: Option<String>,
    /// Which domain this grant lives in (i.e. where the protected resources
    /// are). Defaults to `default`.
    #[serde(default)]
    pub domain: Option<String>,
    pub resource_pattern: String,
    pub actions: Vec<String>,
    /// Optional RFC3339 expiry. NULL = never.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Optional RFC3339 activation time. NULL = active immediately.
    #[serde(default)]
    pub not_before: Option<String>,
    /// Cap on the number of times this grant can authorize an action.
    #[serde(default)]
    pub max_uses: Option<i32>,
    /// Rate limit: at most `rate_max` authorizations per `rate_period_secs`
    /// (fixed window). Both must be set together, or neither.
    #[serde(default)]
    pub rate_max: Option<i32>,
    #[serde(default)]
    pub rate_period_secs: Option<i32>,
    /// 5-field cron schedule of allowed-access windows (mask semantics).
    /// NULL = always allowed. e.g. `* 9-17 * * 1-5` = weekdays 9–5.
    #[serde(default)]
    pub schedule: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_max: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_period_secs: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
}

// Domains

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateDomainRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DomainSummary {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AddMemberRequest {
    pub client_name: String,
    #[serde(default = "default_member_role")]
    pub role: String,
}
fn default_member_role() -> String {
    "user".to_string()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MemberSummary {
    pub client_name: String,
    pub role: String,
    pub added_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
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

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct FileSummary {
    pub id: String,
    pub name: String,
    pub owner: String,
    pub size: i64,
    pub mime_type: Option<String>,
    pub content_hash: String,
    pub created_at: String,
    pub updated_at: String,
    /// Client-side storage kind: "" (normal), "key" (external-key), or
    /// "resident". Only populated by list views.
    #[serde(default)]
    pub external: String,
    #[serde(default)]
    pub read_count: i64,
    #[serde(default)]
    pub flags: ResourceFlags,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exhausted_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_k: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatory_count: Option<usize>,
    /// On upload: key-share requests the uploading client should fulfil now
    /// (see [`StoreResponse::share_requests`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub share_requests: Vec<String>,
}

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AppState {
    pub keys: Arc<RwLock<BlackbookKey>>,
    pub db: PgPool,
    pub start_time: std::time::SystemTime,
    pub ca: SharedCa,
    pub data_dir: PathBuf,
    /// 32-byte key derived from `BlackbookKey::hmac` at boot. Used to MAC
    /// the audit log hash chain. Kept on the AppState (not re-derived on
    /// every call) because audit writes happen on every request and the
    /// scrypt-derived handle is non-trivial to recompute.
    pub audit_hmac_key: Arc<Vec<u8>>,
    /// 32-byte key derived from `BlackbookKey::index` at boot. Used to
    /// HMAC resource names into opaque `name_id` lookup ids so the
    /// plaintext name doesn't appear in WHERE clauses or query logs.
    pub name_index_key: Arc<Vec<u8>>,
    /// 32-byte AES key derived from `BlackbookKey::index.handle_with_info(
    /// b"metadata-enc/v1")`. Used to encrypt *all* user-supplied metadata at
    /// rest (resource names, client/domain names, ACL patterns, audit
    /// resource/message, file mime/hash/size, …) via `enc_field` /
    /// `dec_field`. A DB-only attacker without this key sees only opaque
    /// IDs, ciphertext, and timestamps.
    pub metadata_enc_key: Arc<Vec<u8>>,
    /// 32-byte KEK derived from `BlackbookKey::file_dek_kek.handle_with_info(
    /// b"managed-keys/v1")`. Seals every managed-key version's material at
    /// rest (see [`crate::keys_api`]); derived once at boot like the others.
    pub managed_key_kek: Arc<Vec<u8>>,
    /// In-memory registry of live client↔client tunnels (the relay pairs two
    /// mTLS-authenticated clients and forwards opaque E2E frames). Ephemeral —
    /// no DB row; see [`crate::tunnel_relay`].
    pub tunnels: crate::tunnel_relay::TunnelHub,
    /// Who must have MFA ([`crate::mfa_policy`]), from `BLACKBOOK_REQUIRE_MFA`.
    pub require_mfa: crate::mfa_policy::RequireMfa,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn request_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Length-prefixed keyed SHA3-256 used for every deterministic lookup id
/// in the database. The `scope` string is a domain-separation tag so that
/// e.g. a resource-name id and a client-name id derived from the same key
/// can never collide. Output is 64 hex chars (32 bytes).
pub fn hmac_id(index_key: &[u8], scope: &[u8], parts: &[&[u8]]) -> String {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(scope);
    h.update(&[0u8]);
    h.update(&(index_key.len() as u32).to_be_bytes());
    h.update(index_key);
    for p in parts {
        h.update(&(p.len() as u32).to_be_bytes());
        h.update(p);
    }
    hex::encode(h.finalize())
}

/// HMAC a resource (secret/file) name into the opaque `name_id` used for DB
/// lookups. Deterministic for a given `(domain_id, name)` so the same name
/// in the same domain always maps to the same id — but the plaintext name
/// never appears in a `WHERE` clause or query log.
pub fn name_id_hex(index_key: &[u8], domain_id: &str, name: &str) -> String {
    hmac_id(
        index_key,
        b"blackbook-name-id/v1",
        &[domain_id.as_bytes(), name.as_bytes()],
    )
}

/// HMAC a client name into the opaque `clients.name_id` used for lookup.
pub fn client_name_id_hex(index_key: &[u8], name: &str) -> String {
    hmac_id(
        index_key,
        b"blackbook-client-name-id/v1",
        &[name.as_bytes()],
    )
}

/// HMAC a domain name into the opaque `domains.name_id` used for lookup.
pub fn domain_name_id_hex(index_key: &[u8], name: &str) -> String {
    hmac_id(
        index_key,
        b"blackbook-domain-name-id/v1",
        &[name.as_bytes()],
    )
}

/// HMAC a file's plaintext SHA3 content hash. The encrypted content-on-disk
/// path still binds to the original hash for integrity checks (decrypt →
/// rehash → compare HMAC), but the column itself reveals nothing to a DB
/// thief — they can no longer ask "do you have file with SHA3 X?".
pub fn file_hash_id_hex(index_key: &[u8], plaintext_hash_hex: &str) -> String {
    hmac_id(
        index_key,
        b"blackbook-file-hash-id/v1",
        &[plaintext_hash_hex.as_bytes()],
    )
}

/// Deterministically map a string to a 64-bit key for Postgres advisory
/// locks (`pg_advisory_xact_lock`). Used to serialize find-or-create on the
/// access-request dedup tuple without a unique constraint that would need a
/// nullable-aware partial index to also cover the consumed/expired cases.
fn advisory_key(s: &str) -> i64 {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(s.as_bytes());
    let d = h.finalize();
    i64::from_be_bytes(d[..8].try_into().unwrap())
}

/// AEAD-encrypt one piece of metadata under the master `metadata_enc` key.
/// Random 12-byte nonce is prepended; output is `nonce || ciphertext || tag`.
/// Two encryptions of the same plaintext produce *different* ciphertexts —
/// equality / sort / filter on the resulting BYTEA column is not possible
/// by design, which is why every column we encrypt is paired with a
/// deterministic `*_id` HMAC for the lookup paths that need one.
pub fn enc_field(
    metadata_enc_key: &[u8],
    plaintext: &[u8],
) -> std::result::Result<Vec<u8>, String> {
    aead_seal(plaintext, metadata_enc_key).map_err(|e| format!("metadata encrypt: {e}"))
}

/// Inverse of `enc_field`. Returns plaintext bytes.
pub fn dec_field(
    metadata_enc_key: &[u8],
    ciphertext: &[u8],
) -> std::result::Result<Vec<u8>, String> {
    aead_open(ciphertext, metadata_enc_key).map_err(|e| format!("metadata decrypt: {e}"))
}

/// Encrypt a UTF-8 string with `enc_field` and return the ciphertext bytes.
pub fn enc_str(metadata_enc_key: &[u8], s: &str) -> std::result::Result<Vec<u8>, String> {
    enc_field(metadata_enc_key, s.as_bytes())
}

/// Decrypt a ciphertext to a UTF-8 string. Errors if the bytes aren't valid
/// UTF-8 — which would mean the column was overwritten with non-text data.
pub fn dec_str(metadata_enc_key: &[u8], ciphertext: &[u8]) -> std::result::Result<String, String> {
    let bytes = dec_field(metadata_enc_key, ciphertext)?;
    String::from_utf8(bytes).map_err(|e| format!("metadata decrypt: not utf-8: {e}"))
}

/// Query-string `?domain=NAME` that resource endpoints accept. Defaults to
/// the `default` domain so existing flows keep working without flags.
#[derive(Debug, Deserialize, Default)]
pub struct DomainQuery {
    #[serde(default)]
    pub domain: Option<String>,
}

impl DomainQuery {
    pub fn name(&self) -> &str {
        self.domain.as_deref().unwrap_or("default")
    }
}

/// Policy parameters accepted on `file put` as query-string fields (the body
/// is the raw file bytes, so flags can't ride in a JSON body the way they do
/// for secrets). Parsed alongside `DomainQuery` — each `web::Query` extractor
/// ignores fields it doesn't declare. Mirrors the secret `put` flags + K-of-N.
///
/// Only flags, numbers and key ids belong here. Key material and client names
/// ride in headers ([`UploadHeaders`]): a URL is the part of a request that
/// ends up in logs. `signatories`, `meta` and `key_component` are declared
/// only so that a client still sending them here is refused
/// ([`Self::url_borne_secrets`]), never served.
#[derive(Debug, Deserialize, Default)]
pub struct FilePolicyQuery {
    #[serde(default)]
    pub mfa_required: Option<bool>,
    #[serde(default)]
    pub delete_on_read: Option<bool>,
    #[serde(default)]
    pub max_reads: Option<i64>,
    #[serde(default)]
    pub rotate_on_read: Option<bool>,
    #[serde(default)]
    pub preserve_on_cleanup: Option<bool>,
    #[serde(default)]
    pub no_overwrite: Option<bool>,
    #[serde(default)]
    pub overwrite: Option<bool>,
    /// K-of-N threshold. Requires the signatories, in [`SIGNATORIES_HEADER`].
    #[serde(default)]
    pub quorum: Option<i32>,
    /// Refused: the signatories' names now ride in [`SIGNATORIES_HEADER`].
    #[serde(default)]
    pub signatories: Option<String>,
    /// Client-side ("external") storage: the request body is already the
    /// client's ciphertext; the server stores it verbatim and keeps the
    /// base64 meta (salt + wrapped DEK, in [`EXTERNAL_META_HEADER`]) alongside.
    #[serde(default)]
    pub external: Option<bool>,
    /// Refused: the external meta now rides in [`EXTERNAL_META_HEADER`].
    #[serde(default)]
    pub meta: Option<String>,
    /// Phase 4 "resident" file: the ciphertext lives on the *client's* disk;
    /// the server stores only a manifest + the client-supplied key component
    /// (the server's half of the split file key, in [`KEY_COMPONENT_HEADER`]).
    /// Body is the client ciphertext only when `server_copy=true` (an opt-in
    /// encrypted backup); otherwise the body is discarded after hashing.
    #[serde(default)]
    pub resident: Option<bool>,
    /// Refused: the server's key half (`Kf_s`) now rides in
    /// [`KEY_COMPONENT_HEADER`]. In a URL it reached the request log in
    /// plaintext, which undid the split-key custody.
    #[serde(default)]
    pub key_component: Option<String>,
    /// Keep an encrypted backup copy of the client ciphertext server-side.
    #[serde(default)]
    pub server_copy: Option<bool>,
    /// For an external file whose meta is sealed under the client's master
    /// key: its data key's id (see [`StoreRequest::key_id`]).
    #[serde(default)]
    pub key_id: Option<String>,
    /// A rotation of an external file's key (see [`StoreRequest::rotates`]).
    #[serde(default)]
    pub rotates: Option<String>,
}

impl FilePolicyQuery {
    /// Build the `ResourceFlags` this upload should persist.
    fn flags(&self) -> ResourceFlags {
        ResourceFlags {
            mfa_required: self.mfa_required.unwrap_or(false),
            delete_on_read: self.delete_on_read.unwrap_or(false),
            max_reads: self.max_reads,
            rotate_on_read: self.rotate_on_read.unwrap_or(false),
            preserve_on_cleanup: self.preserve_on_cleanup.unwrap_or(false),
            no_overwrite: self.no_overwrite.unwrap_or(false),
        }
    }
    /// Parse the K-of-N policy, if requested: the threshold from the query,
    /// the signatory names from [`SIGNATORIES_HEADER`] (`signatories`).
    fn access_policy(
        &self,
        signatories: Option<&[String]>,
    ) -> std::result::Result<Option<AccessPolicy>, String> {
        let sigs: Option<Vec<String>> = signatories.map(|s| {
            s.iter()
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        });
        match (self.quorum, sigs) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err("signatories requires quorum".into()),
            (Some(_), None) => Err("quorum requires signatories".into()),
            (Some(_), Some(s)) if s.is_empty() => Err("quorum requires signatories".into()),
            (Some(k), Some(sigs)) => Ok(Some(AccessPolicy {
                threshold_k: k,
                signatories: sigs,
            })),
        }
    }
    /// The parameters this query carries that belong in headers: key material
    /// and names, which an older `bbk` put in the URL. The upload refuses
    /// them rather than read them, so a URL is never a way in for them.
    fn url_borne_secrets(&self) -> Vec<&'static str> {
        let mut found = Vec::new();
        if self.key_component.is_some() {
            found.push("key_component");
        }
        if self.meta.is_some() {
            found.push("meta");
        }
        if self.signatories.is_some() {
            found.push("signatories");
        }
        found
    }
}

/// Request header carrying a resident upload's server key half (`Kf_s`),
/// base64. The download hands it back under the same name.
pub(crate) const KEY_COMPONENT_HEADER: &str = "X-Blackbook-Key-Component";
/// Request header carrying an external upload's meta (salt + wrapped data
/// key), base64. The download hands it back under the same name.
pub(crate) const EXTERNAL_META_HEADER: &str = "X-Blackbook-External-Meta";
/// Request header carrying a K-of-N upload's signatory names; see
/// [`encode_signatories_header`].
pub(crate) const SIGNATORIES_HEADER: &str = "X-Blackbook-Signatories";

/// Encode signatory names for [`SIGNATORIES_HEADER`]: base64 of a JSON array.
/// A header value must be ASCII, and this carries any name unchanged, commas
/// included.
pub(crate) fn encode_signatories_header(names: &[String]) -> String {
    use base64::Engine as _;
    // Serializing a list of strings can't fail; an empty value would be
    // refused by the server anyway.
    base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(names).unwrap_or_default())
}

/// Decode [`SIGNATORIES_HEADER`]. Anything but base64 of a JSON array of
/// strings is refused.
fn decode_signatories_header(value: &str) -> std::result::Result<Vec<String>, String> {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| format!("{SIGNATORIES_HEADER} is not valid base64"))?;
    serde_json::from_slice(&raw)
        .map_err(|_| format!("{SIGNATORIES_HEADER} is not a JSON list of client names"))
}

/// A request header that may appear at most once. Absent is `Ok(None)`; a
/// repeated or non-ASCII value is refused rather than guessed at.
fn single_header<'a>(
    headers: &'a actix_web::http::header::HeaderMap,
    name: &str,
) -> std::result::Result<Option<&'a str>, String> {
    let mut values = headers.get_all(name);
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(format!("{name} was sent more than once"));
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| format!("{name} is not valid ASCII"))
}

/// The parts of a file upload that ride in headers rather than the URL. No
/// `Debug`: the key component is key material.
#[derive(Default)]
struct UploadHeaders {
    key_component: Option<String>,
    meta: Option<String>,
    signatories: Option<Vec<String>>,
}

impl UploadHeaders {
    fn parse(headers: &actix_web::http::header::HeaderMap) -> std::result::Result<Self, String> {
        Ok(Self {
            key_component: single_header(headers, KEY_COMPONENT_HEADER)?.map(str::to_string),
            meta: single_header(headers, EXTERNAL_META_HEADER)?.map(str::to_string),
            signatories: single_header(headers, SIGNATORIES_HEADER)?
                .map(decode_signatories_header)
                .transpose()?,
        })
    }
}

#[cfg(test)]
mod upload_header_tests {
    use super::*;
    use actix_web::http::header::{HeaderMap, HeaderName, HeaderValue};

    fn headers(pairs: &[(&'static str, &[u8])]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_static(k),
                HeaderValue::from_bytes(v).unwrap(),
            );
        }
        h
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn signatories_round_trip_any_name() {
        let sigs = names(&["alice", "bob,the,builder", "  spaced ", "émile", ""]);
        let encoded = encode_signatories_header(&sigs);
        assert!(encoded.is_ascii(), "a header value must be ASCII");
        assert!(HeaderValue::from_str(&encoded).is_ok());
        assert_eq!(decode_signatories_header(&encoded).unwrap(), sigs);
    }

    #[test]
    fn signatories_header_refuses_anything_else() {
        use base64::Engine as _;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        // A bare comma list, as the old query string carried it.
        assert!(decode_signatories_header("alice,bob").is_err());
        assert!(decode_signatories_header("").is_err());
        assert!(decode_signatories_header(&b64("alice,bob")).is_err());
        assert!(decode_signatories_header(&b64(r#"{"a":"b"}"#)).is_err());
        assert!(decode_signatories_header(&b64(r#"["alice", 7]"#)).is_err());
        assert!(decode_signatories_header(&b64("\"alice\"")).is_err());
    }

    #[test]
    fn upload_headers_parse() {
        let kc = "q".repeat(43) + "=";
        let sigs = encode_signatories_header(&names(&["alice", "bob"]));
        let h = headers(&[
            ("x-blackbook-key-component", kc.as_bytes()),
            ("x-blackbook-external-meta", b"bWV0YQ=="),
            ("x-blackbook-signatories", sigs.as_bytes()),
        ]);
        let u = UploadHeaders::parse(&h).unwrap();
        assert_eq!(u.key_component.as_deref(), Some(kc.as_str()));
        assert_eq!(u.meta.as_deref(), Some("bWV0YQ=="));
        assert_eq!(u.signatories, Some(names(&["alice", "bob"])));

        let none = UploadHeaders::parse(&HeaderMap::new()).unwrap();
        assert!(none.key_component.is_none() && none.meta.is_none() && none.signatories.is_none());
    }

    #[test]
    fn upload_headers_refuse_repeats_and_non_ascii() {
        let twice = headers(&[
            ("x-blackbook-key-component", b"AAAA"),
            ("x-blackbook-key-component", b"BBBB"),
        ]);
        assert!(UploadHeaders::parse(&twice).is_err());
        let non_ascii = headers(&[("x-blackbook-external-meta", "m\u{e9}ta".as_bytes())]);
        assert!(UploadHeaders::parse(&non_ascii).is_err());
        let bad_sigs = headers(&[("x-blackbook-signatories", b"alice,bob")]);
        assert!(UploadHeaders::parse(&bad_sigs).is_err());
    }

    fn query(q: &str) -> FilePolicyQuery {
        web::Query::<FilePolicyQuery>::from_query(q)
            .unwrap()
            .into_inner()
    }

    #[test]
    fn key_material_in_the_url_is_found() {
        assert!(query("resident=true&mfa_required=true&quorum=2&key_id=k1")
            .url_borne_secrets()
            .is_empty());
        assert_eq!(
            query("resident=true&key_component=QUFBQQ%3D%3D").url_borne_secrets(),
            vec!["key_component"]
        );
        // Empty still counts, and a percent-encoded name decodes to the same field.
        assert_eq!(
            query("key%5Fcomponent=").url_borne_secrets(),
            vec!["key_component"]
        );
        assert_eq!(
            query("external=true&meta=bWV0YQ&quorum=1&signatories=alice").url_borne_secrets(),
            vec!["meta", "signatories"]
        );
    }

    #[test]
    fn access_policy_takes_signatories_from_the_header() {
        let q = |k: Option<i32>| FilePolicyQuery {
            quorum: k,
            ..Default::default()
        };
        assert!(q(None).access_policy(None).unwrap().is_none());
        assert!(q(Some(1)).access_policy(None).is_err());
        assert!(q(None).access_policy(Some(&names(&["alice"]))).is_err());
        assert!(q(Some(1)).access_policy(Some(&names(&[" ", ""]))).is_err());
        let p = q(Some(2))
            .access_policy(Some(&names(&[" alice ", "", "bob"])))
            .unwrap()
            .unwrap();
        assert_eq!(p.threshold_k, 2);
        assert_eq!(p.signatories, names(&["alice", "bob"]));
    }
}

/// Resolve the domain or return a 404 response. Also enforces membership for
/// non-global-admins (admins skip this check).
pub(crate) async fn resolve_and_gate_domain(
    state: &AppState,
    client: &AuthenticatedClient,
    q: &DomainQuery,
) -> std::result::Result<(String, String), HttpResponse> {
    let domain_name = q.name();
    let id = match auth::resolve_domain(&state.db, &state.name_index_key, domain_name).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            return Err(err(
                StatusCode::NOT_FOUND,
                "no_such_domain",
                format!("domain '{}' does not exist", domain_name),
            ))
        }
        Err(e) => {
            return Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                e.to_string(),
            ))
        }
    };
    let allowed = auth::domain_member(&state.db, client, &id)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    if !allowed {
        return Err(err(
            StatusCode::FORBIDDEN,
            "not_member",
            format!("not a member of domain '{}'", domain_name),
        ));
    }
    Ok((id, domain_name.to_string()))
}

pub(crate) fn err(status: StatusCode, code: &str, message: impl Into<String>) -> HttpResponse {
    HttpResponse::build(status).json(ErrorResponse {
        error: code.into(),
        message: message.into(),
        request_id: request_id(),
    })
}

fn parse_actions(actions: &[String]) -> std::result::Result<i32, String> {
    let mut mask = 0i32;
    for a in actions {
        match a.to_ascii_lowercase().as_str() {
            "create" => mask |= auth::action_bit(AclAction::Create),
            "read" => mask |= auth::action_bit(AclAction::Read),
            "update" => mask |= auth::action_bit(AclAction::Update),
            "delete" => mask |= auth::action_bit(AclAction::Delete),
            other => return Err(format!("unknown action '{other}'")),
        }
    }
    if mask == 0 {
        return Err("at least one action required".into());
    }
    Ok(mask)
}

fn actions_from_mask(mask: i32) -> Vec<String> {
    let mut out = Vec::new();
    if mask & auth::action_bit(AclAction::Create) != 0 {
        out.push("create".into());
    }
    if mask & auth::action_bit(AclAction::Read) != 0 {
        out.push("read".into());
    }
    if mask & auth::action_bit(AclAction::Update) != 0 {
        out.push("update".into());
    }
    if mask & auth::action_bit(AclAction::Delete) != 0 {
        out.push("delete".into());
    }
    out
}

/// Checks a K-of-N policy in a store request: the threshold is between 1 and
/// the number of *distinct* signatories. A repeated name is one signatory, so
/// `--quorum 2 --signatories bob,bob` is refused here rather than stored as a
/// quorum nobody can ever meet.
fn invalid_policy(p: &AccessPolicy) -> Option<HttpResponse> {
    let distinct: std::collections::HashSet<&str> =
        p.signatories.iter().map(String::as_str).collect();
    if distinct.is_empty() {
        return Some(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "signatories list must not be empty",
        ));
    }
    if p.threshold_k < 1 || (p.threshold_k as usize) > distinct.len() {
        return Some(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "threshold_k must be 1..=the number of distinct signatories",
        ));
    }
    None
}

/// An external item's key is rotated by its sealer, through a read that
/// passes the item's K-of-N gate, and nobody approves their own read. So a
/// sealer who is one of the signatories needs K *other* signatories. With
/// fewer, the item could never be rotated, and so its key could never reach
/// a new reader: refuse such a policy when the item is stored.
fn unrotatable_policy(sealer: &str, ids: &[String], k: i32) -> Option<HttpResponse> {
    let others = ids.iter().filter(|i| i.as_str() != sealer).count();
    if ids.len() != others && (k.max(0) as usize) > others {
        Some(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "you are one of this client-side-encrypted item's signatories, and nobody approves their own read, so you could never rotate its key for a new reader: name at least the quorum in signatories besides yourself, or lower the quorum",
        ))
    } else {
        None
    }
}

/// Extract `(threshold_k, signatory_count)` from a stored `access_policy`
/// JSONB blob, for list views. Returns `(None, None)` when there's no K-of-N
/// policy. The signatory *ids* are never exposed — only the count — so the
/// list reveals that a quorum is required without leaking who can approve.
fn policy_threshold(policy: Option<&SqlxJson<serde_json::Value>>) -> (Option<i64>, Option<usize>) {
    match policy {
        None => (None, None),
        Some(SqlxJson(v)) => {
            let k = v.get("threshold_k").and_then(|x| x.as_i64());
            let n = v
                .get("signatories")
                .and_then(|x| x.as_array())
                .map(|a| a.len());
            (k, n)
        }
    }
}

/// Claim the use of the rule that allows `client` to act on `name`
/// ([`auth::acl_claim`]), once every other check has passed and before
/// anything is done. Returns the refusal, audited under `audit_action`, if
/// the rule has none left.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn claim_use(
    state: &AppState,
    client: &AuthenticatedClient,
    domain_id: &str,
    name: &str,
    action: AclAction,
    audit_action: &str,
    decision: AclDecision,
) -> Result<Option<HttpResponse>> {
    let claimed = auth::acl_claim(
        &state.db,
        &state.metadata_enc_key,
        client,
        domain_id,
        name,
        action,
        decision,
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    if claimed {
        return Ok(None);
    }
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        audit_action,
        Some(name),
        AuditStatus::Denied,
        Some("the rule's uses ran out"),
    )
    .await;
    Ok(Some(err(
        StatusCode::FORBIDDEN,
        "forbidden",
        format!(
            "not permitted to {} '{name}': the rule that allowed it has no uses left",
            action_name(action)
        ),
    )))
}

/// The client ids of a K-of-N policy's signatories, each once, from the names
/// in a request: names never go into the stored policy. Or the refusal, for
/// one that's no active client.
async fn signatory_ids(
    state: &AppState,
    names: &[String],
) -> Result<std::result::Result<Vec<String>, HttpResponse>> {
    let mut ids: Vec<String> = Vec::with_capacity(names.len());
    for name in names {
        let row: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM blackbook_clients WHERE name_id = $1 AND revoked_at IS NULL",
        )
        .bind(client_name_id_hex(&state.name_index_key, name))
        .fetch_optional(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
        let Some((id,)) = row else {
            return Ok(Err(err(
                StatusCode::BAD_REQUEST,
                "unknown_signatory",
                format!("signatory '{name}' is not a known client"),
            )));
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    Ok(Ok(ids))
}

/// The protections a store asks for that the item it overwrites doesn't have.
/// `asked_policy` has its signatories as client ids.
///
/// Protections are set when an item is created. Overwriting changes the value
/// and leaves them alone, so a store that asks for others is refused: to go
/// ahead would be to say "stored" of an item without the protection its owner
/// just asked for. Options left out ask for nothing.
fn missing_protections(
    has: &ResourceFlags,
    has_policy: Option<&AccessPolicy>,
    asked: &ResourceFlags,
    asked_policy: Option<&AccessPolicy>,
) -> Vec<&'static str> {
    let ids = |p: &AccessPolicy| -> std::collections::BTreeSet<String> {
        p.signatories.iter().cloned().collect()
    };
    let same_policy = match (asked_policy, has_policy) {
        (None, _) => true,
        (Some(a), Some(h)) => a.threshold_k == h.threshold_k && ids(a) == ids(h),
        (Some(_), None) => false,
    };
    [
        (asked.mfa_required && !has.mfa_required, "mfa-required"),
        (
            asked.delete_on_read && !has.delete_on_read,
            "delete-on-read",
        ),
        (
            asked.max_reads.is_some() && asked.max_reads != has.max_reads,
            "max-reads",
        ),
        (
            asked.rotate_on_read && !has.rotate_on_read,
            "rotate-on-read",
        ),
        (
            asked.preserve_on_cleanup && !has.preserve_on_cleanup,
            "preserve-on-cleanup",
        ),
        (asked.no_overwrite && !has.no_overwrite, "no-overwrite"),
        (!same_policy, "quorum"),
    ]
    .into_iter()
    .filter_map(|(missing, what)| missing.then_some(what))
    .collect()
}

/// The refusal for [`missing_protections`], if there are any.
fn refuse_missing_protections(name: &str, missing: &[&str]) -> Option<HttpResponse> {
    (!missing.is_empty()).then(|| {
        err(
            StatusCode::CONFLICT,
            "protections_differ",
            format!(
                "'{name}' exists without the protection you asked for ({}), and overwriting it \
                 changes only its value. Nothing was stored. Delete it and store it again to \
                 protect it, or overwrite it without those options.",
                missing.join(", ")
            ),
        )
    })
}

pub(crate) fn require_admin(client: &AuthenticatedClient) -> std::result::Result<(), HttpResponse> {
    if client.is_admin() {
        Ok(())
    } else {
        Err(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            "admin role required",
        ))
    }
}

/// Authorize a domain-scoped management action (ACL/member ops). Passes for a
/// global admin or an admin of `domain_id`. Domain admins are confined to
/// their own domain — this grants no global privilege.
async fn require_domain_admin(
    db: &PgPool,
    client: &AuthenticatedClient,
    domain_id: &str,
) -> std::result::Result<(), HttpResponse> {
    match auth::domain_admin(db, client, domain_id).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            "domain-admin role required for this domain",
        )),
        Err(e) => Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            e.to_string(),
        )),
    }
}

fn auth_method_str(m: auth::AuthMethod) -> &'static str {
    match m {
        auth::AuthMethod::MutualTlsAndToken => "mtls+token",
    }
}

// ---------------------------------------------------------------------------
// Public endpoint
// ---------------------------------------------------------------------------

pub async fn health_check(state: web::Data<AppState>) -> Result<HttpResponse> {
    let uptime = state.start_time.elapsed().map(|d| d.as_secs()).unwrap_or(0);
    let db_healthy = state.db.acquire().await.is_ok();
    Ok(HttpResponse::Ok().json(HealthResponse {
        status: if db_healthy { "healthy" } else { "degraded" }.into(),
        database: if db_healthy {
            "connected"
        } else {
            "disconnected"
        }
        .into(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime,
    }))
}

pub async fn whoami(
    state: web::Data<AppState>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    let method = auth_method_str(client.auth_method);
    // Report the caller's private user domain (`~<name>`) when it exists, so the
    // CLI can default a fresh profile to it.
    let dname = auth::user_domain_name(&client.name);
    let dname_id = domain_name_id_hex(&state.name_index_key, &dname);
    let has_user_domain: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM blackbook_domains d
         JOIN blackbook_domain_members m ON m.domain_id = d.id
         WHERE d.name_id = $1 AND d.archived_at IS NULL AND m.client_id = $2 LIMIT 1",
    )
    .bind(&dname_id)
    .bind(&client.id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let mfa_setup_required = crate::mfa_policy::setup_pending(&state, &client)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    Ok(HttpResponse::Ok().json(WhoamiResponse {
        mfa_setup_required,
        id: client.id,
        name: client.name,
        role: client.role,
        auth_method: method.into(),
        user_domain: has_user_domain.map(|_| dname),
    }))
}

// ---------------------------------------------------------------------------
// Secrets endpoints (string secrets via blackbook_secrets)
// ---------------------------------------------------------------------------

pub async fn store_data(
    state: web::Data<AppState>,
    req: web::Json<StoreRequest>,
    q: web::Query<DomainQuery>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    if req.resource_name.is_empty() {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "store",
            None,
            AuditStatus::Error,
            Some("empty resource_name"),
        )
        .await;
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "resource_name cannot be empty",
        ));
    }
    // Client-side ("external") storage: the value rides as an opaque base64
    // envelope the server can't open. When present, `data` is ignored.
    let external_blob: Option<Vec<u8>> = match req.external.as_deref() {
        Some(b64) => {
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|_| {
                    actix_web::error::ErrorBadRequest("external envelope is not valid base64")
                })?;
            if bytes.is_empty() {
                return Ok(err(
                    StatusCode::BAD_REQUEST,
                    "validation_error",
                    "external envelope cannot be empty",
                ));
            }
            Some(bytes)
        }
        None => None,
    };
    if external_blob.is_none() && req.data.is_empty() {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "store",
            Some(&req.resource_name),
            AuditStatus::Error,
            Some("empty data"),
        )
        .await;
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "data cannot be empty",
        ));
    }

    let (domain_id, _domain_name) = match resolve_and_gate_domain(&state, &client, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };

    let req_name_id = name_id_hex(&state.name_index_key, &domain_id, &req.resource_name);
    type Existing = (
        String,
        SqlxJson<ResourceFlags>,
        Option<SqlxJson<AccessPolicy>>,
    );
    let existed: Option<Existing> = sqlx::query_as(
        "SELECT resource_id, flags, access_policy FROM blackbook_secrets
         WHERE domain_id = $1 AND name_id = $2",
    )
    .bind(&domain_id)
    .bind(&req_name_id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;

    if let Some((_, SqlxJson(existing_flags), _)) = &existed {
        // Immutable resources can never be replaced, even with overwrite=true.
        if existing_flags.no_overwrite {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "create",
                Some(&req.resource_name),
                AuditStatus::Denied,
                Some("immutable: no_overwrite set"),
            )
            .await;
            return Ok(err(
                StatusCode::CONFLICT,
                "immutable",
                format!(
                    "'{}' is immutable (no_overwrite) and cannot be replaced; delete it first",
                    req.resource_name
                ),
            ));
        }
        if !req.overwrite {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "create",
                Some(&req.resource_name),
                AuditStatus::Denied,
                Some("already exists; overwrite not requested"),
            )
            .await;
            return Ok(err(
                StatusCode::CONFLICT,
                "already_exists",
                format!(
                    "'{}' already exists; set overwrite=true to replace it",
                    req.resource_name
                ),
            ));
        }
    }

    let action = if existed.is_some() {
        AclAction::Update
    } else {
        AclAction::Create
    };

    let decision = acl_check(
        &state.db,
        &state.metadata_enc_key,
        &client,
        &domain_id,
        &req.resource_name,
        action,
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    if !decision.is_allowed() {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            action_name(action),
            Some(&req.resource_name),
            AuditStatus::Denied,
            None,
        )
        .await;
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!(
                "not permitted to {} '{}'",
                action_name(action),
                req.resource_name
            ),
        ));
    }

    // For external secrets the server performs no *content* encryption — it
    // cannot, lacking the client key/passphrase. It still wraps the opaque
    // client envelope in its own at-rest AEAD below (see `external_at_rest`),
    // so a stolen database is worthless without the server's BlackbookKey.
    // Otherwise it applies the usual two-layer server-side envelope.
    let (layer1, layer2, wrapped): (Vec<u8>, Vec<u8>, String) = if external_blob.is_some() {
        (Vec::new(), Vec::new(), String::new())
    } else {
        let keys = state.keys.read().await;
        let primary = keys
            .secret_layer1
            .handle()
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let secondary = keys
            .secret_layer2
            .handle()
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let l1 = encrypt_aes_gcm(req.data.as_bytes(), &primary)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let l2 = encrypt_aes_gcm(&l1, &secondary)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let w = keys
            .serialize()
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        (l1, l2, w)
    };
    let is_external = external_blob.is_some();
    // Defense in depth: wrap the already-client-encrypted envelope in the
    // server's metadata AEAD before it touches the DB. The server still can't
    // read the plaintext (it lacks the client factor), but a DB-only thief now
    // also needs the server's BlackbookKey to recover even the opaque envelope.
    let external_at_rest: Option<Vec<u8>> = match external_blob.as_deref() {
        Some(b) => Some(
            enc_field(&state.metadata_enc_key, b)
                .map_err(actix_web::error::ErrorInternalServerError)?,
        ),
        None => None,
    };
    let enc_method = if is_external {
        "client-side (external) + server at-rest"
    } else {
        "AES-256-GCM (2-layer)"
    };
    // Key sharing (share_api.rs): the client that sealed an external secret
    // is the only one holding its data key, and the key's id names it in
    // shares. Only an envelope sealed under the client's CMK gets an id.
    let sealed_by: Option<&str> = is_external.then_some(client.id.as_str());
    let key_id = match share_api::stored_key_id(external_blob.as_deref(), req.key_id.as_deref()) {
        Ok(k) => k,
        Err(msg) => return Ok(err(StatusCode::BAD_REQUEST, "validation_error", msg)),
    };
    if let Some(rotates) = req.rotates.as_deref() {
        let current: Option<(bool, Option<String>, Option<String>)> = match &existed {
            Some((id, _, _)) => sqlx::query_as(
                "SELECT is_external, sealed_by, key_id FROM blackbook_secrets WHERE resource_id = $1",
            )
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?,
            None => None,
        };
        if let Some(resp) = share_api::check_rotation_store(
            &req.resource_name,
            &client,
            current,
            rotates,
            key_id.as_deref(),
        ) {
            return Ok(resp);
        }
    }

    // The K-of-N policy asked for, its signatories as client ids.
    let policy = match &req.access_policy {
        None => None,
        Some(p) => {
            if let Some(resp) = invalid_policy(p) {
                return Ok(resp);
            }
            let ids = match signatory_ids(&state, &p.signatories).await? {
                Ok(ids) => ids,
                Err(resp) => return Ok(resp),
            };
            if is_external {
                if let Some(resp) = unrotatable_policy(&client.id, &ids, p.threshold_k) {
                    return Ok(resp);
                }
            }
            Some(AccessPolicy {
                threshold_k: p.threshold_k,
                signatories: ids,
            })
        }
    };
    if let Some((_, SqlxJson(has), has_policy)) = &existed {
        let missing = missing_protections(
            has,
            has_policy.as_ref().map(|p| &p.0),
            &req.flags.clone().unwrap_or_default(),
            policy.as_ref(),
        );
        if let Some(resp) = refuse_missing_protections(&req.resource_name, &missing) {
            return Ok(resp);
        }
    }
    if let Some(resp) = claim_use(
        &state,
        &client,
        &domain_id,
        &req.resource_name,
        action,
        action_name(action),
        decision,
    )
    .await?
    {
        return Ok(resp);
    }

    let now = chrono::Utc::now();
    let mut response = if let Some((existing_id, _, _)) = existed {
        // A rotation replaces the key it names and no other: `$11` makes the
        // update a compare-and-swap against a store that raced it.
        let updated = sqlx::query(
            "UPDATE blackbook_secrets
             SET data_layer1 = $1, data_layer2 = $2, wrapped_key = $3,
                 is_external = $4, external_envelope = $5, encryption_method = $6, updated_at = $7,
                 sealed_by = $9, key_id = $10
             WHERE resource_id = $8 AND ($11::text IS NULL OR key_id = $11)",
        )
        .bind(&layer1)
        .bind(&layer2)
        .bind(&wrapped)
        .bind(is_external)
        .bind(external_at_rest.as_deref())
        .bind(enc_method)
        .bind(now)
        .bind(&existing_id)
        .bind(sealed_by)
        .bind(&key_id)
        .bind(req.rotates.as_deref())
        .execute(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?
        .rows_affected();
        if updated == 0 {
            return Ok(err(
                StatusCode::CONFLICT,
                "key_changed",
                format!(
                    "'{}' was stored again while it was being rotated; run `bbk sync` again",
                    req.resource_name
                ),
            ));
        }
        StoreResponse {
            resource_id: existing_id,
            resource_name: req.resource_name.clone(),
            created_at: now.to_rfc3339(),
            encryption_method: enc_method.into(),
            status: "updated".into(),
            share_requests: Vec::new(),
        }
    } else {
        let new_id = Id::new(32).to_hex();
        let flags_value = SqlxJson(req.flags.clone().unwrap_or_default());
        let policy_value = policy.as_ref().map(|p| {
            SqlxJson(serde_json::json!({
                "threshold_k": p.threshold_k,
                "signatories": p.signatories,
            }))
        });
        let resource_name_enc = enc_str(&state.metadata_enc_key, &req.resource_name)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
        sqlx::query(
            "INSERT INTO blackbook_secrets
             (resource_id, resource_name_enc, name_id, data_layer1, data_layer2, wrapped_key,
              is_external, external_envelope,
              created_at, updated_at, encryption_method, domain_id, flags, access_policy,
              sealed_by, key_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        )
        .bind(&new_id)
        .bind(&resource_name_enc)
        .bind(&req_name_id)
        .bind(&layer1)
        .bind(&layer2)
        .bind(&wrapped)
        .bind(is_external)
        .bind(external_at_rest.as_deref())
        .bind(now)
        .bind(now)
        .bind(enc_method)
        .bind(&domain_id)
        .bind(flags_value)
        .bind(policy_value)
        .bind(sealed_by)
        .bind(&key_id)
        .execute(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
        StoreResponse {
            resource_id: new_id,
            resource_name: req.resource_name.clone(),
            created_at: now.to_rfc3339(),
            encryption_method: enc_method.into(),
            status: "stored".into(),
            share_requests: Vec::new(),
        }
    };
    // A new value has a new data key: drop shares of the old one, and ask
    // the clients that held it for the new one.
    response.share_requests = share_api::after_store(
        &state,
        share_api::ItemKind::Secret,
        &response.resource_id,
        &client.id,
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        action_name(action),
        Some(&req.resource_name),
        AuditStatus::Ok,
        req.rotates.as_ref().map(|_| "key rotation"),
    )
    .await;
    Ok(HttpResponse::Created().json(response))
}

pub async fn retrieve_data(
    state: web::Data<AppState>,
    req: web::Json<RetrieveRequest>,
    q: web::Query<DomainQuery>,
    http_req: actix_web::HttpRequest,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    let (domain_id, _) = match resolve_and_gate_domain(&state, &client, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };
    // Look up by resource_id or by the HMAC of the name — the plaintext
    // name never enters the WHERE clause (see name_id_hex).
    let lookup_name_id = name_id_hex(&state.name_index_key, &domain_id, &req.resource_id);
    let row: Option<(
        String,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        String,
        String,
        String,
        SqlxJson<ResourceFlags>,
        i64,
        Option<SqlxJson<AccessPolicy>>,
        Option<chrono::NaiveDateTime>,
        bool,
        Option<Vec<u8>>,
    )> = sqlx::query_as(
        "SELECT resource_id, resource_name_enc, data_layer1, data_layer2, wrapped_key,
                created_at::text, updated_at::text, flags, read_count, access_policy, exhausted_at,
                is_external, external_envelope
         FROM blackbook_secrets
         WHERE domain_id = $1 AND (resource_id = $2 OR name_id = $3)",
    )
    .bind(&domain_id)
    .bind(&req.resource_id)
    .bind(&lookup_name_id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((
        res_id,
        name_enc,
        _l1,
        data_l2,
        _wrapped,
        created,
        updated,
        SqlxJson(flags),
        read_count,
        policy_opt,
        exhausted_at,
        is_external,
        external_envelope,
    )) = row
    else {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "read",
            Some(&req.resource_id),
            AuditStatus::NotFound,
            None,
        )
        .await;
        return Ok(err(
            StatusCode::NOT_FOUND,
            "not_found",
            "resource not found",
        ));
    };
    let res_name = dec_str(&state.metadata_enc_key, &name_enc)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
    let decision = acl_check(
        &state.db,
        &state.metadata_enc_key,
        &client,
        &domain_id,
        &res_name,
        AclAction::Read,
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    if !decision.is_allowed() {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "read",
            Some(&res_name),
            AuditStatus::Denied,
            None,
        )
        .await;
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!("not permitted to read '{res_name}'"),
        ));
    }

    // Tombstone: a previous read exhausted max_reads and scrubbed the crypto
    // material. The row is kept so the name slot remains occupied; reads
    // return 410 Gone (not 404 — the resource is *known* to have existed).
    if let Some(ts) = exhausted_at {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "read",
            Some(&res_name),
            AuditStatus::Denied,
            Some("tombstoned: data was scrubbed at exhaustion"),
        )
        .await;
        return Ok(err(
            StatusCode::GONE,
            "exhausted",
            format!(
                "'{res_name}' was exhausted at {} and its data has been scrubbed",
                ts.format("%Y-%m-%dT%H:%M:%SZ")
            ),
        ));
    }

    // An external secret sealed under someone else's CMK: a reader that doesn't
    // say it holds the current key (share_api::HELD_KEY_HEADER) is told it
    // needs it here, before any gate runs or the read counts. What it would
    // get is an envelope it can't open, and for a burn-after-reading secret,
    // nobody would any more.
    let mut served_key_id: Option<String> = None;
    // The sealer fetching the secret to rotate its key (share_api::
    // rotation_read): every gate below still applies, but the read isn't
    // counted against the secret's read limits.
    let rotate_hdr = http_req
        .headers()
        .get(share_api::ROTATE_HEADER)
        .and_then(|v| v.to_str().ok());
    let mut rotating = false;
    if is_external {
        let (sealed_by, key_id): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT sealed_by, key_id FROM blackbook_secrets WHERE resource_id = $1",
        )
        .bind(&res_id)
        .fetch_one(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
        let held = http_req
            .headers()
            .get(share_api::HELD_KEY_HEADER)
            .and_then(|v| v.to_str().ok());
        if let (Some(sealer), Some(kid)) = (&sealed_by, &key_id) {
            if *sealer != client.id && held != Some(kid.as_str()) {
                return share_api::key_needed(
                    &state,
                    share_api::ItemKind::Secret,
                    &res_id,
                    &res_name,
                    &client,
                    sealer,
                    kid,
                )
                .await;
            }
        }
        if let Some(r) = rotate_hdr {
            rotating = share_api::rotation_read(
                &state,
                share_api::ItemKind::Secret,
                &res_id,
                &client,
                sealed_by.as_deref(),
                key_id.as_deref(),
                r,
            )
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
            if !rotating {
                return Ok(share_api::not_rotating(&res_name));
            }
        }
        served_key_id = key_id;
    } else if rotate_hdr.is_some() {
        return Ok(share_api::not_rotating(&res_name));
    }

    // Fast soft-reject if the stale snapshot already shows the limit reached
    // — avoids consuming a K-of-N approval / advance-grant use for a read that
    // the atomic claim below would refuse anyway. Not the enforcement point.
    if let Some(max) = flags.max_reads.filter(|_| !rotating) {
        if read_count >= max {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "read",
                Some(&res_name),
                AuditStatus::Denied,
                Some("max_reads exhausted"),
            )
            .await;
            return Ok(err(
                StatusCode::FORBIDDEN,
                "max_reads",
                format!("'{res_name}' has reached its max_reads ({max})"),
            ));
        }
    }
    let _ = read_count; // superseded by the atomic claim below
                        // K-of-N threshold gate (live approvals ∪ advance grants). It only
                        // decides here; the approval is spent after the MFA gate passes, so a
                        // read MFA refuses doesn't use up anyone's approval.
    let mut kofn: Option<KofnRelease> = None;
    if let Some(SqlxJson(policy)) = policy_opt.as_ref() {
        let request_id_hdr = http_req
            .headers()
            .get("X-Blackbook-Request-Id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        match threshold_gate(
            &state,
            &client,
            "secret",
            &domain_id,
            &res_id,
            &res_name,
            policy,
            request_id_hdr,
        )
        .await?
        {
            KofnVerdict::Deny(resp) => return Ok(resp),
            KofnVerdict::Release(r) => kofn = Some(r),
        }
    }

    if flags.mfa_required {
        if let Err(denial) = mfa_check(&state, &client.id, &http_req).await? {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "read",
                Some(&res_name),
                AuditStatus::Denied,
                Some(denial.audit_message()),
            )
            .await;
            return Ok(mfa_denied(denial, "this resource"));
        }
    }

    // Every gate passed. Claim the rule's use first: a read it has none left
    // for doesn't use up anyone's approval.
    if let Some(resp) = claim_use(
        &state,
        &client,
        &domain_id,
        &res_name,
        AclAction::Read,
        "read",
        decision,
    )
    .await?
    {
        return Ok(resp);
    }

    // Then spend the K-of-N approval, before the read is claimed, so a
    // request consumed concurrently costs no read.
    if let Some(r) = kofn {
        if let Some(resp) = r.commit(&state, &client).await? {
            return Ok(resp);
        }
    }

    // Atomically claim this read BEFORE decrypting/serving, so concurrent
    // requests can't bypass max_reads / delete_on_read. The cap is the
    // tightest of max_reads and (1 for delete_on_read). The conditional
    // UPDATE … RETURNING either claims a slot (row returned) or refuses
    // (no row → already at the cap, or tombstoned in a race). An uncapped
    // resource just bumps the counter for stats.
    let cap: Option<i64> = match (flags.max_reads, flags.delete_on_read) {
        (Some(m), true) => Some(m.min(1)),
        (Some(m), false) => Some(m),
        (None, true) => Some(1),
        (None, false) => None,
    };
    let new_count: Option<i64> = if rotating {
        None
    } else if let Some(cap) = cap {
        let claimed: Option<(i64,)> = sqlx::query_as(
            "UPDATE blackbook_secrets SET read_count = read_count + 1
             WHERE resource_id = $1 AND exhausted_at IS NULL AND read_count < $2
             RETURNING read_count",
        )
        .bind(&res_id)
        .bind(cap)
        .fetch_optional(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
        match claimed {
            Some((c,)) => Some(c),
            None => {
                audit(
                    &state.db,
                    &state.audit_hmac_key,
                    &state.metadata_enc_key,
                    Some(&client.id),
                    "read",
                    Some(&res_name),
                    AuditStatus::Denied,
                    Some("read limit reached (atomic claim)"),
                )
                .await;
                return Ok(err(
                    StatusCode::FORBIDDEN,
                    "max_reads",
                    format!("'{res_name}' has reached its read limit"),
                ));
            }
        }
    } else {
        let _ = sqlx::query(
            "UPDATE blackbook_secrets SET read_count = read_count + 1 WHERE resource_id = $1",
        )
        .bind(&res_id)
        .execute(&state.db)
        .await;
        None
    };

    // Produce the served payload. External secrets are returned as the opaque
    // client envelope (base64). The server peels only its own at-rest AEAD
    // (added in store_data) — it still cannot read the client's plaintext.
    // Normal secrets are peeled through the two server-side layers here.
    let (data_out, envelope_out): (String, Option<String>) = if is_external {
        use base64::Engine as _;
        let at_rest = external_envelope.clone().unwrap_or_default();
        let env = dec_field(&state.metadata_enc_key, &at_rest)
            .map_err(actix_web::error::ErrorInternalServerError)?;
        (
            String::new(),
            Some(base64::engine::general_purpose::STANDARD.encode(&env)),
        )
    } else {
        let keys = state.keys.read().await;
        let primary = keys
            .secret_layer1
            .handle()
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let secondary = keys
            .secret_layer2
            .handle()
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        drop(keys);
        let dec_l2 = decrypt_aes_gcm(&data_l2, &secondary)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let plain = decrypt_aes_gcm(&dec_l2, &primary)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let plain = String::from_utf8(plain).map_err(|_| {
            actix_web::error::ErrorInternalServerError("decrypted data is not UTF-8")
        })?;
        (plain, None)
    };

    // Post-read effects. The read slot is already claimed (counter bumped);
    // here we only tear down. delete_on_read wins over tombstoning.
    let reached_max = flags
        .max_reads
        .map(|m| new_count.map(|c| c >= m).unwrap_or(false))
        .unwrap_or(false);
    let post_note: Option<&'static str> = if rotating {
        Some("read to rotate its key (not counted as a read)")
    } else if flags.delete_on_read {
        let _ = sqlx::query("DELETE FROM blackbook_secrets WHERE resource_id = $1")
            .bind(&res_id)
            .execute(&state.db)
            .await;
        log::info!("delete_on_read consumed resource {res_id}");
        Some("consumed by delete_on_read")
    } else if reached_max {
        // Final allowed read: scrub all crypto material in place — including
        // the external envelope — so nothing recoverable remains.
        let _ = sqlx::query(
            "UPDATE blackbook_secrets
             SET data_layer1 = ''::bytea, data_layer2 = ''::bytea, wrapped_key = '',
                 external_envelope = NULL, exhausted_at = NOW()
             WHERE resource_id = $1",
        )
        .bind(&res_id)
        .execute(&state.db)
        .await;
        log::info!("max_reads exhausted; tombstoned resource {res_id}");
        Some("tombstoned: max_reads reached on this read")
    } else {
        None
    };

    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "read",
        Some(&res_name),
        AuditStatus::Ok,
        post_note,
    )
    .await;
    Ok(HttpResponse::Ok().json(RetrieveResponse {
        resource_id: res_id,
        resource_name: res_name,
        data: data_out,
        created_at: created,
        updated_at: updated,
        external: is_external,
        envelope: envelope_out,
        key_id: served_key_id,
    }))
}

pub async fn delete_data(
    state: web::Data<AppState>,
    req: web::Json<DeleteRequest>,
    q: web::Query<DomainQuery>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    if !req.confirm {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "confirmation_required",
            "set confirm=true to delete",
        ));
    }
    let (domain_id, _) = match resolve_and_gate_domain(&state, &client, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };
    let lookup_name_id = name_id_hex(&state.name_index_key, &domain_id, &req.resource_id);
    let row: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT resource_id, resource_name_enc FROM blackbook_secrets
         WHERE domain_id = $1 AND (resource_id = $2 OR name_id = $3)",
    )
    .bind(&domain_id)
    .bind(&req.resource_id)
    .bind(&lookup_name_id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((res_id, name_enc)) = row else {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "delete",
            Some(&req.resource_id),
            AuditStatus::NotFound,
            None,
        )
        .await;
        return Ok(err(
            StatusCode::NOT_FOUND,
            "not_found",
            "resource not found",
        ));
    };
    let resource_name = dec_str(&state.metadata_enc_key, &name_enc)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
    let decision = acl_check(
        &state.db,
        &state.metadata_enc_key,
        &client,
        &domain_id,
        &resource_name,
        AclAction::Delete,
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    if !decision.is_allowed() {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "delete",
            Some(&resource_name),
            AuditStatus::Denied,
            None,
        )
        .await;
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!("not permitted to delete '{resource_name}'"),
        ));
    }
    if let Some(resp) = claim_use(
        &state,
        &client,
        &domain_id,
        &resource_name,
        AclAction::Delete,
        "delete",
        decision,
    )
    .await?
    {
        return Ok(resp);
    }
    sqlx::query("DELETE FROM blackbook_secrets WHERE resource_id = $1")
        .bind(&res_id)
        .execute(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "delete",
        Some(&resource_name),
        AuditStatus::Ok,
        None,
    )
    .await;
    Ok(HttpResponse::Ok().json(DeleteResponse {
        deleted: true,
        resource_id: req.resource_id.clone(),
        deleted_at: chrono::Utc::now().to_rfc3339(),
    }))
}

pub async fn list_resources(
    state: web::Data<AppState>,
    q: web::Query<DomainQuery>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    let (domain_id, _) = match resolve_and_gate_domain(&state, &client, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };
    let rows: Vec<(
        String,
        Vec<u8>,
        String,
        String,
        Option<chrono::NaiveDateTime>,
        SqlxJson<ResourceFlags>,
        i64,
        Option<SqlxJson<serde_json::Value>>,
        bool,
    )> = sqlx::query_as(
        "SELECT resource_id, resource_name_enc, created_at::text, updated_at::text, exhausted_at,
                flags, read_count, access_policy, is_external
         FROM blackbook_secrets WHERE domain_id = $1
         ORDER BY created_at DESC LIMIT 500",
    )
    .bind(&domain_id)
    .fetch_all(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let mut items = Vec::new();
    for (
        id,
        name_enc,
        created,
        updated,
        exhausted,
        SqlxJson(flags),
        read_count,
        policy_opt,
        is_external,
    ) in rows
    {
        let name = match dec_str(&state.metadata_enc_key, &name_enc) {
            Ok(n) => n,
            Err(e) => {
                log::warn!("list_resources: decrypt failed for {id}: {e}");
                continue;
            }
        };
        if !client.is_admin() {
            let dec = acl_check(
                &state.db,
                &state.metadata_enc_key,
                &client,
                &domain_id,
                &name,
                AclAction::Read,
            )
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
            if !dec.is_allowed() {
                continue;
            }
        }
        let exhausted_str = exhausted.map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string());
        let (threshold_k, signatory_count) = policy_threshold(policy_opt.as_ref());
        items.push(serde_json::json!({
            "resource_id": id, "resource_name": name,
            "created_at": created, "updated_at": updated,
            "exhausted_at": exhausted_str,
            "external": is_external,
            "read_count": read_count,
            "flags": flags,
            "threshold_k": threshold_k,
            "signatory_count": signatory_count,
        }));
    }
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "list",
        None,
        AuditStatus::Ok,
        None,
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "resources": items, "count": items.len(),
    })))
}

/// Admin-only purge of tombstoned secrets (those whose `max_reads` was hit
/// and whose crypto material has already been scrubbed). Rows whose `flags`
/// JSONB has `preserve_on_cleanup: true` are kept regardless. Each removal is
/// recorded in the audit log.
pub async fn cleanup_secrets(
    state: web::Data<AppState>,
    q: web::Query<DomainQuery>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&client) {
        return Ok(resp);
    }
    let (domain_id, _) = match resolve_and_gate_domain(&state, &client, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };

    // Tombstoned rows in this domain: exhausted_at set + crypto scrubbed.
    // We additionally filter out anything flagged preserve_on_cleanup so that
    // forensic-retention rows survive even a "cleanup everything" call.
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT resource_id, resource_name_enc
         FROM blackbook_secrets
         WHERE domain_id = $1
           AND exhausted_at IS NOT NULL
           AND COALESCE((flags->>'preserve_on_cleanup')::boolean, false) = false",
    )
    .bind(&domain_id)
    .fetch_all(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;

    let preserved: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM blackbook_secrets
         WHERE domain_id = $1
           AND exhausted_at IS NOT NULL
           AND COALESCE((flags->>'preserve_on_cleanup')::boolean, false) = true",
    )
    .bind(&domain_id)
    .fetch_one(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;

    let mut deleted_names: Vec<String> = Vec::with_capacity(rows.len());
    for (id, name_enc) in rows {
        let name = dec_str(&state.metadata_enc_key, &name_enc)
            .unwrap_or_else(|_| format!("<encrypted:{id}>"));
        let _ = sqlx::query("DELETE FROM blackbook_secrets WHERE resource_id = $1")
            .bind(&id)
            .execute(&state.db)
            .await;
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "cleanup",
            Some(&name),
            AuditStatus::Ok,
            Some("tombstoned secret purged"),
        )
        .await;
        deleted_names.push(name);
    }

    // Tombstoned files: purge the page + its content row + on-disk blob.
    // Deleting the content row CASCADE-deletes the page; the blob file (already
    // scrubbed at exhaustion) is removed best-effort.
    let file_rows: Vec<(String, Vec<u8>, String, String)> = sqlx::query_as(
        "SELECT p.id, p.name_enc, p.content_id, c.storage_path
         FROM blackbook_pages p JOIN blackbook_contents c ON c.id = p.content_id
         WHERE p.domain_id = $1
           AND p.exhausted_at IS NOT NULL
           AND COALESCE((p.flags->>'preserve_on_cleanup')::boolean, false) = false",
    )
    .bind(&domain_id)
    .fetch_all(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;

    let files_preserved: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM blackbook_pages
         WHERE domain_id = $1
           AND exhausted_at IS NOT NULL
           AND COALESCE((flags->>'preserve_on_cleanup')::boolean, false) = true",
    )
    .bind(&domain_id)
    .fetch_one(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;

    let mut deleted_files: Vec<String> = Vec::with_capacity(file_rows.len());
    for (id, name_enc, content_id, storage_path) in file_rows {
        let name = dec_str(&state.metadata_enc_key, &name_enc)
            .unwrap_or_else(|_| format!("<encrypted:{id}>"));
        let _ = sqlx::query("DELETE FROM blackbook_contents WHERE id = $1")
            .bind(&content_id)
            .execute(&state.db)
            .await;
        let _ = tokio::fs::remove_file(state.data_dir.join("contents").join(&storage_path)).await;
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "cleanup",
            Some(&name),
            AuditStatus::Ok,
            Some("tombstoned file purged"),
        )
        .await;
        deleted_files.push(name);
    }

    let total_preserved = preserved + files_preserved;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "cleanup.summary",
        None,
        AuditStatus::Ok,
        Some(&format!(
            "secrets_deleted={} files_deleted={} preserved={}",
            deleted_names.len(),
            deleted_files.len(),
            total_preserved
        )),
    )
    .await;
    let mut all_names = deleted_names.clone();
    all_names.extend(deleted_files.iter().map(|n| format!("file:{n}")));
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "deleted": deleted_names.len() + deleted_files.len(),
        "secrets_deleted": deleted_names.len(),
        "files_deleted": deleted_files.len(),
        "preserved": total_preserved,
        "names": all_names,
    })))
}

// ---------------------------------------------------------------------------
// File endpoints (pages + contents)
// ---------------------------------------------------------------------------

const MAX_FILE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB

/// Deletes a blob written for an upload that then didn't go through, whatever
/// the reason: an error returned early, or the request dropped halfway.
struct BlobGuard(Option<PathBuf>);

impl BlobGuard {
    /// The upload is about to be committed. From here on the blob stays, even
    /// if the commit fails: a connection lost at that moment leaves it unknown
    /// whether the file is there, and a stray blob is better than a file
    /// without its contents.
    fn keep(mut self) {
        self.0 = None;
    }
}

impl Drop for BlobGuard {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub async fn upload_file(
    state: web::Data<AppState>,
    path: web::Path<String>,
    body: web::Bytes,
    req: actix_web::HttpRequest,
    q: web::Query<DomainQuery>,
    pol: web::Query<FilePolicyQuery>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    // Key material and names travel in headers, never the URL, which ends up
    // in logs. A client that still puts them in the query is refused before
    // anything reads them.
    let url_borne = pol.url_borne_secrets();
    if !url_borne.is_empty() {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "client_outdated",
            format!(
                "this bbk sends {} in the URL, which this server refuses because URLs end up \
                 in logs; update bbk and upload again",
                url_borne.join(", ")
            ),
        ));
    }
    let upload_headers = match UploadHeaders::parse(req.headers()) {
        Ok(h) => h,
        Err(msg) => return Ok(err(StatusCode::BAD_REQUEST, "validation_error", msg)),
    };
    let name = path.into_inner();
    if name.is_empty() || name.contains('/') || name.contains("..") {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "file name must be non-empty and may not contain '/' or '..'",
        ));
    }
    if body.len() > MAX_FILE_BYTES {
        return Ok(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            format!("file exceeds {} bytes", MAX_FILE_BYTES),
        ));
    }
    if body.is_empty() {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "empty body",
        ));
    }
    let (domain_id, _) = match resolve_and_gate_domain(&state, &client, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };

    let name_id = name_id_hex(&state.name_index_key, &domain_id, &name);
    type Existing = (
        String,
        String,
        SqlxJson<ResourceFlags>,
        Option<SqlxJson<AccessPolicy>>,
    );
    let existing: Option<Existing> = sqlx::query_as(
        "SELECT id, content_id, flags, access_policy FROM blackbook_pages
         WHERE domain_id = $1 AND name_id = $2",
    )
    .bind(&domain_id)
    .bind(&name_id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;

    // Read-only-by-default + immutability, matching secrets.
    if let Some((_, _, SqlxJson(existing_flags), _)) = &existing {
        if existing_flags.no_overwrite {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "file.create",
                Some(&name),
                AuditStatus::Denied,
                Some("immutable: no_overwrite set"),
            )
            .await;
            return Ok(err(
                StatusCode::CONFLICT,
                "immutable",
                format!(
                    "'{name}' is immutable (no_overwrite) and cannot be replaced; delete it first"
                ),
            ));
        }
        if !pol.overwrite.unwrap_or(false) {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "file.create",
                Some(&name),
                AuditStatus::Denied,
                Some("already exists; overwrite not requested"),
            )
            .await;
            return Ok(err(
                StatusCode::CONFLICT,
                "already_exists",
                format!("'{name}' already exists; pass overwrite=true to replace it"),
            ));
        }
    }
    let action = if existing.is_some() {
        AclAction::Update
    } else {
        AclAction::Create
    };

    let decision = acl_check(
        &state.db,
        &state.metadata_enc_key,
        &client,
        &domain_id,
        &name,
        action,
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    if !decision.is_allowed() {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            &format!("file.{}", action_name(action)),
            Some(&name),
            AuditStatus::Denied,
            None,
        )
        .await;
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!("not permitted to {} '{}'", action_name(action), name),
        ));
    }

    // Build flags + K-of-N policy. They're applied when the file is created; a
    // store over one that lacks them is refused below, as for secrets.
    let flags = pol.flags();
    let access_policy = pol
        .access_policy(upload_headers.signatories.as_deref())
        .map_err(|e| actix_web::error::ErrorBadRequest(e))?;
    if let Some(p) = &access_policy {
        if let Some(resp) = invalid_policy(p) {
            return Ok(resp);
        }
    }

    // Storage mode. Three kinds:
    //   external-key (kind 1): body is the client ciphertext, stored verbatim;
    //     the server keeps the client's {salt, wrapped_dek} meta. (Phase 3.)
    //   resident     (kind 2): the ciphertext lives on the *client's* disk; the
    //     server keeps only the manifest + the server's half of the split file
    //     key (`server_key_component`, wrapped under file_dek_kek). The body is
    //     either empty or (with server_copy) an encrypted backup of the client
    //     ciphertext. (Phase 4.)
    //   normal       (kind 0): server-side encrypted as usual.
    let is_resident = pol.resident.unwrap_or(false);
    let is_external = !is_resident && pol.external.unwrap_or(false);
    let want_server_copy = is_resident && pol.server_copy.unwrap_or(false);
    // Key material is taken only for the mode that uses it, never ignored.
    if upload_headers.key_component.is_some() && !is_resident {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            format!("{KEY_COMPONENT_HEADER} is only for a resident upload"),
        ));
    }
    if upload_headers.meta.is_some() && !is_external {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            format!("{EXTERNAL_META_HEADER} is only for an external upload"),
        ));
    }

    let external_meta: Option<Vec<u8>> = if is_external {
        let m = upload_headers.meta.as_deref().ok_or_else(|| {
            actix_web::error::ErrorBadRequest(format!(
                "external upload requires the {EXTERNAL_META_HEADER} header"
            ))
        })?;
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(m)
            .map_err(|_| actix_web::error::ErrorBadRequest("external meta is not valid base64"))?;
        if bytes.is_empty() {
            return Ok(err(
                StatusCode::BAD_REQUEST,
                "validation_error",
                "external meta cannot be empty",
            ));
        }
        Some(bytes)
    } else {
        None
    };

    // For a resident file, decode + wrap the server's key-component half now,
    // so a DB thief can't read it without the server's file_dek_kek.
    let server_key_component_wrapped: Option<Vec<u8>> = if is_resident {
        use base64::Engine as _;
        let kc_b64 = upload_headers.key_component.as_deref().ok_or_else(|| {
            actix_web::error::ErrorBadRequest(format!(
                "resident upload requires the {KEY_COMPONENT_HEADER} header"
            ))
        })?;
        let kc = base64::engine::general_purpose::STANDARD
            .decode(kc_b64)
            .map_err(|_| actix_web::error::ErrorBadRequest("key_component is not valid base64"))?;
        if kc.len() != 32 {
            return Ok(err(
                StatusCode::BAD_REQUEST,
                "validation_error",
                "key_component must be 32 bytes",
            ));
        }
        let keys = state.keys.read().await;
        let kek = keys
            .file_dek_kek
            .handle()
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        drop(keys);
        let wrapped = encrypt_aes_gcm(&kc, &kek)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        Some(wrapped)
    } else {
        None
    };
    let external_kind: i16 = if is_resident {
        2
    } else if is_external {
        1
    } else {
        0
    };

    // Integrity hash is always over the *stored* bytes (plaintext for normal
    // files, ciphertext for external) so download can verify at-rest integrity
    // without needing to decrypt external blobs.
    let plaintext_hash = {
        use sha3::{Digest, Sha3_256};
        let mut h = Sha3_256::new();
        h.update(&body);
        hex::encode(h.finalize())
    };
    let plaintext_size = body.len() as i64;
    let mime_type = req
        .headers()
        .get(actix_web::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| mime_guess::from_path(&name).first().map(|m| m.to_string()));

    let (stored_bytes, wrapped_dek): (Vec<u8>, Vec<u8>) = if is_external {
        (body.to_vec(), Vec::new())
    } else if is_resident && !want_server_copy {
        // Resident, no backup: the server keeps no blob at all. An empty
        // content row preserves the FK so all the existing JOINs keep working.
        (Vec::new(), Vec::new())
    } else if is_resident && want_server_copy {
        // Opt-in backup: re-encrypt the client ciphertext under a fresh server
        // file DEK, exactly like a normal file. The server still can't read the
        // *plaintext* — `body` is already the client ciphertext (sealed under
        // Kf, which the server never holds whole).
        use rand::RngCore;
        let mut dek = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dek);
        let backup = aead_seal(&body, &dek)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let keys = state.keys.read().await;
        let kek = keys
            .file_dek_kek
            .handle()
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        drop(keys);
        let wd = encrypt_aes_gcm(&dek, &kek)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        (backup, wd)
    } else {
        use rand::RngCore;
        let mut dek = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dek);
        let ciphertext = aead_seal(&body, &dek)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let keys = state.keys.read().await;
        let kek = keys
            .file_dek_kek
            .handle()
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        drop(keys);
        let wd = encrypt_aes_gcm(&dek, &kek)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        (ciphertext, wd)
    };
    let ciphertext = stored_bytes;

    // Key sharing (share_api.rs), as for secrets: who sealed a client-side
    // file, and the id of its data key when that's sealed under the CMK.
    let sealed_by: Option<&str> = (is_external || is_resident).then_some(client.id.as_str());
    let key_id = match share_api::stored_key_id(
        external_meta.as_deref().filter(|_| is_external),
        pol.key_id.as_deref(),
    ) {
        Ok(k) => k,
        Err(msg) => return Ok(err(StatusCode::BAD_REQUEST, "validation_error", msg)),
    };
    if let Some(rotates) = pol.rotates.as_deref() {
        let current: Option<(bool, Option<String>, Option<String>)> = match &existing {
            Some((id, _, _, _)) => sqlx::query_as(
                "SELECT is_external AND external_kind = 1, sealed_by, key_id
                 FROM blackbook_pages WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?,
            None => None,
        };
        if let Some(resp) =
            share_api::check_rotation_store(&name, &client, current, rotates, key_id.as_deref())
        {
            return Ok(resp);
        }
    }

    let policy = match &access_policy {
        None => None,
        Some(p) => {
            let ids = match signatory_ids(&state, &p.signatories).await? {
                Ok(ids) => ids,
                Err(resp) => return Ok(resp),
            };
            if is_external {
                if let Some(resp) = unrotatable_policy(&client.id, &ids, p.threshold_k) {
                    return Ok(resp);
                }
            }
            Some(AccessPolicy {
                threshold_k: p.threshold_k,
                signatories: ids,
            })
        }
    };
    if let Some((_, _, SqlxJson(has), has_policy)) = &existing {
        let missing = missing_protections(
            has,
            has_policy.as_ref().map(|p| &p.0),
            &flags,
            policy.as_ref(),
        );
        if let Some(resp) = refuse_missing_protections(&name, &missing) {
            return Ok(resp);
        }
    }
    if let Some(resp) = claim_use(
        &state,
        &client,
        &domain_id,
        &name,
        action,
        &format!("file.{}", action_name(action)),
        decision,
    )
    .await?
    {
        return Ok(resp);
    }

    // Persist the blob, now that nothing is left to refuse the upload for. If
    // the database doesn't take it after all, the guard deletes it again.
    let new_content_id = Id::new(32).to_hex();
    let storage_relpath = new_content_id.clone();
    let storage_full = state.data_dir.join("contents").join(&storage_relpath);
    let blob = BlobGuard(Some(storage_full.clone()));
    tokio::fs::write(&storage_full, &ciphertext)
        .await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    let ciphertext_size = ciphertext.len() as i64;

    // Update DB. Replace-or-insert with old-blob cleanup.
    let now = chrono::Utc::now();
    let mut response = if let Some((page_id, old_content_id, _, _)) = existing {
        let mut tx = state
            .db
            .begin()
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
        sqlx::query(
            "INSERT INTO blackbook_contents (id, storage_path, ciphertext_size) VALUES ($1, $2, $3)",
        )
        .bind(&new_content_id).bind(&storage_relpath).bind(ciphertext_size)
        .execute(&mut *tx).await
        .map_err(actix_web::error::ErrorInternalServerError)?;
        let mime_enc = match &mime_type {
            Some(m) => Some(
                enc_str(&state.metadata_enc_key, m)
                    .map_err(|e| actix_web::error::ErrorInternalServerError(e))?,
            ),
            None => None,
        };
        let size_enc = enc_field(&state.metadata_enc_key, &plaintext_size.to_be_bytes())
            .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
        let hash_id = file_hash_id_hex(&state.name_index_key, &plaintext_hash);
        // As for secrets, `$15` makes a rotation a compare-and-swap.
        let updated = sqlx::query(
            "UPDATE blackbook_pages
             SET content_id = $1, wrapped_dek = $2, plaintext_hash_id = $3,
                 plaintext_size_enc = $4, mime_type_enc = $5,
                 is_external = $6, external_meta = $7,
                 external_kind = $8, server_key_component = $9, has_server_copy = $10,
                 updated_at = $11, sealed_by = $13, key_id = $14
             WHERE id = $12 AND ($15::text IS NULL OR key_id = $15)",
        )
        .bind(&new_content_id)
        .bind(&wrapped_dek)
        .bind(&hash_id)
        .bind(&size_enc)
        .bind(mime_enc.as_deref())
        .bind(is_external)
        .bind(external_meta.as_deref())
        .bind(external_kind)
        .bind(server_key_component_wrapped.as_deref())
        .bind(want_server_copy)
        .bind(now)
        .bind(&page_id)
        .bind(sealed_by)
        .bind(&key_id)
        .bind(pol.rotates.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?
        .rows_affected();
        if updated == 0 {
            return Ok(err(
                StatusCode::CONFLICT,
                "key_changed",
                format!(
                    "'{name}' was stored again while it was being rotated; run `bbk sync` again"
                ),
            ));
        }
        sqlx::query("DELETE FROM blackbook_contents WHERE id = $1")
            .bind(&old_content_id)
            .execute(&mut *tx)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
        blob.keep();
        tx.commit()
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
        // Best-effort old blob removal.
        let _ = tokio::fs::remove_file(state.data_dir.join("contents").join(&old_content_id)).await;
        FileSummary {
            id: page_id,
            name: name.clone(),
            owner: client.name.clone(),
            size: plaintext_size,
            mime_type,
            content_hash: plaintext_hash,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
            ..Default::default()
        }
    } else {
        let page_id = Id::new(16).encode();
        let mut tx = state
            .db
            .begin()
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
        sqlx::query(
            "INSERT INTO blackbook_contents (id, storage_path, ciphertext_size) VALUES ($1, $2, $3)",
        )
        .bind(&new_content_id).bind(&storage_relpath).bind(ciphertext_size)
        .execute(&mut *tx).await
        .map_err(actix_web::error::ErrorInternalServerError)?;
        // Encrypt every user-supplied field; only opaque ids and the
        // wrapped DEK go in plaintext.
        let name_enc = enc_str(&state.metadata_enc_key, &name)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
        let mime_enc = match &mime_type {
            Some(m) => Some(
                enc_str(&state.metadata_enc_key, m)
                    .map_err(|e| actix_web::error::ErrorInternalServerError(e))?,
            ),
            None => None,
        };
        let size_enc = enc_field(&state.metadata_enc_key, &plaintext_size.to_be_bytes())
            .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
        let hash_id = file_hash_id_hex(&state.name_index_key, &plaintext_hash);
        let policy_value = policy.as_ref().map(|p| {
            SqlxJson(serde_json::json!({
                "threshold_k": p.threshold_k, "signatories": p.signatories,
            }))
        });
        sqlx::query(
            "INSERT INTO blackbook_pages
                (id, name_enc, name_id, owner_id, content_id, wrapped_dek,
                 plaintext_hash_id, plaintext_size_enc, mime_type_enc, domain_id,
                 is_external, external_meta, external_kind, server_key_component,
                 has_server_copy, flags, access_policy, sealed_by, key_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                     $18, $19)",
        )
        .bind(&page_id)
        .bind(&name_enc)
        .bind(&name_id)
        .bind(&client.id)
        .bind(&new_content_id)
        .bind(&wrapped_dek)
        .bind(&hash_id)
        .bind(&size_enc)
        .bind(mime_enc.as_deref())
        .bind(&domain_id)
        .bind(is_external)
        .bind(external_meta.as_deref())
        .bind(external_kind)
        .bind(server_key_component_wrapped.as_deref())
        .bind(want_server_copy)
        .bind(SqlxJson(&flags))
        .bind(policy_value)
        .bind(sealed_by)
        .bind(&key_id)
        .execute(&mut *tx)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
        blob.keep();
        tx.commit()
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
        FileSummary {
            id: page_id,
            name: name.clone(),
            owner: client.name.clone(),
            size: plaintext_size,
            mime_type,
            content_hash: plaintext_hash,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
            ..Default::default()
        }
    };
    // As for secrets: a new upload has a new data key.
    response.share_requests =
        share_api::after_store(&state, share_api::ItemKind::File, &response.id, &client.id)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;

    let note = if pol.rotates.is_some() {
        format!("{plaintext_size}b, key rotation")
    } else {
        format!("{plaintext_size}b")
    };
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        &format!("file.{}", action_name(action)),
        Some(&name),
        AuditStatus::Ok,
        Some(&note),
    )
    .await;
    Ok(HttpResponse::Created().json(response))
}

pub async fn download_file(
    state: web::Data<AppState>,
    path: web::Path<String>,
    q: web::Query<DomainQuery>,
    http_req: actix_web::HttpRequest,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    let name = path.into_inner();
    let (domain_id, _) = match resolve_and_gate_domain(&state, &client, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };
    let name_id = name_id_hex(&state.name_index_key, &domain_id, &name);
    // Page row first (policy + metadata); the blob is fetched only after every
    // gate passes. Tombstoned files have a scrubbed DEK and a removed blob but
    // the page row survives, so we don't JOIN contents here.
    let row: Option<(
        String,
        String,
        Vec<u8>,
        String,
        Vec<u8>,
        Option<Vec<u8>>,
        SqlxJson<ResourceFlags>,
        i64,
        Option<SqlxJson<AccessPolicy>>,
        Option<chrono::NaiveDateTime>,
        bool,
        Option<Vec<u8>>,
        i16,
        Option<Vec<u8>>,
        bool,
    )> = sqlx::query_as(
        "SELECT id, content_id, wrapped_dek, plaintext_hash_id, plaintext_size_enc,
                mime_type_enc, flags, read_count, access_policy, exhausted_at,
                is_external, external_meta, external_kind, server_key_component, has_server_copy
         FROM blackbook_pages
         WHERE domain_id = $1 AND name_id = $2",
    )
    .bind(&domain_id)
    .bind(&name_id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((
        page_id,
        content_id,
        wrapped_dek,
        expected_hash_id,
        size_enc,
        mime_enc,
        SqlxJson(flags),
        read_count,
        policy_opt,
        exhausted_at,
        is_external,
        external_meta,
        external_kind,
        server_key_component,
        has_server_copy,
    )) = row
    else {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "file.read",
            Some(&name),
            AuditStatus::NotFound,
            None,
        )
        .await;
        return Ok(err(StatusCode::NOT_FOUND, "not_found", "file not found"));
    };
    let size_bytes = dec_field(&state.metadata_enc_key, &size_enc)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
    if size_bytes.len() != 8 {
        return Err(actix_web::error::ErrorInternalServerError(
            "decrypted plaintext_size has wrong length",
        ));
    }
    let mut sb = [0u8; 8];
    sb.copy_from_slice(&size_bytes);
    let plaintext_size = i64::from_be_bytes(sb);
    let mime: Option<String> = match mime_enc {
        Some(b) => Some(
            dec_str(&state.metadata_enc_key, &b)
                .map_err(|e| actix_web::error::ErrorInternalServerError(e))?,
        ),
        None => None,
    };
    let decision = acl_check(
        &state.db,
        &state.metadata_enc_key,
        &client,
        &domain_id,
        &name,
        AclAction::Read,
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    if !decision.is_allowed() {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "file.read",
            Some(&name),
            AuditStatus::Denied,
            None,
        )
        .await;
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!("not permitted to read '{name}'"),
        ));
    }

    // Tombstone: a prior read exhausted max_reads and scrubbed the blob+DEK.
    if let Some(ts) = exhausted_at {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "file.read",
            Some(&name),
            AuditStatus::Denied,
            Some("tombstoned: blob was scrubbed at exhaustion"),
        )
        .await;
        return Ok(err(
            StatusCode::GONE,
            "exhausted",
            format!(
                "'{name}' was exhausted at {} and its blob has been scrubbed",
                ts.format("%Y-%m-%dT%H:%M:%SZ")
            ),
        ));
    }
    // As in retrieve_data: an external file sealed under someone else's CMK,
    // and a reader that holds an older key or none, or doesn't say, is
    // answered here, before any gate runs or the read counts.
    let mut served_key_id: Option<String> = None;
    // And a rotation read, as there: not counted against the read limits.
    let rotate_hdr = http_req
        .headers()
        .get(share_api::ROTATE_HEADER)
        .and_then(|v| v.to_str().ok());
    let mut rotating = false;
    if is_external && external_kind == 1 {
        let (sealed_by, key_id): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT sealed_by, key_id FROM blackbook_pages WHERE id = $1")
                .bind(&page_id)
                .fetch_one(&state.db)
                .await
                .map_err(actix_web::error::ErrorInternalServerError)?;
        let held = http_req
            .headers()
            .get(share_api::HELD_KEY_HEADER)
            .and_then(|v| v.to_str().ok());
        if let (Some(sealer), Some(kid)) = (&sealed_by, &key_id) {
            if *sealer != client.id && held != Some(kid.as_str()) {
                return share_api::key_needed(
                    &state,
                    share_api::ItemKind::File,
                    &page_id,
                    &name,
                    &client,
                    sealer,
                    kid,
                )
                .await;
            }
        }
        if let Some(r) = rotate_hdr {
            rotating = share_api::rotation_read(
                &state,
                share_api::ItemKind::File,
                &page_id,
                &client,
                sealed_by.as_deref(),
                key_id.as_deref(),
                r,
            )
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
            if !rotating {
                return Ok(share_api::not_rotating(&name));
            }
        }
        served_key_id = key_id;
    } else if rotate_hdr.is_some() {
        return Ok(share_api::not_rotating(&name));
    }
    // Fast soft-reject (not the enforcement point — the atomic claim below is).
    if let Some(max) = flags.max_reads.filter(|_| !rotating) {
        if read_count >= max {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "file.read",
                Some(&name),
                AuditStatus::Denied,
                Some("max_reads exhausted"),
            )
            .await;
            return Ok(err(
                StatusCode::FORBIDDEN,
                "max_reads",
                format!("'{name}' has reached its max_reads ({max})"),
            ));
        }
    }
    let _ = read_count; // superseded by the atomic claim below
                        // K-of-N threshold gate (live approvals ∪ advance grants), kind = "file".
                        // It only decides here; the approval is spent after the MFA gate passes.
    let mut kofn: Option<KofnRelease> = None;
    if let Some(SqlxJson(policy)) = policy_opt.as_ref() {
        let request_id_hdr = http_req
            .headers()
            .get("X-Blackbook-Request-Id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        match threshold_gate(
            &state,
            &client,
            "file",
            &domain_id,
            &page_id,
            &name,
            policy,
            request_id_hdr,
        )
        .await?
        {
            KofnVerdict::Deny(resp) => return Ok(resp),
            KofnVerdict::Release(r) => kofn = Some(r),
        }
    }
    // mfa_required.
    if flags.mfa_required {
        if let Err(denial) = mfa_check(&state, &client.id, &http_req).await? {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "file.read",
                Some(&name),
                AuditStatus::Denied,
                Some(denial.audit_message()),
            )
            .await;
            return Ok(mfa_denied(denial, "this resource"));
        }
    }

    // Every gate passed. As for secrets: the rule's use, then the K-of-N
    // approval, then the read.
    if let Some(resp) = claim_use(
        &state,
        &client,
        &domain_id,
        &name,
        AclAction::Read,
        "file.read",
        decision,
    )
    .await?
    {
        return Ok(resp);
    }
    if let Some(r) = kofn {
        if let Some(resp) = r.commit(&state, &client).await? {
            return Ok(resp);
        }
    }

    // Atomically claim this read before fetching the blob, so concurrent
    // downloads can't bypass max_reads / delete_on_read (same scheme as
    // secrets). Cap = tightest of max_reads and (1 for delete_on_read).
    let cap: Option<i64> = match (flags.max_reads, flags.delete_on_read) {
        (Some(m), true) => Some(m.min(1)),
        (Some(m), false) => Some(m),
        (None, true) => Some(1),
        (None, false) => None,
    };
    let new_count: Option<i64> = if rotating {
        None
    } else if let Some(cap) = cap {
        let claimed: Option<(i64,)> = sqlx::query_as(
            "UPDATE blackbook_pages SET read_count = read_count + 1
             WHERE id = $1 AND exhausted_at IS NULL AND read_count < $2
             RETURNING read_count",
        )
        .bind(&page_id)
        .bind(cap)
        .fetch_optional(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
        match claimed {
            Some((c,)) => Some(c),
            None => {
                audit(
                    &state.db,
                    &state.audit_hmac_key,
                    &state.metadata_enc_key,
                    Some(&client.id),
                    "file.read",
                    Some(&name),
                    AuditStatus::Denied,
                    Some("read limit reached (atomic claim)"),
                )
                .await;
                return Ok(err(
                    StatusCode::FORBIDDEN,
                    "max_reads",
                    format!("'{name}' has reached its read limit"),
                ));
            }
        }
    } else {
        let _ = sqlx::query("UPDATE blackbook_pages SET read_count = read_count + 1 WHERE id = $1")
            .bind(&page_id)
            .execute(&state.db)
            .await;
        None
    };

    // Resident file (kind 2): the ciphertext lives on the client. We return
    // only the server's key-component half (unwrapped from file_dek_kek); the
    // client recombines it with its own half to rebuild the file key and
    // decrypts its local copy. No blob is read here (unless a server backup
    // copy exists, which the client can fetch via the normal path on demand —
    // not part of this response). Post-read effects still apply below by id.
    if external_kind == 2 {
        let wrapped = server_key_component.ok_or_else(|| {
            actix_web::error::ErrorInternalServerError(
                "resident file is missing its server key component",
            )
        })?;
        let keys = state.keys.read().await;
        let kek = keys
            .file_dek_kek
            .handle()
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        drop(keys);
        let kc = decrypt_aes_gcm(&wrapped, &kek)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

        // Post-read effects for resident files: delete_on_read / max_reads
        // tombstone clear the key component (so the file becomes permanently
        // unrecoverable) and drop any backup blob. rotate-on-read is N/A.
        let reached_max = flags
            .max_reads
            .map(|m| new_count.map(|c| c >= m).unwrap_or(false))
            .unwrap_or(false);
        let post_note: Option<&'static str> = if flags.delete_on_read {
            // Read the blob path before deleting the content row, then remove
            // both the row (CASCADE drops the page) and any backup file.
            if has_server_copy {
                let sp: Option<(String,)> =
                    sqlx::query_as("SELECT storage_path FROM blackbook_contents WHERE id = $1")
                        .bind(&content_id)
                        .fetch_optional(&state.db)
                        .await
                        .ok()
                        .flatten();
                if let Some((p,)) = sp {
                    let _ = tokio::fs::remove_file(state.data_dir.join("contents").join(&p)).await;
                }
            }
            let _ = sqlx::query("DELETE FROM blackbook_contents WHERE id = $1")
                .bind(&content_id)
                .execute(&state.db)
                .await;
            Some("consumed by delete_on_read")
        } else if reached_max {
            let _ = sqlx::query(
                "UPDATE blackbook_pages SET server_key_component = NULL, exhausted_at = NOW() WHERE id = $1",
            ).bind(&page_id).execute(&state.db).await;
            log::info!("max_reads exhausted; tombstoned resident file page {page_id}");
            Some("tombstoned: max_reads reached on this read")
        } else {
            None
        };

        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "file.read",
            Some(&name),
            AuditStatus::Ok,
            post_note.or(Some("read (resident key component)")),
        )
        .await;
        use base64::Engine as _;
        let kc_b64 = base64::engine::general_purpose::STANDARD.encode(&kc);
        let mut resp = HttpResponse::Ok();
        resp.insert_header(("X-Blackbook-Resident", "1"));
        resp.insert_header(("X-Blackbook-Key-Component", kc_b64));
        if has_server_copy {
            resp.insert_header(("X-Blackbook-Server-Copy", "1"));
        }
        return Ok(resp.body(Vec::new()));
    }

    // Fetch the blob. For external files it's the client's ciphertext and we
    // return it verbatim; otherwise we unwrap the per-file DEK and decrypt.
    let storage_path: (String,) =
        sqlx::query_as("SELECT storage_path FROM blackbook_contents WHERE id = $1")
            .bind(&content_id)
            .fetch_one(&state.db)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
    let storage_path = storage_path.0;
    let stored = tokio::fs::read(state.data_dir.join("contents").join(&storage_path))
        .await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    use sha3::{Digest, Sha3_256};
    // Integrity is always checked over the stored bytes (= ciphertext for
    // external, plaintext for normal — the hash was taken over the same bytes
    // at upload), so a tampered blob on disk is caught either way.
    let mut h = Sha3_256::new();
    h.update(&stored);
    let stored_hash_id = file_hash_id_hex(&state.name_index_key, &hex::encode(h.finalize()));
    // `served` is what we hand back; `kek_opt` is kept only for rotate-on-read.
    let (served, kek_opt): (Vec<u8>, Option<Vec<u8>>) = if is_external {
        if stored_hash_id != expected_hash_id {
            log::error!("stored ciphertext hash mismatch for external file page {page_id}");
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "file.read",
                Some(&name),
                AuditStatus::Error,
                Some("hash mismatch"),
            )
            .await;
            return Ok(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "integrity_error",
                "stored blob does not match",
            ));
        }
        (stored, None)
    } else {
        let keys = state.keys.read().await;
        let kek = keys
            .file_dek_kek
            .handle()
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        drop(keys);
        let dek = decrypt_aes_gcm(&wrapped_dek, &kek)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let plain = aead_open(&stored, &dek)
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
        let mut hp = Sha3_256::new();
        hp.update(&plain);
        let got_hash_id = file_hash_id_hex(&state.name_index_key, &hex::encode(hp.finalize()));
        if got_hash_id != expected_hash_id {
            log::error!("plaintext hash mismatch for file page {page_id}");
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "file.read",
                Some(&name),
                AuditStatus::Error,
                Some("hash mismatch"),
            )
            .await;
            return Ok(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "integrity_error",
                "stored hash does not match",
            ));
        }
        if plain.len() as i64 != plaintext_size {
            log::error!("plaintext size mismatch for file page {page_id}");
            return Ok(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "integrity_error",
                "stored size does not match",
            ));
        }
        (plain, Some(kek))
    };

    // Post-read effects. The read slot is already claimed (counter bumped);
    // here we only tear down / re-key. delete_on_read > tombstone(max_reads) >
    // rotate_on_read.
    let reached_max = flags
        .max_reads
        .map(|m| new_count.map(|c| c >= m).unwrap_or(false))
        .unwrap_or(false);
    let post_note: Option<&'static str> = if rotating {
        Some("read to rotate its key (not counted as a read)")
    } else if flags.delete_on_read {
        // Deleting the content row CASCADE-deletes the page row; then drop the blob.
        let _ = sqlx::query("DELETE FROM blackbook_contents WHERE id = $1")
            .bind(&content_id)
            .execute(&state.db)
            .await;
        let _ = tokio::fs::remove_file(state.data_dir.join("contents").join(&storage_path)).await;
        log::info!("delete_on_read consumed file page {page_id}");
        Some("consumed by delete_on_read")
    } else if reached_max {
        // Tombstone: scrub the DEK + remove the blob, keep the page row (and
        // its name slot) with exhausted_at set (counter already incremented by
        // the claim). Content row kept so the FK holds; `cleanup` purges both.
        let _ = sqlx::query(
            "UPDATE blackbook_pages SET wrapped_dek = ''::bytea, exhausted_at = NOW() WHERE id = $1",
        ).bind(&page_id).execute(&state.db).await;
        let _ = tokio::fs::remove_file(state.data_dir.join("contents").join(&storage_path)).await;
        log::info!("max_reads exhausted; tombstoned file page {page_id}");
        Some("tombstoned: max_reads reached on this read")
    } else if flags.rotate_on_read && !is_external {
        // Re-key the per-file DEK (counter already incremented by the claim).
        // Not applicable to external files — the server can't re-key what it
        // can't read; the client owns that key.
        if let (Some(kek),) = (kek_opt.as_ref(),) {
            if let Err(e) =
                rekey_file_dek(&state, &page_id, &content_id, &storage_path, &served, kek).await
            {
                log::warn!("rotate_on_read re-key failed for file page {page_id}: {e}");
            }
        }
        Some("dek rotated on read")
    } else {
        None
    };

    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "file.read",
        Some(&name),
        AuditStatus::Ok,
        post_note.or(Some("read")),
    )
    .await;
    let mut resp = HttpResponse::Ok();
    if let Some(m) = mime {
        resp.content_type(m);
    }
    if is_external {
        // Hand the client its {salt, wrapped_dek} so it can derive the DEK
        // from its passphrase. The body is the client ciphertext.
        use base64::Engine as _;
        let meta_b64 = base64::engine::general_purpose::STANDARD
            .encode(external_meta.as_deref().unwrap_or_default());
        resp.insert_header(("X-Blackbook-External", "1"));
        resp.insert_header(("X-Blackbook-External-Meta", meta_b64));
        if let Some(kid) = &served_key_id {
            resp.insert_header(("X-Blackbook-Key-Id", kid.as_str()));
        }
    }
    Ok(resp.body(served))
}

/// Re-encrypt a file's plaintext under a freshly generated per-file DEK and
/// rebind the page to a new content row + blob, deleting the old blob. Used by
/// `rotate_on_read` and shares the mechanism with the explicit `file rotate`.
async fn rekey_file_dek(
    state: &AppState,
    page_id: &str,
    old_content_id: &str,
    old_storage: &str,
    plain: &[u8],
    kek: &[u8],
) -> std::result::Result<(), String> {
    use rand::RngCore;
    let mut new_dek = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut new_dek);
    let new_ct = aead_seal(plain, &new_dek).map_err(|e| e.to_string())?;
    let new_wrapped = encrypt_aes_gcm(&new_dek, kek).map_err(|e| e.to_string())?;
    let new_content_id = Id::new(32).to_hex();
    let new_storage = new_content_id.clone();
    tokio::fs::write(state.data_dir.join("contents").join(&new_storage), &new_ct)
        .await
        .map_err(|e| e.to_string())?;
    let mut tx = state.db.begin().await.map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO blackbook_contents (id, storage_path, ciphertext_size) VALUES ($1, $2, $3)",
    )
    .bind(&new_content_id)
    .bind(&new_storage)
    .bind(new_ct.len() as i64)
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    sqlx::query("UPDATE blackbook_pages SET content_id = $1, wrapped_dek = $2 WHERE id = $3")
        .bind(&new_content_id)
        .bind(&new_wrapped)
        .bind(page_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("DELETE FROM blackbook_contents WHERE id = $1")
        .bind(old_content_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    let _ = tokio::fs::remove_file(state.data_dir.join("contents").join(old_storage)).await;
    Ok(())
}

pub async fn delete_file(
    state: web::Data<AppState>,
    path: web::Path<String>,
    q: web::Query<DomainQuery>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    let name = path.into_inner();
    let (domain_id, _) = match resolve_and_gate_domain(&state, &client, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };
    let name_id = name_id_hex(&state.name_index_key, &domain_id, &name);
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT p.id, c.storage_path
         FROM blackbook_pages p JOIN blackbook_contents c ON c.id = p.content_id
         WHERE p.domain_id = $1 AND p.name_id = $2",
    )
    .bind(&domain_id)
    .bind(&name_id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((page_id, storage_path)) = row else {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "file.delete",
            Some(&name),
            AuditStatus::NotFound,
            None,
        )
        .await;
        return Ok(err(StatusCode::NOT_FOUND, "not_found", "file not found"));
    };
    let decision = acl_check(
        &state.db,
        &state.metadata_enc_key,
        &client,
        &domain_id,
        &name,
        AclAction::Delete,
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    if !decision.is_allowed() {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "file.delete",
            Some(&name),
            AuditStatus::Denied,
            None,
        )
        .await;
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!("not permitted to delete '{name}'"),
        ));
    }
    if let Some(resp) = claim_use(
        &state,
        &client,
        &domain_id,
        &name,
        AclAction::Delete,
        "file.delete",
        decision,
    )
    .await?
    {
        return Ok(resp);
    }
    sqlx::query("DELETE FROM blackbook_pages WHERE id = $1")
        .bind(&page_id)
        .execute(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let _ = tokio::fs::remove_file(state.data_dir.join("contents").join(&storage_path)).await;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "file.delete",
        Some(&name),
        AuditStatus::Ok,
        None,
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({"deleted": true, "name": name})))
}

pub async fn list_files(
    state: web::Data<AppState>,
    q: web::Query<DomainQuery>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    let (domain_id, _) = match resolve_and_gate_domain(&state, &client, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };
    let rows: Vec<(String, Vec<u8>, Vec<u8>, String, Vec<u8>, Option<Vec<u8>>, String, String, SqlxJson<ResourceFlags>, i64, Option<SqlxJson<serde_json::Value>>, Option<chrono::NaiveDateTime>, i16)> = sqlx::query_as(
        "SELECT p.id, p.name_enc, c.name_enc AS owner_enc, p.plaintext_hash_id, p.plaintext_size_enc,
                p.mime_type_enc, p.created_at::text, p.updated_at::text,
                p.flags, p.read_count, p.access_policy, p.exhausted_at, p.external_kind
         FROM blackbook_pages p JOIN blackbook_clients c ON c.id = p.owner_id
         WHERE p.domain_id = $1
         ORDER BY p.created_at DESC LIMIT 500",
    )
    .bind(&domain_id)
    .fetch_all(&state.db).await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let key = state.metadata_enc_key.as_slice();
    let mut items = Vec::new();
    for (
        id,
        name_enc,
        owner_enc,
        content_hash_id,
        size_enc,
        mime_enc,
        created_at,
        updated_at,
        SqlxJson(flags),
        read_count,
        policy_opt,
        exhausted,
        external_kind,
    ) in rows
    {
        let name = match dec_str(key, &name_enc) {
            Ok(n) => n,
            Err(e) => {
                log::warn!("list_files decrypt name id={id}: {e}");
                continue;
            }
        };
        let owner = dec_str(key, &owner_enc).unwrap_or_else(|_| "?".into());
        let size_bytes = dec_field(key, &size_enc).unwrap_or_default();
        let size = if size_bytes.len() == 8 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&size_bytes);
            i64::from_be_bytes(b)
        } else {
            0
        };
        let mime_type = mime_enc.and_then(|b| dec_str(key, &b).ok());
        if !client.is_admin() {
            let dec = acl_check(
                &state.db,
                &state.metadata_enc_key,
                &client,
                &domain_id,
                &name,
                AclAction::Read,
            )
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
            if !dec.is_allowed() {
                continue;
            }
        }
        let exhausted_str = exhausted.map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string());
        let (threshold_k, signatory_count) = policy_threshold(policy_opt.as_ref());
        let external = match external_kind {
            1 => "key",
            2 => "resident",
            _ => "",
        }
        .to_string();
        // content_hash on the response is the at-rest HMAC id — the raw
        // plaintext SHA3 is never recovered without first decrypting the
        // file, which `file get` does as a side effect of integrity check.
        items.push(FileSummary {
            id,
            name,
            owner,
            size,
            mime_type,
            content_hash: content_hash_id,
            created_at,
            updated_at,
            external,
            read_count,
            flags,
            exhausted_at: exhausted_str,
            threshold_k,
            signatory_count,
            share_requests: Vec::new(),
        });
    }
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "file.list",
        None,
        AuditStatus::Ok,
        None,
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({"files": items, "count": items.len()})))
}

pub async fn rotate_file(
    state: web::Data<AppState>,
    path: web::Path<String>,
    q: web::Query<DomainQuery>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    let name = path.into_inner();
    let (domain_id, _) = match resolve_and_gate_domain(&state, &client, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };
    let name_id = name_id_hex(&state.name_index_key, &domain_id, &name);
    let row: Option<(String, String, Vec<u8>, String, Vec<u8>)> = sqlx::query_as(
        "SELECT p.id, c.storage_path, p.wrapped_dek, p.plaintext_hash_id, p.plaintext_size_enc
         FROM blackbook_pages p JOIN blackbook_contents c ON c.id = p.content_id
         WHERE p.domain_id = $1 AND p.name_id = $2",
    )
    .bind(&domain_id)
    .bind(&name_id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((page_id, old_storage, wrapped_dek, expected_hash_id, size_enc)) = row else {
        return Ok(err(StatusCode::NOT_FOUND, "not_found", "file not found"));
    };
    let size_bytes = dec_field(&state.metadata_enc_key, &size_enc)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
    if size_bytes.len() != 8 {
        return Err(actix_web::error::ErrorInternalServerError(
            "decrypted plaintext_size has wrong length",
        ));
    }
    let mut sb = [0u8; 8];
    sb.copy_from_slice(&size_bytes);
    let plaintext_size = i64::from_be_bytes(sb);
    let decision = acl_check(
        &state.db,
        &state.metadata_enc_key,
        &client,
        &domain_id,
        &name,
        AclAction::Update,
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    if !decision.is_allowed() {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            "file.rotate",
            Some(&name),
            AuditStatus::Denied,
            None,
        )
        .await;
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!("not permitted to update '{name}'"),
        ));
    }

    // Decrypt with current DEK.
    let old_ct = tokio::fs::read(state.data_dir.join("contents").join(&old_storage))
        .await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    let keys = state.keys.read().await;
    let kek = keys
        .file_dek_kek
        .handle()
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    drop(keys);
    let old_dek = decrypt_aes_gcm(&wrapped_dek, &kek)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    let plain = aead_open(&old_ct, &old_dek)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(&plain);
    let got_hash_id = file_hash_id_hex(&state.name_index_key, &hex::encode(h.finalize()));
    if got_hash_id != expected_hash_id {
        return Ok(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "integrity_error",
            "plaintext hash mismatch — refusing to rotate",
        ));
    }
    if plain.len() as i64 != plaintext_size {
        return Ok(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "integrity_error",
            "plaintext size mismatch — refusing to rotate",
        ));
    }

    if let Some(resp) = claim_use(
        &state,
        &client,
        &domain_id,
        &name,
        AclAction::Update,
        "file.rotate",
        decision,
    )
    .await?
    {
        return Ok(resp);
    }

    // Re-encrypt with new DEK.
    use rand::RngCore;
    let mut new_dek = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut new_dek);
    let new_ct = aead_seal(&plain, &new_dek)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    let new_wrapped = encrypt_aes_gcm(&new_dek, &kek)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    let new_content_id = Id::new(32).to_hex();
    let new_storage = format!("{}", new_content_id);
    let new_path = state.data_dir.join("contents").join(&new_storage);
    tokio::fs::write(&new_path, &new_ct)
        .await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    let now = chrono::Utc::now();
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    sqlx::query(
        "INSERT INTO blackbook_contents (id, storage_path, ciphertext_size) VALUES ($1, $2, $3)",
    )
    .bind(&new_content_id)
    .bind(&new_storage)
    .bind(new_ct.len() as i64)
    .execute(&mut *tx)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    // Find old content_id to delete after page is rebound.
    let old_content_id: (String,) =
        sqlx::query_as("SELECT content_id FROM blackbook_pages WHERE id = $1")
            .bind(&page_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
    sqlx::query(
        "UPDATE blackbook_pages
         SET content_id = $1, wrapped_dek = $2, updated_at = $3 WHERE id = $4",
    )
    .bind(&new_content_id)
    .bind(&new_wrapped)
    .bind(now)
    .bind(&page_id)
    .execute(&mut *tx)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    sqlx::query("DELETE FROM blackbook_contents WHERE id = $1")
        .bind(&old_content_id.0)
        .execute(&mut *tx)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    tx.commit()
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let _ = tokio::fs::remove_file(state.data_dir.join("contents").join(&old_storage)).await;

    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "file.rotate",
        Some(&name),
        AuditStatus::Ok,
        Some(&format!(
            "{} -> {}",
            &old_storage[..8.min(old_storage.len())],
            &new_storage[..8.min(new_storage.len())]
        )),
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({"rotated": true, "name": name})))
}

// ---------------------------------------------------------------------------
// Admin endpoints
// ---------------------------------------------------------------------------

pub async fn create_client_endpoint(
    state: web::Data<AppState>,
    req: web::Json<CreateClientRequest>,
    http_req: actix_web::HttpRequest,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    if let Some(resp) =
        admin_step_up(&state, &caller, &http_req, "client.create", Some(&req.name)).await?
    {
        return Ok(resp);
    }
    if req.name.trim().is_empty() {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "name is required",
        ));
    }
    if !(req.role == "admin" || req.role == "user") {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "role must be 'admin' or 'user'",
        ));
    }
    match auth::create_client(
        &state.db,
        &state.ca,
        &state.metadata_enc_key,
        &state.name_index_key,
        &req.name,
        &req.role,
        req.ttl_days,
    )
    .await
    {
        Ok(new) => {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&caller.id),
                "client.create",
                Some(&req.name),
                AuditStatus::Ok,
                Some(&format!("role={}", req.role)),
            )
            .await;
            Ok(HttpResponse::Created().json(new))
        }
        Err(auth::AuthOpError::Db(sqlx::Error::Database(dbe)))
            if dbe.code().as_deref() == Some("23505") =>
        {
            Ok(err(
                StatusCode::CONFLICT,
                "conflict",
                format!("client '{}' already exists", req.name),
            ))
        }
        Err(auth::AuthOpError::Invalid(m)) => {
            Ok(err(StatusCode::BAD_REQUEST, "validation_error", m))
        }
        Err(e) => Err(actix_web::error::ErrorInternalServerError(e.to_string())),
    }
}

pub async fn rotate_client_endpoint(
    state: web::Data<AppState>,
    path: web::Path<String>,
    body: web::Json<RotateClientRequest>,
    http_req: actix_web::HttpRequest,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    let name = path.into_inner();
    if let Some(resp) =
        admin_step_up(&state, &caller, &http_req, "client.rotate", Some(&name)).await?
    {
        return Ok(resp);
    }
    match auth::rotate_client(
        &state.db,
        &state.ca,
        &state.name_index_key,
        &name,
        body.ttl_days,
    )
    .await
    {
        Ok(Some(new)) => {
            // Tunnels authenticated with the old credentials end with them.
            state.tunnels.close_for(&name).await;
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&caller.id),
                "client.rotate",
                Some(&name),
                AuditStatus::Ok,
                None,
            )
            .await;
            Ok(HttpResponse::Ok().json(new))
        }
        Ok(None) => Ok(err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("no active client named '{name}'"),
        )),
        Err(e) => Err(actix_web::error::ErrorInternalServerError(e.to_string())),
    }
}

pub async fn list_clients_endpoint(
    state: web::Data<AppState>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    let rows: Vec<(
        String,
        Vec<u8>,
        String,
        String,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT id, name_enc, role, created_at::text, expires_at::text, revoked_at::text
         FROM blackbook_clients ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let key = state.metadata_enc_key.as_slice();
    let items: Vec<_> = rows
        .into_iter()
        .map(
            |(id, name_enc, role, created_at, expires_at, revoked_at)| ClientSummary {
                id,
                name: dec_str(key, &name_enc).unwrap_or_else(|_| "?".into()),
                role,
                created_at,
                expires_at,
                revoked_at,
            },
        )
        .collect();
    Ok(HttpResponse::Ok().json(serde_json::json!({"clients": items, "count": items.len()})))
}

pub async fn revoke_client_endpoint(
    state: web::Data<AppState>,
    path: web::Path<String>,
    http_req: actix_web::HttpRequest,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    let name = path.into_inner();
    if let Some(resp) =
        admin_step_up(&state, &caller, &http_req, "client.revoke", Some(&name)).await?
    {
        return Ok(resp);
    }
    if name == caller.name {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "self_revoke",
            "cannot revoke the calling client",
        ));
    }
    let name_id = client_name_id_hex(&state.name_index_key, &name);
    let target: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM blackbook_clients WHERE name_id = $1 AND revoked_at IS NULL",
    )
    .bind(&name_id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((target_id,)) = target else {
        return Ok(err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("no active client named '{name}'"),
        ));
    };
    // The client loses access to everything: keys it holds must be rotated.
    let scope = share_api::Scope::client(&state, &target_id)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let before = access_before(&state, Some(&scope)).await?;
    let affected = sqlx::query(
        "UPDATE blackbook_clients SET revoked_at = NOW()
         WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(&target_id)
    .execute(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?
    .rows_affected();
    if affected == 0 {
        return Ok(err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("no active client named '{name}'"),
        ));
    }
    // Its live tunnels were authenticated with the credentials just revoked.
    state.tunnels.close_for(&name).await;
    let sharing = access_after(&state, &caller, Some(&scope), before).await?;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "client.revoke",
        Some(&name),
        AuditStatus::Ok,
        None,
    )
    .await;
    Ok(HttpResponse::Ok()
        .json(serde_json::json!({"revoked": true, "name": name, "sharing": sharing})))
}

pub async fn grant_acl(
    state: web::Data<AppState>,
    req: web::Json<GrantAclRequest>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let mask = match parse_actions(&req.actions) {
        Ok(m) => m,
        Err(msg) => return Ok(err(StatusCode::BAD_REQUEST, "validation_error", msg)),
    };
    if req.client_name.is_some() == req.group_domain.is_some() {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "specify exactly one of client_name or group_domain",
        ));
    }

    // Resolve the domain (where the grant lives — the resource's domain).
    let domain_name = req.domain.as_deref().unwrap_or("default");
    let domain_id = match auth::resolve_domain(&state.db, &state.name_index_key, domain_name)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?
    {
        Some(id) => id,
        None => {
            return Ok(err(
                StatusCode::NOT_FOUND,
                "no_such_domain",
                format!("domain '{}' does not exist", domain_name),
            ))
        }
    };
    // Authority is scoped to *this* domain: a global admin or an admin of it.
    if let Err(resp) = require_domain_admin(&state.db, &caller, &domain_id).await {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&caller.id),
            "acl.grant",
            Some(&req.resource_pattern),
            AuditStatus::Denied,
            Some("not a domain admin"),
        )
        .await;
        return Ok(resp);
    }

    let (client_id, group_domain_id) = if let Some(name) = &req.client_name {
        let name_id = client_name_id_hex(&state.name_index_key, name);
        let row: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM blackbook_clients WHERE name_id = $1 AND revoked_at IS NULL",
        )
        .bind(&name_id)
        .fetch_optional(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
        let Some((id,)) = row else {
            return Ok(err(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("no active client named '{name}'"),
            ));
        };
        (Some(id), None)
    } else {
        let gname = req.group_domain.as_deref().unwrap();
        let gid = match auth::resolve_domain(&state.db, &state.name_index_key, gname)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?
        {
            Some(id) => id,
            None => {
                return Ok(err(
                    StatusCode::NOT_FOUND,
                    "no_such_domain",
                    format!("group domain '{gname}' does not exist"),
                ))
            }
        };
        (None, Some(gid))
    };

    let expires_at = parse_rfc3339_opt(req.expires_at.as_deref())
        .map_err(|m| err(StatusCode::BAD_REQUEST, "validation_error", m));
    let not_before = parse_rfc3339_opt(req.not_before.as_deref())
        .map_err(|m| err(StatusCode::BAD_REQUEST, "validation_error", m));
    let (expires_at, not_before) = match (expires_at, not_before) {
        (Ok(e), Ok(n)) => (e, n),
        (Err(resp), _) | (_, Err(resp)) => return Ok(resp),
    };

    // Validate rate + schedule before persisting.
    if req.rate_max.is_some() != req.rate_period_secs.is_some() {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "rate_max and rate_period_secs must be set together",
        ));
    }
    // None of these would limit anything.
    for (what, n) in [
        ("max_uses", req.max_uses),
        ("rate_max", req.rate_max),
        ("rate_period_secs", req.rate_period_secs),
    ] {
        if n.is_some_and(|n| n < 1) {
            return Ok(err(
                StatusCode::BAD_REQUEST,
                "validation_error",
                format!("{what} must be at least 1"),
            ));
        }
    }
    if let Some(sched) = &req.schedule {
        // Validate against a reference time; a parse error means a bad schedule.
        if let Err(msg) = auth::cron_window_matches(sched, &chrono::Utc::now().naive_utc()) {
            return Ok(err(
                StatusCode::BAD_REQUEST,
                "validation_error",
                format!("bad schedule: {msg}"),
            ));
        }
    }

    // A read rule changes who may read the external items it covers: note
    // who could before, to find what it changed (share_api.rs).
    let grants_read = mask & auth::action_bit(AclAction::Read) != 0;
    let scope = share_api::Scope::rule(
        &state,
        &domain_id,
        client_id.as_deref(),
        group_domain_id.as_deref(),
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let before = if grants_read {
        Some(
            scope
                .access(&state)
                .await
                .map_err(actix_web::error::ErrorInternalServerError)?,
        )
    } else {
        None
    };

    let id = Id::new(12).encode();
    let pattern_enc = enc_str(&state.metadata_enc_key, &req.resource_pattern)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
    sqlx::query(
        "INSERT INTO blackbook_acl
            (id, domain_id, client_id, group_domain_id, pattern_enc,
             actions, expires_at, not_before, max_uses, granted_by,
             rate_max, rate_period_secs, schedule)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(&id)
    .bind(&domain_id)
    .bind(&client_id)
    .bind(&group_domain_id)
    .bind(&pattern_enc)
    .bind(mask)
    .bind(expires_at)
    .bind(not_before)
    .bind(req.max_uses)
    .bind(&caller.id)
    .bind(req.rate_max)
    .bind(req.rate_period_secs)
    .bind(&req.schedule)
    .execute(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;

    let target = req
        .client_name
        .clone()
        .map(|c| format!("client={c}"))
        .or_else(|| req.group_domain.clone().map(|g| format!("group={g}")))
        .unwrap_or_default();
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "acl.grant",
        Some(&req.resource_pattern),
        AuditStatus::Ok,
        Some(&format!(
            "domain={} {} actions={}",
            domain_name,
            target,
            req.actions.join(",")
        )),
    )
    .await;
    // A read rule over external items: the clients it covers need the items'
    // keys, which only each item's sealer holds. Ask the sealers.
    let sharing = match before {
        Some(before) => Some(
            share_api::after_grant(
                &state,
                &caller,
                &domain_id,
                &req.resource_pattern,
                &scope,
                before,
            )
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?,
        ),
        None => None,
    };
    Ok(HttpResponse::Created().json(serde_json::json!({"id": id, "sharing": sharing})))
}

/// Who may read which external items within `scope`, taken just before an
/// access change: `None` when the change can't affect reading.
async fn access_before(
    state: &AppState,
    scope: Option<&share_api::Scope>,
) -> Result<Option<share_api::Access>> {
    match scope {
        Some(s) => Ok(Some(
            s.access(state)
                .await
                .map_err(actix_web::error::ErrorInternalServerError)?,
        )),
        None => Ok(None),
    }
}

/// The rotations an access change calls for (share_api::after_access_change).
async fn access_after(
    state: &AppState,
    actor: &AuthenticatedClient,
    scope: Option<&share_api::Scope>,
    before: Option<share_api::Access>,
) -> Result<Option<share_api::AccessChange>> {
    match (scope, before) {
        (Some(s), Some(b)) => Ok(Some(
            share_api::after_access_change(state, actor, s, b)
                .await
                .map_err(actix_web::error::ErrorInternalServerError)?,
        )),
        _ => Ok(None),
    }
}

fn parse_rfc3339_opt(
    s: Option<&str>,
) -> std::result::Result<Option<chrono::NaiveDateTime>, String> {
    match s {
        None => Ok(None),
        Some(s) => {
            let dt = chrono::DateTime::parse_from_rfc3339(s)
                .map_err(|e| format!("invalid RFC3339 timestamp '{s}': {e}"))?;
            Ok(Some(dt.naive_utc()))
        }
    }
}

pub async fn list_acl(
    state: web::Data<AppState>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    // Global admins see every rule; domain admins see only rules in the
    // domains they administer; anyone else is forbidden.
    let admin_domains: Option<Vec<String>> = if caller.is_admin() {
        None // unrestricted
    } else {
        let ids = auth::admin_domain_ids(&state.db, &caller)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
        if ids.is_empty() {
            return Ok(err(
                StatusCode::FORBIDDEN,
                "forbidden",
                "admin role required (global or domain)",
            ));
        }
        Some(ids)
    };
    let rows: Vec<(
        String,
        Vec<u8>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Vec<u8>,
        i32,
        String,
        Option<String>,
        Option<String>,
        Option<i32>,
        i32,
        Option<i32>,
        Option<i32>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT a.id, d.name_enc, c.name_enc, g.name_enc, a.pattern_enc, a.actions,
                a.granted_at::text, a.expires_at::text, a.not_before::text,
                a.max_uses, a.use_count,
                a.rate_max, a.rate_period_secs, a.schedule
         FROM blackbook_acl a
         JOIN blackbook_domains d  ON d.id = a.domain_id
         LEFT JOIN blackbook_clients c ON c.id = a.client_id
         LEFT JOIN blackbook_domains g ON g.id = a.group_domain_id
         WHERE ($1::text[] IS NULL OR a.domain_id = ANY($1))
         ORDER BY a.granted_at DESC",
    )
    .bind(admin_domains.as_deref())
    .fetch_all(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let key = state.metadata_enc_key.as_slice();
    let items: Vec<_> = rows
        .into_iter()
        .map(
            |(
                id,
                domain_enc,
                client_name_enc,
                group_domain_enc,
                pattern_enc,
                actions,
                granted_at,
                expires_at,
                not_before,
                max_uses,
                use_count,
                rate_max,
                rate_period_secs,
                schedule,
            )| AclSummary {
                id,
                domain: dec_str(key, &domain_enc).unwrap_or_else(|_| "?".into()),
                client_name: client_name_enc.and_then(|b| dec_str(key, &b).ok()),
                group_domain: group_domain_enc.and_then(|b| dec_str(key, &b).ok()),
                resource_pattern: dec_str(key, &pattern_enc).unwrap_or_else(|_| "?".into()),
                actions: actions_from_mask(actions),
                granted_at,
                expires_at,
                not_before,
                max_uses,
                use_count,
                rate_max,
                rate_period_secs,
                schedule,
            },
        )
        .collect();
    Ok(HttpResponse::Ok().json(serde_json::json!({"entries": items, "count": items.len()})))
}

pub async fn revoke_acl(
    state: web::Data<AppState>,
    path: web::Path<String>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let id = path.into_inner();
    // Authorize against the *rule's own domain* so a domain admin can only
    // revoke rules in domains they administer (and can't reach across domains).
    let row: Option<(String, Option<String>, Option<String>, i32)> = sqlx::query_as(
        "SELECT domain_id, client_id, group_domain_id, actions FROM blackbook_acl WHERE id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((domain_id, rule_client, rule_group, actions)) = row else {
        return Ok(err(StatusCode::NOT_FOUND, "not_found", "no such acl entry"));
    };
    if let Err(resp) = require_domain_admin(&state.db, &caller, &domain_id).await {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&caller.id),
            "acl.revoke",
            Some(&id),
            AuditStatus::Denied,
            Some("not a domain admin"),
        )
        .await;
        return Ok(resp);
    }
    let scope = if actions & auth::action_bit(AclAction::Read) != 0 {
        Some(
            share_api::Scope::rule(
                &state,
                &domain_id,
                rule_client.as_deref(),
                rule_group.as_deref(),
            )
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?,
        )
    } else {
        None
    };
    let before = access_before(&state, scope.as_ref()).await?;
    let affected = sqlx::query("DELETE FROM blackbook_acl WHERE id = $1")
        .bind(&id)
        .execute(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?
        .rows_affected();
    if affected == 0 {
        return Ok(err(StatusCode::NOT_FOUND, "not_found", "no such acl entry"));
    }
    let sharing = access_after(&state, &caller, scope.as_ref(), before).await?;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "acl.revoke",
        Some(&id),
        AuditStatus::Ok,
        None,
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({"revoked": true, "sharing": sharing})))
}

// ---------------------------------------------------------------------------
// Domains: namespace + ACL group
// ---------------------------------------------------------------------------

pub async fn create_domain(
    state: web::Data<AppState>,
    req: web::Json<CreateDomainRequest>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    if req.name.trim().is_empty() {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "name is required",
        ));
    }
    if req.name.starts_with(auth::USER_DOMAIN_PREFIX) {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            format!(
                "domain names may not start with '{}' (reserved for private user domains)",
                auth::USER_DOMAIN_PREFIX
            ),
        ));
    }
    let id = Id::new(12).encode();
    let name_enc = enc_str(&state.metadata_enc_key, &req.name)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
    let name_id = domain_name_id_hex(&state.name_index_key, &req.name);
    let desc_enc = match &req.description {
        Some(d) => Some(
            enc_str(&state.metadata_enc_key, d)
                .map_err(|e| actix_web::error::ErrorInternalServerError(e))?,
        ),
        None => None,
    };
    let result = sqlx::query(
        "INSERT INTO blackbook_domains (id, name_enc, name_id, description_enc) VALUES ($1, $2, $3, $4)",
    )
    .bind(&id).bind(&name_enc).bind(&name_id).bind(desc_enc.as_deref())
    .execute(&state.db).await;
    match result {
        Ok(_) => {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&caller.id),
                "domain.create",
                Some(&req.name),
                AuditStatus::Ok,
                None,
            )
            .await;
            Ok(HttpResponse::Created().json(serde_json::json!({"id": id, "name": req.name})))
        }
        Err(sqlx::Error::Database(dbe)) if dbe.code().as_deref() == Some("23505") => Ok(err(
            StatusCode::CONFLICT,
            "conflict",
            format!("domain '{}' already exists", req.name),
        )),
        Err(e) => Err(actix_web::error::ErrorInternalServerError(e.to_string())),
    }
}

pub async fn list_domains(
    state: web::Data<AppState>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    // Anyone authenticated may list domains they're a member of; admins see all.
    let rows: Vec<(String, Vec<u8>, Option<Vec<u8>>, String)> = if caller.is_admin() {
        sqlx::query_as(
            "SELECT id, name_enc, description_enc, created_at::text
             FROM blackbook_domains WHERE archived_at IS NULL
             ORDER BY id",
        )
        .fetch_all(&state.db)
        .await
    } else {
        sqlx::query_as(
            "SELECT d.id, d.name_enc, d.description_enc, d.created_at::text
             FROM blackbook_domains d
             JOIN blackbook_domain_members m ON m.domain_id = d.id
             WHERE d.archived_at IS NULL AND m.client_id = $1
             ORDER BY d.id",
        )
        .bind(&caller.id)
        .fetch_all(&state.db)
        .await
    }
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let key = state.metadata_enc_key.as_slice();
    let items: Vec<_> = rows
        .into_iter()
        .map(
            |(id, name_enc, description_enc, created_at)| DomainSummary {
                id,
                name: dec_str(key, &name_enc).unwrap_or_else(|_| "?".into()),
                description: description_enc.and_then(|b| dec_str(key, &b).ok()),
                created_at,
            },
        )
        .collect();
    Ok(HttpResponse::Ok().json(serde_json::json!({"domains": items, "count": items.len()})))
}

pub async fn add_domain_member(
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: web::Json<AddMemberRequest>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let domain_name = path.into_inner();
    if !(req.role == "admin" || req.role == "user" || req.role == "guest") {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "role must be 'admin', 'user', or 'guest'",
        ));
    }
    let domain_id = match auth::resolve_domain(&state.db, &state.name_index_key, &domain_name)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?
    {
        Some(id) => id,
        None => {
            return Ok(err(
                StatusCode::NOT_FOUND,
                "no_such_domain",
                format!("domain '{domain_name}' does not exist"),
            ))
        }
    };
    // A domain admin may manage members (including delegating the in-domain
    // 'admin' role) only within their own domain. Note: the 'admin' role here
    // is purely domain-scoped — it never grants global admin.
    if let Err(resp) = require_domain_admin(&state.db, &caller, &domain_id).await {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&caller.id),
            "domain.add_member",
            Some(&domain_name),
            AuditStatus::Denied,
            Some("not a domain admin"),
        )
        .await;
        return Ok(resp);
    }
    let client_name_id = client_name_id_hex(&state.name_index_key, &req.client_name);
    let client_id: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM blackbook_clients WHERE name_id = $1 AND revoked_at IS NULL",
    )
    .bind(&client_name_id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((client_id,)) = client_id else {
        return Ok(err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("no active client named '{}'", req.client_name),
        ));
    };
    // Joining (or a new role) can give the client read access to external
    // items, or take it away; see share_api::after_access_change.
    let scope = share_api::Scope::membership(&state, &domain_id, &client_id)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let before = access_before(&state, Some(&scope)).await?;
    sqlx::query(
        "INSERT INTO blackbook_domain_members (domain_id, client_id, role)
         VALUES ($1, $2, $3)
         ON CONFLICT (domain_id, client_id) DO UPDATE SET role = EXCLUDED.role",
    )
    .bind(&domain_id)
    .bind(&client_id)
    .bind(&req.role)
    .execute(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let sharing = access_after(&state, &caller, Some(&scope), before).await?;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "domain.add_member",
        Some(&domain_name),
        AuditStatus::Ok,
        Some(&format!("client={} role={}", req.client_name, req.role)),
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "added": true, "domain": domain_name, "client": req.client_name, "role": req.role,
        "sharing": sharing,
    })))
}

pub async fn remove_domain_member(
    state: web::Data<AppState>,
    path: web::Path<(String, String)>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let (domain_name, client_name) = path.into_inner();
    let domain_id = match auth::resolve_domain(&state.db, &state.name_index_key, &domain_name)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?
    {
        Some(id) => id,
        None => {
            return Ok(err(
                StatusCode::NOT_FOUND,
                "no_such_domain",
                format!("domain '{domain_name}' does not exist"),
            ))
        }
    };
    if let Err(resp) = require_domain_admin(&state.db, &caller, &domain_id).await {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&caller.id),
            "domain.remove_member",
            Some(&domain_name),
            AuditStatus::Denied,
            Some("not a domain admin"),
        )
        .await;
        return Ok(resp);
    }
    let client_nid = client_name_id_hex(&state.name_index_key, &client_name);
    let member: Option<(String,)> =
        sqlx::query_as("SELECT id FROM blackbook_clients WHERE name_id = $1")
            .bind(&client_nid)
            .fetch_optional(&state.db)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((member_id,)) = member else {
        return Ok(err(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such membership",
        ));
    };
    let scope = share_api::Scope::membership(&state, &domain_id, &member_id)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let before = access_before(&state, Some(&scope)).await?;
    let affected =
        sqlx::query("DELETE FROM blackbook_domain_members WHERE domain_id = $1 AND client_id = $2")
            .bind(&domain_id)
            .bind(&member_id)
            .execute(&state.db)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?
            .rows_affected();
    if affected == 0 {
        return Ok(err(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such membership",
        ));
    }
    let sharing = access_after(&state, &caller, Some(&scope), before).await?;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "domain.remove_member",
        Some(&domain_name),
        AuditStatus::Ok,
        Some(&format!("client={client_name}")),
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({"removed": true, "sharing": sharing})))
}

// ---------------------------------------------------------------------------
// MFA (TOTP) endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct MfaEnrollResponse {
    pub provisioning_uri: String,
    pub secret_base32: String,
    /// Reminder string — show to the user.
    pub instructions: String,
    /// The new secret will replace a verified one, which stays in force
    /// until the new one is confirmed.
    pub replaces_existing: bool,
}

#[derive(Debug, Deserialize)]
pub struct MfaVerifyRequest {
    pub code: String,
}

/// The key that seals clients' TOTP secrets.
async fn mfa_kek(state: &AppState) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let kek = state
        .keys
        .read()
        .await
        .mfa_secret_kek
        .handle()
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    Ok(zeroize::Zeroizing::new(kek))
}

/// The code a request carries in `X-Blackbook-MFA`, if any.
fn mfa_code(http_req: &actix_web::HttpRequest) -> Option<&str> {
    http_req
        .headers()
        .get("X-Blackbook-MFA")
        .and_then(|v| v.to_str().ok())
}

/// The MFA gate of every protected read or use (secrets, files, managed keys,
/// an admin's MFA reset): the request's `X-Blackbook-MFA` must be a valid code
/// from the client's verified authenticator, for a time step not used before.
/// Passing uses the code up.
pub(crate) async fn mfa_check(
    state: &AppState,
    client_id: &str,
    http_req: &actix_web::HttpRequest,
) -> Result<std::result::Result<(), auth::MfaDenial>> {
    let Some(code) = mfa_code(http_req) else {
        return Ok(Err(auth::MfaDenial::Missing));
    };
    let kek = mfa_kek(state).await?;
    auth::check_mfa(&state.db, &kek, client_id, Some(code))
        .await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))
}

/// The response refusing a request that failed its MFA check. `what` names
/// what needs the code.
pub(crate) fn mfa_denied(denial: auth::MfaDenial, what: &str) -> HttpResponse {
    err(
        StatusCode::UNAUTHORIZED,
        denial.code(),
        denial.explain(what),
    )
}

/// Step-up for an admin's credential operations (client create, rotate and
/// revoke, MFA reset): an admin with a verified authenticator must send a
/// valid code from it, which this uses up. An admin without one passes as
/// before; requiring one is a deployment decision. Returns the refusal,
/// audited under `action`, if any.
pub(crate) async fn admin_step_up(
    state: &AppState,
    caller: &AuthenticatedClient,
    http_req: &actix_web::HttpRequest,
    action: &str,
    resource: Option<&str>,
) -> Result<Option<HttpResponse>> {
    let enrolled = auth::totp_is_enrolled(&state.db, &caller.id)
        .await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    if !enrolled {
        return Ok(None);
    }
    let Err(denial) = mfa_check(state, &caller.id, http_req).await? else {
        return Ok(None);
    };
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        action,
        resource,
        AuditStatus::Denied,
        Some(denial.audit_message()),
    )
    .await;
    Ok(Some(mfa_denied(
        denial,
        "you have an authenticator, so this admin operation",
    )))
}

/// Stage a new TOTP secret for the caller. The provisioning URI is returned
/// exactly once: the caller imports it into an authenticator app, then proves
/// possession with /mfa/verify, which makes it the active secret. A caller
/// that already has a verified authenticator must send a current code from it
/// in `X-Blackbook-MFA`, so its certificate and token alone can't replace it,
/// and the old one stays in force until /mfa/verify.
pub async fn mfa_enroll(
    state: web::Data<AppState>,
    http_req: actix_web::HttpRequest,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let kek = mfa_kek(&state).await?;
    let outcome = auth::enroll_totp(
        &state.db,
        &kek,
        &caller.id,
        &caller.name,
        mfa_code(&http_req),
    )
    .await
    .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    let ttl_min = auth::TOTP_PENDING_TTL_SECS / 60;
    let (status, message) = match &outcome {
        auth::EnrollOutcome::Staged {
            replaces_active: true,
            ..
        } => (AuditStatus::Ok, "staged a replacement authenticator"),
        auth::EnrollOutcome::Staged { .. } => (AuditStatus::Ok, "staged an authenticator"),
        auth::EnrollOutcome::Denied(denial) => (AuditStatus::Denied, denial.audit_message()),
        auth::EnrollOutcome::PendingWaiting => (AuditStatus::Denied, "enrollment pending"),
    };
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "mfa.enroll",
        None,
        status,
        Some(message),
    )
    .await;
    Ok(match outcome {
        auth::EnrollOutcome::Staged {
            provisioning_uri,
            secret_base32,
            replaces_active,
        } => {
            let until = if replaces_active {
                format!(
                    " within {ttl_min} minutes. Until then your current authenticator stays in force."
                )
            } else {
                ". It isn't used until then.".to_string()
            };
            HttpResponse::Ok().json(MfaEnrollResponse {
                provisioning_uri,
                secret_base32,
                instructions: format!(
                    "Import the URI (or paste the base32 secret) into an authenticator app, then \
                     confirm it with a code from it: `bbk mfa verify CODE` (POST /api/v1/mfa/verify){until}"
                ),
                replaces_existing: replaces_active,
            })
        }
        auth::EnrollOutcome::Denied(auth::MfaDenial::Missing) => err(
            StatusCode::UNAUTHORIZED,
            auth::MfaDenial::Missing.code(),
            format!(
                "this client already has a verified authenticator. To replace it, pass a \
                 current code from it: `bbk --mfa CODE mfa enroll`. If it's lost, an admin can \
                 clear it with `bbk client mfa-reset {}`",
                caller.name
            ),
        ),
        auth::EnrollOutcome::Denied(denial) => mfa_denied(denial, "replacing your authenticator"),
        auth::EnrollOutcome::PendingWaiting => err(
            StatusCode::CONFLICT,
            "mfa_pending",
            format!(
                "an authenticator you enrolled is waiting to be confirmed: run `bbk mfa verify \
                 CODE` with a code from it. To start over instead, wait until {ttl_min} minutes \
                 after that enrollment, or ask an admin to run `bbk client mfa-reset {}`",
                caller.name
            ),
        ),
    })
}

/// Recovery for a lost authenticator: an admin clears another client's TOTP
/// secrets, active and pending, so it can enroll afresh. Admins can't reset
/// their own, which would let one admin's certificate and token alone replace
/// its authenticator; another admin must. An admin who has an authenticator
/// must also send a current code from it. Audited, refusals included.
pub async fn mfa_reset_endpoint(
    state: web::Data<AppState>,
    path: web::Path<String>,
    http_req: actix_web::HttpRequest,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let name = path.into_inner();
    let refused = |why: &'static str| {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&caller.id),
            "mfa.reset",
            Some(&name),
            AuditStatus::Denied,
            Some(why),
        )
    };
    if let Err(resp) = require_admin(&caller) {
        refused("admin role required").await;
        return Ok(resp);
    }
    let not_found = || {
        err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("no active client named '{name}'"),
        )
    };
    let target: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM blackbook_clients WHERE name_id = $1 AND revoked_at IS NULL",
    )
    .bind(client_name_id_hex(&state.name_index_key, &name))
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((target_id,)) = target else {
        return Ok(not_found());
    };
    if target_id == caller.id {
        refused("own MFA").await;
        return Ok(err(
            StatusCode::FORBIDDEN,
            "self_reset",
            "an admin can't reset their own MFA, or their certificate and token alone could \
             replace their authenticator: another admin must do it",
        ));
    }
    if let Some(resp) = admin_step_up(&state, &caller, &http_req, "mfa.reset", Some(&name)).await? {
        return Ok(resp);
    }
    let Some(had) = auth::reset_totp(&state.db, &target_id)
        .await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?
    else {
        return Ok(not_found());
    };
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "mfa.reset",
        Some(&name),
        AuditStatus::Ok,
        Some(if had {
            "cleared a verified authenticator"
        } else {
            "no verified authenticator to clear"
        }),
    )
    .await;
    Ok(HttpResponse::Ok()
        .json(serde_json::json!({"reset": true, "name": name, "had_authenticator": had})))
}

// ---------------------------------------------------------------------------
// Access requests (K-of-N approval workflow)
// ---------------------------------------------------------------------------

const REQUEST_TTL_HOURS: i64 = 24;

/// Create an access request for the given resource/policy. `policy.signatories`
/// holds opaque client ids (post the at-rest-encryption migration); revoked
/// signatories are dropped so the request reflects who could actually approve.
pub async fn create_access_request(
    db: &PgPool,
    metadata_enc_key: &[u8],
    name_index_key: &[u8],
    requester: &AuthenticatedClient,
    resource_kind: &str,
    domain_id: &str,
    resource_id: &str,
    resource_name: &str,
    policy: &AccessPolicy,
) -> std::result::Result<AccessRequestSummary, sqlx::Error> {
    let resource_name_id = name_id_hex(name_index_key, domain_id, resource_name);

    // Dedup: at most one OPEN (not consumed, not expired) request per
    // (requester, kind, domain, resource). A repeated `get` returns the
    // existing request — with its accumulated approvers — instead of spawning
    // a fresh one each time. We serialize the find-or-create with an advisory
    // lock keyed on the dedup tuple so two concurrent first reads can't both
    // insert.
    let mut tx = db.begin().await?;
    let lock_key = advisory_key(&format!(
        "accessreq:{}:{}:{}:{}",
        requester.id, resource_kind, domain_id, resource_name_id
    ));
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut *tx)
        .await?;

    let existing: Option<(
        String,
        i32,
        SqlxJson<Vec<String>>,
        chrono::NaiveDateTime,
        chrono::NaiveDateTime,
    )> = sqlx::query_as(
        "SELECT id, threshold_k, approvers, created_at, expires_at
         FROM blackbook_access_requests
         WHERE requester_id = $1 AND resource_kind = $2 AND domain_id = $3
           AND resource_name_id = $4 AND resource_id = $5
           AND consumed_at IS NULL AND expires_at > CURRENT_TIMESTAMP
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&requester.id)
    .bind(resource_kind)
    .bind(domain_id)
    .bind(&resource_name_id)
    .bind(resource_id)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some((id, threshold_k, SqlxJson(approvers), created_at, expires_at)) = existing {
        // Reuse — surface current approver names + status.
        tx.commit().await?;
        let approver_names = ids_to_names(db, metadata_enc_key, &approvers).await;
        let status = if (approvers.len() as i32) >= threshold_k {
            "ready"
        } else {
            "pending"
        };
        return Ok(AccessRequestSummary {
            id,
            requester: requester.name.clone(),
            resource_kind: resource_kind.to_string(),
            domain: domain_id.to_string(),
            resource_name: resource_name.to_string(),
            threshold_k,
            signatories: policy.signatories.clone(),
            approvers: approver_names,
            created_at: created_at.and_utc().to_rfc3339(),
            expires_at: expires_at.and_utc().to_rfc3339(),
            consumed_at: None,
            status: status.to_string(),
        });
    }

    // Filter out revoked signatories. The list is already client ids
    // (written that way by `store_data`).
    let mut ids: Vec<String> = Vec::new();
    for id in &policy.signatories {
        if let Some((_,)) = sqlx::query_as::<_, (String,)>(
            "SELECT id FROM blackbook_clients WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        {
            ids.push(id.clone());
        }
    }
    let id = Id::new(12).encode();
    let expires_at = (chrono::Utc::now() + chrono::Duration::hours(REQUEST_TTL_HOURS)).naive_utc();
    let resource_name_enc = aead_seal(resource_name.as_bytes(), metadata_enc_key)
        .map_err(|_| sqlx::Error::Configuration("metadata encrypt: aead_seal failed".into()))?;
    sqlx::query(
        "INSERT INTO blackbook_access_requests
            (id, requester_id, resource_kind, domain_id, resource_name_enc,
             resource_name_id, threshold_k, signatory_ids, expires_at, resource_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&id)
    .bind(&requester.id)
    .bind(resource_kind)
    .bind(domain_id)
    .bind(&resource_name_enc)
    .bind(&resource_name_id)
    .bind(policy.threshold_k)
    .bind(SqlxJson(&ids))
    .bind(expires_at)
    .bind(resource_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(AccessRequestSummary {
        id,
        requester: requester.name.clone(),
        resource_kind: resource_kind.to_string(),
        domain: domain_id.to_string(),
        resource_name: resource_name.to_string(),
        threshold_k: policy.threshold_k,
        signatories: policy.signatories.clone(),
        approvers: vec![],
        created_at: chrono::Utc::now().to_rfc3339(),
        expires_at: expires_at.and_utc().to_rfc3339(),
        consumed_at: None,
        status: "pending".to_string(),
    })
}

/// Distinct signatories who have an *active advance grant* covering this read,
/// restricted to the resource's own signatory set. Returns `(signatory_id,
/// grant_id)` — one usable grant per signatory. A grant counts only if it's
/// in-window, not revoked, under its use cap, and its encrypted pattern
/// matches the resource name. A signatory's grant to themself never counts:
/// K-of-N is a rule about other people, so nobody pre-approves their own reads.
/// [`effective_approvers`] makes the final cut (current signatories, active
/// clients, not the reader).
async fn advance_approvers(
    state: &AppState,
    grantee_id: &str,
    kind: &str,
    domain_id: &str,
    resource_name: &str,
    policy_sigs: &[String],
) -> sqlx::Result<Vec<(String, String)>> {
    let rows: Vec<(String, String, Vec<u8>)> = sqlx::query_as(
        "SELECT id, signatory_id, pattern_enc
         FROM blackbook_access_grants
         WHERE grantee_id = $1 AND domain_id = $2 AND resource_kind = $3
           AND signatory_id <> grantee_id
           AND revoked_at IS NULL
           AND (not_before IS NULL OR not_before <= CURRENT_TIMESTAMP)
           AND expires_at > CURRENT_TIMESTAMP
           AND (max_uses IS NULL OR use_count < max_uses)
         ORDER BY created_at ASC",
    )
    .bind(grantee_id)
    .bind(domain_id)
    .bind(kind)
    .fetch_all(&state.db)
    .await?;
    let sigset: std::collections::HashSet<&String> = policy_sigs.iter().collect();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (gid, sig, pat_enc) in rows {
        if !sigset.contains(&sig) || seen.contains(&sig) {
            continue;
        }
        let pat = match aead_open(&pat_enc, &state.metadata_enc_key) {
            Ok(b) => String::from_utf8(b).unwrap_or_default(),
            Err(_) => continue,
        };
        if auth::sql_like_match(&pat, resource_name) {
            seen.insert(sig.clone());
            out.push((sig, gid));
        }
    }
    Ok(out)
}

/// The approvals that count toward `policy` for a read by `requester_id`.
/// Of the candidates (the live approvers on a request, and the signatories
/// whose advance grants cover the read), a candidate counts once, and only
/// if it is
///   - one of the resource's signatories *now*: the policy stored with the
///     item is the authority, never a copy kept with a request;
///   - not the requester: K-of-N is a rule about other people, so a reader
///     who is also a signatory can't approve their own read;
///   - a client that is still active (not revoked, not expired): approvals
///     and grants from a client that lost its access stop counting with it.
async fn effective_approvers<'a>(
    db: &PgPool,
    requester_id: &str,
    policy: &AccessPolicy,
    candidates: impl IntoIterator<Item = &'a String>,
) -> sqlx::Result<std::collections::HashSet<String>> {
    let sigs: std::collections::HashSet<&str> =
        policy.signatories.iter().map(String::as_str).collect();
    let wanted: std::collections::HashSet<String> = candidates
        .into_iter()
        .filter(|c| c.as_str() != requester_id && sigs.contains(c.as_str()))
        .cloned()
        .collect();
    if wanted.is_empty() {
        return Ok(std::collections::HashSet::new());
    }
    let wanted: Vec<String> = wanted.into_iter().collect();
    let active: Vec<(String,)> = sqlx::query_as(
        "SELECT id FROM blackbook_clients
         WHERE id = ANY($1) AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)",
    )
    .bind(&wanted)
    .fetch_all(db)
    .await?;
    Ok(active.into_iter().map(|(id,)| id).collect())
}

/// The advance grants to spend on a read that `effective` approved: grants
/// only fill the gap the live approvals leave, so a grant is used up only by
/// a read it was needed for.
fn grants_to_spend(
    advance: &[(String, String)],
    effective: &std::collections::HashSet<String>,
    live: &std::collections::HashSet<String>,
    k: i32,
) -> Vec<String> {
    let from_live = effective.iter().filter(|a| live.contains(*a)).count();
    let needed = (k.max(0) as usize).saturating_sub(from_live);
    advance
        .iter()
        .filter(|(sig, _)| effective.contains(sig) && !live.contains(sig))
        .take(needed)
        .map(|(_, gid)| gid.clone())
        .collect()
}

/// What the K-of-N gate decided for a read.
enum KofnVerdict {
    /// Refused (412 / 403): return this response.
    Deny(HttpResponse),
    /// Approved, but nothing spent yet. The caller runs its remaining gates
    /// (MFA) and then [`KofnRelease::commit`], so a read another gate refuses
    /// doesn't use up the request or anyone's advance grants.
    Release(KofnRelease),
}

/// An approved K-of-N read, not yet spent: the request it consumes (if any),
/// the advance grants it uses, and what to audit when it's committed.
struct KofnRelease {
    request_id: Option<String>,
    grants: Vec<String>,
    audit_action: &'static str,
    resource_name: String,
    note: String,
}

impl KofnRelease {
    /// Spends the approval: marks the request consumed and counts a use of each
    /// advance grant, all of it or nothing. Returns a 412 if the request was
    /// consumed meanwhile, or a grant was used up, revoked or ran out: what
    /// was approved then no longer is.
    async fn commit(
        self,
        state: &AppState,
        client: &AuthenticatedClient,
    ) -> Result<Option<HttpResponse>> {
        // Returning before the commit rolls all of it back.
        let mut tx = state
            .db
            .begin()
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
        if let Some(rid) = &self.request_id {
            let affected = sqlx::query(
                "UPDATE blackbook_access_requests SET consumed_at = CURRENT_TIMESTAMP WHERE id = $1 AND consumed_at IS NULL",
            )
            .bind(rid)
            .execute(&mut *tx)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?
            .rows_affected();
            if affected == 0 {
                return Ok(Some(err(
                    StatusCode::PRECONDITION_FAILED,
                    "approval_pending",
                    "request was already consumed",
                )));
            }
        }
        // Always in the same order, so that two reads can't each hold the
        // grant the other waits for.
        let mut grants = self.grants.clone();
        grants.sort_unstable();
        for id in &grants {
            let affected = sqlx::query(
                "UPDATE blackbook_access_grants SET use_count = use_count + 1
                 WHERE id = $1 AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
                   AND (max_uses IS NULL OR use_count < max_uses)",
            )
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?
            .rows_affected();
            if affected == 0 {
                return Ok(Some(err(
                    StatusCode::PRECONDITION_FAILED,
                    "approval_pending",
                    "an advance approval this read needed was just used up or revoked; try again",
                )));
            }
        }
        tx.commit()
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            self.audit_action,
            Some(&self.resource_name),
            AuditStatus::Ok,
            Some(&self.note),
        )
        .await;
        Ok(None)
    }
}

/// The unified K-of-N gate for a read, shared by secrets and files.
///
/// The item's own stored `policy` is the authority: the threshold is its
/// `threshold_k`, and approval credit is [`effective_approvers`] over the
/// union of (a) the live approvers on this reader's open request *for this
/// item* and (b) signatories with a matching advance grant.
///
/// A request id from `X-Blackbook-Request-Id` releases only the read it was
/// opened for: same requester, kind, domain, name, and the same item
/// (`resource_id`: the secret's resource id or the file's page id), so it
/// can't release a same-named item in another domain or an item created
/// again under the old name. A request's stored threshold and signatories
/// are never used to decide.
///
/// Deciding writes nothing but a new request: an approved read comes back as
/// a [`KofnRelease`], committed by the caller after its other gates pass.
async fn threshold_gate(
    state: &AppState,
    client: &AuthenticatedClient,
    kind: &str,
    domain_id: &str,
    resource_id: &str,
    resource_name: &str,
    policy: &AccessPolicy,
    request_id_hdr: Option<String>,
) -> Result<KofnVerdict> {
    let k = policy.threshold_k;
    let audit_action = if kind == "file" { "file.read" } else { "read" };
    let release = |request_id: Option<String>, grants: Vec<String>, note: String| {
        KofnVerdict::Release(KofnRelease {
            request_id,
            grants,
            audit_action,
            resource_name: resource_name.to_string(),
            note,
        })
    };
    // The store path only writes 1..=signatories. A stored policy outside
    // that was changed behind the server's back; it is not "no gate".
    if k < 1 || policy.signatories.is_empty() {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&client.id),
            audit_action,
            Some(resource_name),
            AuditStatus::Denied,
            Some("malformed K-of-N policy"),
        )
        .await;
        return Ok(KofnVerdict::Deny(err(
            StatusCode::FORBIDDEN,
            "invalid_policy",
            "this resource's approval policy is malformed; an administrator must store it again",
        )));
    }
    let advance = advance_approvers(
        state,
        &client.id,
        kind,
        domain_id,
        resource_name,
        &policy.signatories,
    )
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let resource_name_id = name_id_hex(&state.name_index_key, domain_id, resource_name);

    match request_id_hdr {
        Some(rid) => {
            let row: Option<(
                String,
                String,
                Option<String>,
                String,
                Option<String>,
                SqlxJson<Vec<String>>,
                chrono::NaiveDateTime,
                Option<chrono::NaiveDateTime>,
            )> = sqlx::query_as(
                "SELECT requester_id, resource_kind, domain_id, resource_name_id, resource_id,
                        approvers, expires_at, consumed_at
                 FROM blackbook_access_requests WHERE id = $1",
            )
            .bind(&rid)
            .fetch_optional(&state.db)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
            let Some((
                requester_id,
                rkind,
                rdomain,
                rname_id,
                rresource,
                SqlxJson(approvers),
                expires_at,
                consumed_at,
            )) = row
            else {
                return Ok(KofnVerdict::Deny(err(
                    StatusCode::PRECONDITION_FAILED,
                    "approval_pending",
                    "request is not yet fully approved (or expired/consumed)",
                )));
            };
            // Bound to this exact read. A request with no recorded item
            // (opened before requests were bound) releases nothing.
            let valid = consumed_at.is_none()
                && requester_id == client.id
                && rkind == kind
                && rdomain.as_deref() == Some(domain_id)
                && rname_id == resource_name_id
                && rresource.as_deref() == Some(resource_id)
                && expires_at > chrono::Utc::now().naive_utc();
            if !valid {
                audit(
                    &state.db,
                    &state.audit_hmac_key,
                    &state.metadata_enc_key,
                    Some(&client.id),
                    audit_action,
                    Some(resource_name),
                    AuditStatus::Denied,
                    Some(&format!(
                        "approval request {rid} is not for this read, or is not ready"
                    )),
                )
                .await;
                return Ok(KofnVerdict::Deny(err(
                    StatusCode::PRECONDITION_FAILED,
                    "approval_pending",
                    "request is not yet fully approved (or expired/consumed), or was opened for a different item",
                )));
            }
            let live: std::collections::HashSet<String> = approvers.into_iter().collect();
            let effective = effective_approvers(
                &state.db,
                &client.id,
                policy,
                live.iter().chain(advance.iter().map(|(sig, _)| sig)),
            )
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
            if (effective.len() as i32) < k {
                audit(
                    &state.db,
                    &state.audit_hmac_key,
                    &state.metadata_enc_key,
                    Some(&client.id),
                    audit_action,
                    Some(resource_name),
                    AuditStatus::Denied,
                    Some(&format!(
                        "approval request {rid} not ready ({}/{k})",
                        effective.len()
                    )),
                )
                .await;
                return Ok(KofnVerdict::Deny(err(
                    StatusCode::PRECONDITION_FAILED,
                    "approval_pending",
                    "request is not yet fully approved (or expired/consumed)",
                )));
            }
            let note = format!("approved via request {rid} ({}/{k})", effective.len());
            let grants = grants_to_spend(&advance, &effective, &live, k);
            Ok(release(Some(rid), grants, note))
        }
        None => {
            // Advance grants alone satisfy the threshold → no request, no wait.
            let no_live = std::collections::HashSet::new();
            let from_grants = effective_approvers(
                &state.db,
                &client.id,
                policy,
                advance.iter().map(|(sig, _)| sig),
            )
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
            if (from_grants.len() as i32) >= k {
                let grants = grants_to_spend(&advance, &from_grants, &no_live, k);
                return Ok(release(
                    None,
                    grants,
                    "approved via advance grants".to_string(),
                ));
            }
            // Otherwise find-or-create this reader's live request for this
            // item; advance grants give partial credit toward its threshold.
            let req = match create_access_request(
                &state.db,
                &state.metadata_enc_key,
                &state.name_index_key,
                client,
                kind,
                domain_id,
                resource_id,
                resource_name,
                policy,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => return Err(actix_web::error::ErrorInternalServerError(e.to_string())),
            };
            let approver_ids: (SqlxJson<Vec<String>>,) =
                sqlx::query_as("SELECT approvers FROM blackbook_access_requests WHERE id = $1")
                    .bind(&req.id)
                    .fetch_one(&state.db)
                    .await
                    .map_err(actix_web::error::ErrorInternalServerError)?;
            let live: std::collections::HashSet<String> = approver_ids.0 .0.into_iter().collect();
            let effective = effective_approvers(
                &state.db,
                &client.id,
                policy,
                live.iter().chain(advance.iter().map(|(sig, _)| sig)),
            )
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
            if (effective.len() as i32) >= k {
                let note = format!("approved via request {} ({}/{k})", req.id, effective.len());
                let grants = grants_to_spend(&advance, &effective, &live, k);
                return Ok(release(Some(req.id), grants, note));
            }
            let effective = effective.len();
            let message = format!("threshold {} of {} required — request {} has {} approval(s) (incl. advance grants); approvers run `blackbook approve {}`",
                        k, policy.signatories.len(), req.id, effective, req.id);
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                audit_action,
                Some(resource_name),
                AuditStatus::Denied,
                Some(&format!(
                    "threshold {}: request {} ({}/{})",
                    k, req.id, effective, k
                )),
            )
            .await;
            Ok(KofnVerdict::Deny(
                HttpResponse::build(StatusCode::PRECONDITION_FAILED).json(serde_json::json!({
                    "error": "approval_required",
                    "message": message,
                    "request": req,
                })),
            ))
        }
    }
}

pub async fn approve_access_request(
    state: web::Data<AppState>,
    path: web::Path<String>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let request_id = path.into_inner();

    // Serialize concurrent approvals on the same request: lock the row with
    // SELECT ... FOR UPDATE, re-check state, append, and commit inside one
    // transaction so two signatories approving at once can't clobber each
    // other's entry.
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let row: Option<(
        String,
        SqlxJson<Vec<String>>,
        SqlxJson<Vec<String>>,
        chrono::NaiveDateTime,
        Option<chrono::NaiveDateTime>,
    )> = sqlx::query_as(
        "SELECT requester_id, signatory_ids, approvers, expires_at, consumed_at
         FROM blackbook_access_requests WHERE id = $1 FOR UPDATE",
    )
    .bind(&request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((
        requester_id,
        SqlxJson(signatories),
        SqlxJson(mut approvers),
        expires_at,
        consumed_at,
    )) = row
    else {
        return Ok(err(StatusCode::NOT_FOUND, "not_found", "no such request"));
    };
    // K-of-N is a rule about other people: a reader who is also a signatory
    // can't approve their own read. (The gate wouldn't count it either.)
    if requester_id == caller.id {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&caller.id),
            "approval",
            Some(&request_id),
            AuditStatus::Denied,
            Some("own request"),
        )
        .await;
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            "you can't approve your own request: it needs approval from other signatories",
        ));
    }
    if consumed_at.is_some() {
        return Ok(err(
            StatusCode::CONFLICT,
            "consumed",
            "request already consumed",
        ));
    }
    if expires_at <= chrono::Utc::now().naive_utc() {
        return Ok(err(StatusCode::GONE, "expired", "request expired"));
    }
    if !signatories.contains(&caller.id) {
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            Some(&caller.id),
            "approval",
            Some(&request_id),
            AuditStatus::Denied,
            Some("not a signatory"),
        )
        .await;
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            "you are not a signatory on this request",
        ));
    }
    if approvers.contains(&caller.id) {
        return Ok(HttpResponse::Ok().json(serde_json::json!({
            "approved": true, "already_recorded": true, "approvers": approvers.len(),
        })));
    }
    approvers.push(caller.id.clone());
    sqlx::query("UPDATE blackbook_access_requests SET approvers = $1 WHERE id = $2")
        .bind(SqlxJson(&approvers))
        .bind(&request_id)
        .execute(&mut *tx)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    tx.commit()
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "approval",
        Some(&request_id),
        AuditStatus::Ok,
        None,
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "approved": true,
        "approvers": approvers.len(),
    })))
}

pub async fn list_access_requests(
    state: web::Data<AppState>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    // Show requests where the caller is either the requester or a listed
    // signatory. Admins see all.
    let rows: Vec<(
        String,
        Vec<u8>,
        String,
        Option<Vec<u8>>,
        Vec<u8>,
        String,
        i32,
        SqlxJson<Vec<String>>,
        SqlxJson<Vec<String>>,
        String,
        String,
        Option<String>,
    )> = if caller.is_admin() {
        sqlx::query_as(
            "SELECT r.id, c.name_enc, r.resource_kind, d.name_enc, r.resource_name_enc,
                    r.threshold_k::text, r.threshold_k, r.signatory_ids, r.approvers,
                    r.created_at::text, r.expires_at::text, r.consumed_at::text
             FROM blackbook_access_requests r
             JOIN blackbook_clients c ON c.id = r.requester_id
             LEFT JOIN blackbook_domains d ON d.id = r.domain_id
             ORDER BY r.created_at DESC LIMIT 200",
        )
        .fetch_all(&state.db)
        .await
    } else {
        sqlx::query_as(
            "SELECT r.id, c.name_enc, r.resource_kind, d.name_enc, r.resource_name_enc,
                    r.threshold_k::text, r.threshold_k, r.signatory_ids, r.approvers,
                    r.created_at::text, r.expires_at::text, r.consumed_at::text
             FROM blackbook_access_requests r
             JOIN blackbook_clients c ON c.id = r.requester_id
             LEFT JOIN blackbook_domains d ON d.id = r.domain_id
             WHERE r.requester_id = $1
                OR r.signatory_ids @> to_jsonb(ARRAY[$1::text])
             ORDER BY r.created_at DESC LIMIT 200",
        )
        .bind(&caller.id)
        .fetch_all(&state.db)
        .await
    }
    .map_err(actix_web::error::ErrorInternalServerError)?;

    // Resolve signatory/approver client ids → names for display.
    let key = state.metadata_enc_key.as_slice();
    let mut items = Vec::new();
    for (
        id,
        requester_enc,
        kind,
        domain_enc,
        rname_enc,
        _k_txt,
        threshold_k,
        SqlxJson(sig_ids),
        SqlxJson(app_ids),
        created_at,
        expires_at,
        consumed_at,
    ) in rows
    {
        let requester = dec_str(key, &requester_enc).unwrap_or_else(|_| "?".into());
        let domain = domain_enc
            .and_then(|b| dec_str(key, &b).ok())
            .unwrap_or_default();
        let resource_name = dec_str(key, &rname_enc).unwrap_or_else(|_| "?".into());
        let signatories = ids_to_names(&state.db, key, &sig_ids).await;
        let approvers = ids_to_names(&state.db, key, &app_ids).await;
        let status = if consumed_at.is_some() {
            "consumed"
        } else if expires_at
            < chrono::Utc::now()
                .naive_utc()
                .format("%Y-%m-%d %H:%M:%S%.f")
                .to_string()
        {
            "expired"
        } else if (app_ids.len() as i32) >= threshold_k {
            "ready"
        } else {
            "pending"
        };
        items.push(AccessRequestSummary {
            id,
            requester,
            resource_kind: kind,
            domain,
            resource_name,
            threshold_k,
            signatories,
            approvers,
            created_at,
            expires_at,
            consumed_at,
            status: status.into(),
        });
    }
    Ok(HttpResponse::Ok().json(serde_json::json!({"requests": items, "count": items.len()})))
}

async fn ids_to_names(db: &PgPool, metadata_enc_key: &[u8], ids: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for id in ids {
        if let Ok(Some((b,))) =
            sqlx::query_as::<_, (Vec<u8>,)>("SELECT name_enc FROM blackbook_clients WHERE id = $1")
                .bind(id)
                .fetch_optional(db)
                .await
        {
            out.push(dec_str(metadata_enc_key, &b).unwrap_or_else(|_| id.clone()));
        } else {
            out.push(id.clone());
        }
    }
    out
}

/// Single access request by id, for the detail view. Authorized for the
/// requester, any listed signatory, or an admin — so a signatory can see a
/// request they're able to approve (including who else can approve it).
pub async fn get_access_request(
    state: web::Data<AppState>,
    path: web::Path<String>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let id = path.into_inner();
    let row: Option<(
        String,
        String,
        Vec<u8>,
        String,
        Option<Vec<u8>>,
        Vec<u8>,
        i32,
        SqlxJson<Vec<String>>,
        SqlxJson<Vec<String>>,
        String,
        String,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT r.id, r.requester_id, c.name_enc, r.resource_kind, d.name_enc, r.resource_name_enc,
                r.threshold_k, r.signatory_ids, r.approvers,
                r.created_at::text, r.expires_at::text, r.consumed_at::text
         FROM blackbook_access_requests r
         JOIN blackbook_clients c ON c.id = r.requester_id
         LEFT JOIN blackbook_domains d ON d.id = r.domain_id
         WHERE r.id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((
        id,
        requester_id,
        requester_enc,
        kind,
        domain_enc,
        rname_enc,
        threshold_k,
        SqlxJson(sig_ids),
        SqlxJson(app_ids),
        created_at,
        expires_at,
        consumed_at,
    )) = row
    else {
        return Ok(err(StatusCode::NOT_FOUND, "not_found", "no such request"));
    };
    if !caller.is_admin() && caller.id != requester_id && !sig_ids.contains(&caller.id) {
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            "not your request and you are not a signatory",
        ));
    }
    let key = state.metadata_enc_key.as_slice();
    let requester = dec_str(key, &requester_enc).unwrap_or_else(|_| "?".into());
    let domain = domain_enc
        .and_then(|b| dec_str(key, &b).ok())
        .unwrap_or_default();
    let resource_name = dec_str(key, &rname_enc).unwrap_or_else(|_| "?".into());
    let signatories = ids_to_names(&state.db, key, &sig_ids).await;
    let approvers = ids_to_names(&state.db, key, &app_ids).await;
    let status = if consumed_at.is_some() {
        "consumed"
    } else if expires_at
        < chrono::Utc::now()
            .naive_utc()
            .format("%Y-%m-%d %H:%M:%S%.f")
            .to_string()
    {
        "expired"
    } else if (app_ids.len() as i32) >= threshold_k {
        "ready"
    } else {
        "pending"
    };
    Ok(HttpResponse::Ok().json(AccessRequestSummary {
        id,
        requester,
        resource_kind: kind,
        domain,
        resource_name,
        threshold_k,
        signatories,
        approvers,
        created_at,
        expires_at,
        consumed_at,
        status: status.into(),
    }))
}

#[derive(Debug, Deserialize)]
pub struct CreateGrantRequest {
    /// Reader being pre-authorized (client name).
    pub grantee: String,
    /// Resource pattern (`*`/`_` globbing, same as ACL).
    pub pattern: String,
    #[serde(default = "default_grant_kind")]
    pub resource_kind: String,
    pub max_uses: Option<i32>,
    /// RFC3339 expiry. Either this or `ttl_hours` is required.
    pub expires_at: Option<String>,
    pub ttl_hours: Option<i64>,
    pub not_before: Option<String>,
}
fn default_grant_kind() -> String {
    "secret".into()
}

#[derive(Debug, Serialize)]
pub struct AccessGrantSummary {
    pub id: String,
    pub signatory: String,
    pub grantee: String,
    pub domain: String,
    pub resource_kind: String,
    pub pattern: String,
    pub max_uses: Option<i32>,
    pub use_count: i32,
    pub not_before: Option<String>,
    pub expires_at: String,
    pub created_at: String,
    pub revoked: bool,
}

/// Create an advance-approval grant. The caller is the signatory; the grant
/// only counts toward a resource's threshold where the caller is actually one
/// of that resource's signatories, so creating one is always safe.
pub async fn create_access_grant(
    state: web::Data<AppState>,
    body: web::Json<CreateGrantRequest>,
    q: web::Query<DomainQuery>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let (domain_id, domain_name) = match resolve_and_gate_domain(&state, &caller, &q).await {
        Ok(x) => x,
        Err(resp) => return Ok(resp),
    };
    if body.resource_kind != "secret" && body.resource_kind != "file" {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "resource_kind must be 'secret' or 'file'",
        ));
    }
    if body.pattern.trim().is_empty() {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "pattern is required",
        ));
    }
    // Resolve grantee name → id.
    let grantee_id: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM blackbook_clients WHERE name_id = $1 AND revoked_at IS NULL",
    )
    .bind(client_name_id_hex(&state.name_index_key, &body.grantee))
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((grantee_id,)) = grantee_id else {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "unknown_grantee",
            format!("'{}' is not a known client", body.grantee),
        ));
    };
    // An advance grant is a signatory's approval of *someone else's* reads.
    // The gate never counts a grant to oneself; refuse to create one.
    if grantee_id == caller.id {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "a signatory can't pre-approve their own reads; K-of-N needs other people",
        ));
    }
    // Resolve expiry: explicit RFC3339 wins, else now + ttl_hours. Required.
    let expires_at = match (&body.expires_at, body.ttl_hours) {
        (Some(s), _) => chrono::DateTime::parse_from_rfc3339(s)
            .map_err(|e| actix_web::error::ErrorBadRequest(format!("expires_at: {e}")))?
            .naive_utc(),
        (None, Some(h)) if h > 0 => (chrono::Utc::now() + chrono::Duration::hours(h)).naive_utc(),
        _ => {
            return Ok(err(
                StatusCode::BAD_REQUEST,
                "validation_error",
                "a time limit is required: pass expires_at (RFC3339) or ttl_hours > 0",
            ))
        }
    };
    let not_before = match &body.not_before {
        Some(s) => Some(
            chrono::DateTime::parse_from_rfc3339(s)
                .map_err(|e| actix_web::error::ErrorBadRequest(format!("not_before: {e}")))?
                .naive_utc(),
        ),
        None => None,
    };
    if let Some(m) = body.max_uses {
        if m < 1 {
            return Ok(err(
                StatusCode::BAD_REQUEST,
                "validation_error",
                "max_uses must be >= 1",
            ));
        }
    }
    let id = Id::new(12).encode();
    let pattern_enc = enc_str(&state.metadata_enc_key, &body.pattern)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e))?;
    sqlx::query(
        "INSERT INTO blackbook_access_grants
            (id, signatory_id, grantee_id, domain_id, resource_kind, pattern_enc,
             max_uses, not_before, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&id)
    .bind(&caller.id)
    .bind(&grantee_id)
    .bind(&domain_id)
    .bind(&body.resource_kind)
    .bind(&pattern_enc)
    .bind(body.max_uses)
    .bind(not_before)
    .bind(expires_at)
    .execute(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "grant.create",
        Some(&body.pattern),
        AuditStatus::Ok,
        Some(&format!(
            "grantee={} domain={} kind={}",
            body.grantee, domain_name, body.resource_kind
        )),
    )
    .await;
    Ok(HttpResponse::Created().json(serde_json::json!({
        "id": id,
        "signatory": caller.name,
        "grantee": body.grantee,
        "domain": domain_name,
        "resource_kind": body.resource_kind,
        "pattern": body.pattern,
        "max_uses": body.max_uses,
        "expires_at": expires_at.and_utc().to_rfc3339(),
    })))
}

/// List advance grants the caller created (as signatory) or benefits from (as
/// grantee). Admins see all.
pub async fn list_access_grants(
    state: web::Data<AppState>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let rows: Vec<(String, Vec<u8>, Vec<u8>, Option<Vec<u8>>, String, Vec<u8>, Option<i32>, i32, Option<String>, String, String, Option<String>)> = if caller.is_admin() {
        sqlx::query_as(
            "SELECT g.id, s.name_enc, gr.name_enc, d.name_enc, g.resource_kind, g.pattern_enc,
                    g.max_uses, g.use_count, g.not_before::text, g.expires_at::text, g.created_at::text, g.revoked_at::text
             FROM blackbook_access_grants g
             JOIN blackbook_clients s ON s.id = g.signatory_id
             JOIN blackbook_clients gr ON gr.id = g.grantee_id
             LEFT JOIN blackbook_domains d ON d.id = g.domain_id
             ORDER BY g.created_at DESC LIMIT 200",
        ).fetch_all(&state.db).await
    } else {
        sqlx::query_as(
            "SELECT g.id, s.name_enc, gr.name_enc, d.name_enc, g.resource_kind, g.pattern_enc,
                    g.max_uses, g.use_count, g.not_before::text, g.expires_at::text, g.created_at::text, g.revoked_at::text
             FROM blackbook_access_grants g
             JOIN blackbook_clients s ON s.id = g.signatory_id
             JOIN blackbook_clients gr ON gr.id = g.grantee_id
             LEFT JOIN blackbook_domains d ON d.id = g.domain_id
             WHERE g.signatory_id = $1 OR g.grantee_id = $1
             ORDER BY g.created_at DESC LIMIT 200",
        ).bind(&caller.id).fetch_all(&state.db).await
    }
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let key = state.metadata_enc_key.as_slice();
    let mut items = Vec::new();
    for (
        id,
        sig_enc,
        grantee_enc,
        domain_enc,
        kind,
        pat_enc,
        max_uses,
        use_count,
        not_before,
        expires_at,
        created_at,
        revoked_at,
    ) in rows
    {
        items.push(AccessGrantSummary {
            id,
            signatory: dec_str(key, &sig_enc).unwrap_or_else(|_| "?".into()),
            grantee: dec_str(key, &grantee_enc).unwrap_or_else(|_| "?".into()),
            domain: domain_enc
                .and_then(|b| dec_str(key, &b).ok())
                .unwrap_or_default(),
            resource_kind: kind,
            pattern: dec_str(key, &pat_enc).unwrap_or_else(|_| "?".into()),
            max_uses,
            use_count,
            not_before,
            expires_at,
            created_at,
            revoked: revoked_at.is_some(),
        });
    }
    Ok(HttpResponse::Ok().json(serde_json::json!({"grants": items, "count": items.len()})))
}

/// Revoke an advance grant. Only the signatory who created it (or an admin)
/// may revoke it.
pub async fn revoke_access_grant(
    state: web::Data<AppState>,
    path: web::Path<String>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let id = path.into_inner();
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT signatory_id FROM blackbook_access_grants WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((signatory_id,)) = row else {
        return Ok(err(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such (active) grant",
        ));
    };
    if !caller.is_admin() && caller.id != signatory_id {
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only the granting signatory (or an admin) may revoke",
        ));
    }
    sqlx::query("UPDATE blackbook_access_grants SET revoked_at = CURRENT_TIMESTAMP WHERE id = $1")
        .bind(&id)
        .execute(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "grant.revoke",
        Some(&id),
        AuditStatus::Ok,
        None,
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({"revoked": true, "id": id})))
}

/// Confirm an authenticator with a code from it. With a secret staged by
/// /mfa/enroll, a valid code from that one makes it the active secret; with
/// none, the code is checked against the active one. Either way the code is
/// used up, as at a gate.
pub async fn mfa_verify(
    state: web::Data<AppState>,
    req: web::Json<MfaVerifyRequest>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let kek = mfa_kek(&state).await?;
    let outcome = auth::verify_totp(&state.db, &kek, &caller.id, &req.code)
        .await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    let (status, message) = match &outcome {
        auth::VerifyOutcome::Activated => (AuditStatus::Ok, Some("activated")),
        auth::VerifyOutcome::Confirmed => (AuditStatus::Ok, None),
        auth::VerifyOutcome::PendingExpired => (AuditStatus::Denied, Some("enrollment expired")),
        auth::VerifyOutcome::Denied(denial) => (AuditStatus::Denied, Some(denial.audit_message())),
    };
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "mfa.verify",
        None,
        status,
        message,
    )
    .await;
    Ok(match outcome {
        auth::VerifyOutcome::Activated => {
            HttpResponse::Ok().json(serde_json::json!({"verified": true, "activated": true}))
        }
        auth::VerifyOutcome::Confirmed => {
            HttpResponse::Ok().json(serde_json::json!({"verified": true, "activated": false}))
        }
        auth::VerifyOutcome::PendingExpired => err(
            StatusCode::CONFLICT,
            "mfa_pending_expired",
            format!(
                "the authenticator `mfa enroll` staged wasn't confirmed within {} minutes, so \
                 it won't replace your current one, which stays in force. Start again with \
                 `bbk --mfa CODE mfa enroll`",
                auth::TOTP_PENDING_TTL_SECS / 60
            ),
        ),
        auth::VerifyOutcome::Denied(auth::MfaDenial::NotEnrolled) => err(
            StatusCode::CONFLICT,
            auth::MfaDenial::NotEnrolled.code(),
            "nothing to verify: run `bbk mfa enroll` first",
        ),
        auth::VerifyOutcome::Denied(denial) => mfa_denied(denial, "verifying"),
    })
}

pub async fn list_domain_members(
    state: web::Data<AppState>,
    path: web::Path<String>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    let domain_name = path.into_inner();
    let domain_id = match auth::resolve_domain(&state.db, &state.name_index_key, &domain_name)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?
    {
        Some(id) => id,
        None => {
            return Ok(err(
                StatusCode::NOT_FOUND,
                "no_such_domain",
                format!("domain '{domain_name}' does not exist"),
            ))
        }
    };
    // Non-admins must be members of the domain themselves.
    if !caller.is_admin() {
        let is_member = auth::domain_member(&state.db, &caller, &domain_id)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
        if !is_member {
            return Ok(err(
                StatusCode::FORBIDDEN,
                "forbidden",
                "not a member of this domain",
            ));
        }
    }
    let rows: Vec<(Vec<u8>, String, String)> = sqlx::query_as(
        "SELECT c.name_enc, m.role, m.added_at::text
         FROM blackbook_domain_members m
         JOIN blackbook_clients c ON c.id = m.client_id
         WHERE m.domain_id = $1
         ORDER BY m.added_at",
    )
    .bind(&domain_id)
    .fetch_all(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let key = state.metadata_enc_key.as_slice();
    let items: Vec<_> = rows
        .into_iter()
        .map(|(name_enc, role, added_at)| MemberSummary {
            client_name: dec_str(key, &name_enc).unwrap_or_else(|_| "?".into()),
            role,
            added_at,
        })
        .collect();
    Ok(HttpResponse::Ok().json(serde_json::json!({"members": items, "count": items.len()})))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    pub limit: i64,
}
fn default_audit_limit() -> i64 {
    100
}

pub async fn list_audit(
    state: web::Data<AppState>,
    q: web::Query<AuditQuery>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    let limit = q.limit.clamp(1, 1000);
    let rows: Vec<(i64, String, Option<String>, Option<Vec<u8>>, String, Option<Vec<u8>>, String, Option<Vec<u8>>)> =
        sqlx::query_as(
            "SELECT a.id, a.ts::text, a.client_id, c.name_enc, a.action, a.resource_enc, a.status, a.message_enc
             FROM blackbook_audit a LEFT JOIN blackbook_clients c ON c.id = a.client_id
             ORDER BY a.ts DESC LIMIT $1",
        ).bind(limit).fetch_all(&state.db).await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    // Decrypt the per-row fields. A decryption failure on any row means the
    // master key changed or the row was corrupted — surface "-" so the rest
    // of the page is still readable, but log it.
    let key = state.metadata_enc_key.as_slice();
    let dec =
        |b: Option<Vec<u8>>| -> Option<String> { b.and_then(|bytes| dec_str(key, &bytes).ok()) };
    let items: Vec<_> = rows
        .into_iter()
        .map(
            |(id, ts, client_id, client_name_enc, action, resource_enc, status, message_enc)| {
                AuditEntry {
                    id,
                    ts,
                    client_id,
                    client_name: dec(client_name_enc),
                    action,
                    resource: dec(resource_enc),
                    status,
                    message: dec(message_enc),
                }
            },
        )
        .collect();
    Ok(HttpResponse::Ok().json(serde_json::json!({"entries": items, "count": items.len()})))
}

use crate::audit_integrity;

/// One `blackbook_audit` row as stored: id, ts, client_id, action,
/// resource_enc, status, message_enc, prev_hash, row_hash.
type AuditDbRow = (
    i64,
    chrono::NaiveDateTime,
    Option<String>,
    String,
    Option<Vec<u8>>,
    String,
    Option<Vec<u8>>,
    Option<String>,
    Option<String>,
);

/// The latest archive anchor and every live audit row, from one snapshot.
async fn audit_snapshot(
    db: &PgPool,
) -> sqlx::Result<(Option<audit_integrity::AnchorRow>, Vec<AuditDbRow>)> {
    let mut tx = audit_integrity::snapshot(db).await?;
    let anchor = audit_integrity::latest_anchor(&mut tx).await?;
    let rows: Vec<AuditDbRow> = sqlx::query_as(
        "SELECT id, ts, client_id, action, resource_enc, status, message_enc, prev_hash, row_hash
         FROM blackbook_audit ORDER BY id ASC",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((anchor, rows))
}

/// The head checkpoint file under the data directory.
fn audit_head_path(state: &AppState) -> PathBuf {
    crate::persistence::DataPaths::under(&state.data_dir).audit_head
}

/// The outcome of [`check_audit_log`].
struct AuditCheck {
    verified: i64,
    /// Where the live chain starts, once the anchor is authenticated.
    start: Option<audit_integrity::ChainStart>,
    /// The head checkpoint checked against, if there is one yet.
    checkpoint: Option<audit_integrity::HeadCheckpoint>,
    /// `None` if the log verifies; else the first bad row (if it's a row) and why.
    failure: Option<(Option<i64>, String)>,
    /// Ranges of ids missing from the live sequence (reported, not failed on:
    /// see `audit_integrity::id_gaps`).
    gaps: Vec<(i64, i64)>,
}

impl AuditCheck {
    fn fail(mut self, id: Option<i64>, why: impl Into<String>) -> Self {
        self.failure = Some((id, why.into()));
        self
    }

    fn json(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "ok": self.failure.is_none(), "verified_through": self.verified,
        });
        if let Some((id, why)) = &self.failure {
            if let Some(id) = id {
                v["first_bad_id"] = (*id).into();
            }
            v["reason"] = why.as_str().into();
        }
        if let Some(s) = &self.start {
            v["anchor_through_id"] = s.through_id.into();
        }
        if !self.gaps.is_empty() {
            let missing: i64 = self.gaps.iter().map(|(a, b)| b - a + 1).sum();
            let ranges: Vec<_> = self.gaps.iter().take(20).map(|(a, b)| [a, b]).collect();
            v["id_gaps"] = serde_json::json!({"missing": missing, "ranges": ranges});
        }
        if let Some(c) = &self.checkpoint {
            v["head_checkpoint"] = serde_json::json!({
                "last_id": c.last_id, "row_hash": c.row_hash,
                "live_count": c.live_count, "written_at": c.written_at,
            });
        }
        v
    }
}

/// Why verification fails on a checkpoint that records tampering found before
/// this server started, if it does.
fn earlier_findings(cp: Option<&audit_integrity::HeadCheckpoint>) -> Option<String> {
    let found = &cp?.findings;
    (!found.is_empty()).then(|| {
        format!(
            "found earlier, and recorded in the head checkpoint until someone deals with it: {}",
            found.join("; ")
        )
    })
}

/// Check the whole audit log, reporting the first problem found:
///
/// 1. The head checkpoint file authenticates and hasn't gone backwards.
/// 2. The latest archive anchor carries a valid MAC, and the first live row
///    comes after it.
/// 3. Every live row's hash chains from the anchor (or from genesis).
/// 4. The database still holds the checkpointed head row, with its hash, and
///    no fewer rows before it than the checkpoint recorded.
///
/// Before those, it fails on anything found while a server ran, this one or
/// (from the checkpoint) an earlier one: a trigger, rule or row-level security
/// on the audit tables besides the guard, or a row the server wrote that has
/// since vanished (`audit_integrity::findings`).
/// Gaps in the id sequence are reported, not failed on.
///
/// The caller holds the head lock, so the checkpoint can't move meanwhile.
async fn check_audit_log(state: &AppState, head: &audit_integrity::HeadLock) -> Result<AuditCheck> {
    let key = state.audit_hmac_key.as_slice();
    let mut out = AuditCheck {
        verified: 0,
        start: None,
        checkpoint: None,
        failure: None,
        gaps: Vec::new(),
    };
    audit_integrity::confirm_written(&state.db, key).await;
    if let Err(e) = audit_integrity::inspect_guard(&state.db).await {
        return Ok(out.fail(None, e));
    }
    let findings = audit_integrity::findings();
    if !findings.is_empty() {
        return Ok(out.fail(None, findings.join("; ")));
    }
    let file = audit_integrity::read_checkpoint(key, &audit_head_path(state)).await;
    out.checkpoint = match audit_integrity::reference_checkpoint(head.pinned(), &file) {
        Ok(c) => c,
        Err(e) => return Ok(out.fail(None, e)),
    };
    if let Some(why) = earlier_findings(out.checkpoint.as_ref()) {
        return Ok(out.fail(None, why));
    }
    // After reading the checkpoint, so the snapshot is never older than it.
    let (anchor, rows) = audit_snapshot(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let start = match audit_integrity::authenticate_anchor(key, anchor.as_ref()) {
        Ok(s) => s,
        Err(e) => return Ok(out.fail(None, e)),
    };
    out.start = Some(start);
    if start.through_id > 0 {
        match rows.first() {
            None => {
                return Ok(out.fail(
                    None,
                    "the log has an archive anchor but no live rows: a prune always keeps \
                     one, so the newest rows were deleted",
                ));
            }
            Some(r) if r.0 <= start.through_id => {
                return Ok(out.fail(
                    Some(r.0),
                    format!(
                        "row id {} is at or before the archive anchor's last archived id {}",
                        r.0, start.through_id
                    ),
                ));
            }
            Some(_) => {}
        }
    }

    let mut prev = start.prev_hash;
    let mut seen: Vec<(i64, String)> = Vec::with_capacity(rows.len());
    for (id, ts, client_id, action, resource_enc, status, message_enc, stored_prev, stored_row) in
        rows
    {
        // Decrypt the encrypted columns back to plaintext for hashing —
        // the chain is over canonical content, not over the storage
        // representation (random IV would otherwise make the hash unstable).
        let resource: Option<String> = match resource_enc {
            Some(b) => match dec_str(&state.metadata_enc_key, &b) {
                Ok(s) => Some(s),
                Err(_) => return Ok(out.fail(Some(id), "resource_enc failed to decrypt")),
            },
            None => None,
        };
        let message: Option<String> = match message_enc {
            Some(b) => match dec_str(&state.metadata_enc_key, &b) {
                Ok(s) => Some(s),
                Err(_) => return Ok(out.fail(Some(id), "message_enc failed to decrypt")),
            },
            None => None,
        };
        // A row with no row_hash never went through the chained writer and
        // wasn't backfilled — treat it as the first broken link.
        let Some(stored_row) = stored_row else {
            return Ok(out.fail(Some(id), "row has no row_hash (unchained insert?)"));
        };
        // prev_hash on the row must equal the running chain value.
        if stored_prev.as_deref() != Some(hex::encode(prev).as_str()) {
            let why = match (out.verified, start.through_id) {
                (0, 0) => "the first row doesn't start the chain (older rows were deleted?)",
                (0, _) => {
                    "the first live row doesn't continue from the archive anchor \
                           (rows after it were deleted?)"
                }
                _ => "prev_hash does not match the preceding row (deletion or reorder?)",
            };
            return Ok(out.fail(Some(id), why));
        }
        let computed = auth::compute_audit_hash(
            key,
            &prev,
            ts.and_utc().timestamp_micros(),
            client_id.as_deref(),
            &action,
            resource.as_deref(),
            &status,
            message.as_deref(),
        );
        if hex::encode(computed) != stored_row {
            return Ok(out.fail(Some(id), "row_hash mismatch (row contents were altered?)"));
        }
        prev = computed;
        out.verified += 1;
        seen.push((id, stored_row));
    }

    let ids: Vec<i64> = seen.iter().map(|(id, _)| *id).collect();
    out.gaps = audit_integrity::id_gaps(start.through_id, &ids);
    let head_ok = out.checkpoint.as_ref().map(|cp| {
        let view = audit_integrity::ChainView::from_rows(
            start,
            seen.iter().map(|(id, h)| (*id, h.as_str())),
            cp.last_id,
        );
        audit_integrity::check_head(cp, &view)
    });
    if let Some(Err(e)) = head_ok {
        return Ok(out.fail(None, e));
    }
    Ok(out)
}

/// Verify the audit log: the hash chain of every live row from the
/// authenticated archive anchor, and the head checkpoint (see
/// [`check_audit_log`]). Reports the first problem: an altered, deleted or
/// reordered row, a forged or deleted anchor, or rows deleted from the end
/// before the last checkpoint. On success the checkpoint moves up to the
/// rows just verified. Admin only.
pub async fn verify_audit(
    state: web::Data<AppState>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    let path = audit_head_path(&state);
    let mut head = audit_integrity::lock_head(&path).await;
    let check = check_audit_log(&state, &head).await?;
    let mut body = check.json();
    match &check.failure {
        None => {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&caller.id),
                "audit.verify",
                None,
                AuditStatus::Ok,
                Some(&format!("verified {} rows", check.verified)),
            )
            .await;
            if let Err(e) =
                audit_integrity::advance_head(&state.db, &state.audit_hmac_key, &path, &mut head)
                    .await
            {
                body["head_checkpoint_error"] = e.into();
            }
        }
        Some((_, why)) => {
            log::error!("AUDIT LOG TAMPERING DETECTED by audit --verify: {why}");
            audit_integrity::persist_findings(&state.audit_hmac_key, &path, &mut head).await;
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&caller.id),
                "audit.verify",
                None,
                AuditStatus::Error,
                Some(&format!("verification failed: {why}")),
            )
            .await;
        }
    }
    Ok(HttpResponse::Ok().json(body))
}

/// Accept the latest archive anchor without proof. For an anchor written
/// before anchors carried a MAC whose archive file is lost: until it has a
/// MAC, verification fails and the head checkpoint is paused. Admin only, and
/// recorded in the audit log. Refuses an anchor whose MAC is present but wrong
/// (that's forgery, not age) and one the live log doesn't continue from.
pub async fn audit_anchor_accept(
    state: web::Data<AppState>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    let key = state.audit_hmac_key.as_slice();
    let path = audit_head_path(&state);
    let mut head = audit_integrity::lock_head(&path).await;
    let conflict =
        |why: &str| Ok(HttpResponse::Conflict().json(serde_json::json!({ "error": why })));
    let latest: Option<(i64, i64, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, archived_through_id, final_row_hash, archive_file, mac
         FROM blackbook_audit_anchors ORDER BY archived_through_id DESC, id DESC LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let Some((row_id, through, final_row_hash, archive_file, mac)) = latest else {
        return Ok(HttpResponse::NotFound()
            .json(serde_json::json!({"error": "there is no archive anchor"})));
    };
    let anchor = audit_integrity::AnchorRow {
        archived_through_id: through,
        final_row_hash,
        archive_file,
        mac,
    };
    if anchor.mac.is_some() {
        return match audit_integrity::authenticate_anchor(key, Some(&anchor)) {
            Ok(_) => Ok(HttpResponse::Ok().json(serde_json::json!({
                "accepted": false, "message": "the latest anchor is already authenticated"}))),
            Err(e) => conflict(&format!("refusing: {e}")),
        };
    }
    let Some(final_hash) = audit_integrity::hex32(anchor.final_row_hash.trim()) else {
        return conflict("refusing: the anchor's final_row_hash is not hex");
    };
    let first: Option<(i64, Option<String>)> =
        sqlx::query_as("SELECT id, prev_hash FROM blackbook_audit ORDER BY id ASC LIMIT 1")
            .fetch_optional(&state.db)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?;
    let continues = matches!(&first, Some((id, Some(prev)))
        if *id > through && audit_integrity::hex32(prev.trim()) == Some(final_hash));
    if !continues {
        return conflict(
            "refusing: the live audit log doesn't continue from this anchor, so accepting it \
             wouldn't make the log verify",
        );
    }
    let mac = audit_integrity::anchor_mac(key, through, &final_hash, &anchor.archive_file);
    audit_integrity::set_anchor_mac(&state.db, row_id, &mac)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    log::warn!(
        "audit: the archive anchor through id {through} was accepted without proof by {}",
        caller.id
    );
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "audit.anchor.accept",
        Some(&anchor.archive_file),
        AuditStatus::Ok,
        Some(&format!(
            "accepted the archive anchor through id {through} without proof from its archive"
        )),
    )
    .await;
    // Pin the row that records this, and resume checkpointing.
    let _ = audit_integrity::advance_head(&state.db, key, &path, &mut head).await;
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "accepted": true, "archived_through_id": through, "archive_file": anchor.archive_file,
    })))
}

/// At startup: write the first head checkpoint if there is none (MAC'ing any
/// anchors from before anchors carried a MAC, if their archives prove them),
/// check an existing one against the database, then move it forward
/// [`audit_integrity::CHECKPOINT_DELAY`] after rows are added, and check the
/// log every [`audit_integrity::CHECK_INTERVAL`] whether or not any were.
/// Problems are logged loudly, never fatal: the server starts anyway, and
/// `audit --verify` reports them.
pub async fn start_audit_head_checkpoint(state: &AppState) {
    let path = audit_head_path(state);
    let key = state.audit_hmac_key.clone();
    {
        let mut head = audit_integrity::lock_head(&path).await;
        if audit_integrity::read_checkpoint(&key, &path).await
            == audit_integrity::CheckpointFile::Missing
        {
            log::warn!(
                "audit: no head checkpoint at {}; writing one from the database as it stands \
                 (expected on the first start of this version, or after it was moved aside)",
                path.display()
            );
            authenticate_legacy_anchors(state).await;
        }
        if let Err(e) = audit_integrity::inspect_guard(&state.db).await {
            log::warn!("audit: {e}");
        }
        let _ = audit_integrity::advance_head(&state.db, &key, &path, &mut head).await;
        if let Some(why) = earlier_findings(head.pinned()) {
            log::error!("AUDIT LOG TAMPERING DETECTED: {why}");
        }
    }
    let db = state.db.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(audit_integrity::CHECK_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await; // completes at once; the checkpoint was just written
        let mut last_seen: Option<Option<i64>> = None;
        let mut delay = audit_integrity::CHECKPOINT_DELAY;
        loop {
            // Every interval, whether or not rows were added: a trigger that
            // deletes each new row leaves max(id) where it was.
            let inspect = tokio::select! {
                _ = tick.tick() => true,
                () = audit_integrity::row_written() => {
                    tokio::time::sleep(delay).await;
                    false
                }
            };
            let started = std::time::Instant::now();
            audit_integrity::confirm_written(&db, &key).await;
            if inspect {
                if let Err(e) = audit_integrity::inspect_guard(&db).await {
                    log::warn!("audit: {e}");
                }
            }
            let newest: Option<i64> =
                match sqlx::query_scalar("SELECT max(id) FROM blackbook_audit")
                    .fetch_one(&db)
                    .await
                {
                    Ok(n) => n,
                    Err(e) => {
                        log::warn!("audit head checkpoint: database: {e}");
                        continue;
                    }
                };
            // Only when rows were added (or removed) since the last step that
            // succeeded. A failed step (tampering found) runs, and logs, again
            // every interval until someone deals with it.
            let mut head = audit_integrity::lock_head(&path).await;
            if last_seen == Some(newest) {
                audit_integrity::persist_findings(&key, &path, &mut head).await;
                continue;
            }
            if audit_integrity::advance_head(&db, &key, &path, &mut head)
                .await
                .is_ok()
            {
                last_seen = Some(newest);
            }
            delay = audit_integrity::checkpoint_delay(started.elapsed());
        }
    });
}

/// When the server has stopped serving: check the rows it wrote last, and
/// move the head checkpoint up to them, so that nothing is left for the next
/// start to take on trust.
async fn finish_audit_head(state: &AppState) {
    let key = state.audit_hmac_key.as_slice();
    let path = audit_head_path(state);
    let last = async {
        audit_integrity::confirm_written(&state.db, key).await;
        let mut head = audit_integrity::lock_head(&path).await;
        if audit_integrity::advance_head(&state.db, key, &path, &mut head)
            .await
            .is_err()
        {
            audit_integrity::persist_findings(key, &path, &mut head).await;
        }
    };
    // Whoever stopped the server kills it if it takes too long.
    if tokio::time::timeout(std::time::Duration::from_secs(5), last)
        .await
        .is_err()
    {
        log::warn!("audit: no final head checkpoint: the database didn't answer in time");
    }
}

/// MAC the archive anchors written before anchors carried one, oldest first,
/// each only if the archive file it names proves it (see
/// `audit_integrity::legacy_anchor_matches_archive`). Runs only when the server
/// starts without a head checkpoint, which is the first start of this version:
/// an anchor without a MAC that appears later is refused, never adopted. The
/// first anchor that can't be proven stops it, and verification then fails
/// closed on it.
async fn authenticate_legacy_anchors(state: &AppState) {
    use audit_integrity::{AnchorRow, ChainStart};
    let rows: Vec<(i64, i64, String, String, Option<String>)> = match sqlx::query_as(
        "SELECT id, archived_through_id, final_row_hash, archive_file, mac
         FROM blackbook_audit_anchors ORDER BY archived_through_id ASC, id ASC",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            log::error!("audit: can't read the archive anchors: {e}");
            return;
        }
    };
    if rows.iter().all(|r| r.4.is_some()) {
        return;
    }
    let key = state.audit_hmac_key.as_slice();
    let enc_key = {
        let keys = state.keys.read().await;
        audit_archive_enc_key(&keys)
    };
    let enc_key = match enc_key {
        Ok(k) => k,
        Err(e) => {
            log::error!("audit: can't derive the archive key: {e}");
            return;
        }
    };
    let archives = state.data_dir.join("audit-archives");
    let mut prev = ChainStart::GENESIS;
    for (row_id, through, final_row_hash, archive_file, mac) in rows {
        let anchor = AnchorRow {
            archived_through_id: through,
            final_row_hash,
            archive_file,
            mac,
        };
        let stop = |why: String| {
            log::error!(
                "audit: can't authenticate the archive anchor through id {through}: {why}. \
                 `bbk audit --verify` fails until this is resolved; later anchors are left \
                 as they are."
            )
        };
        if anchor.mac.is_some() {
            match audit_integrity::authenticate_anchor(key, Some(&anchor)) {
                Ok(s) => {
                    prev = s;
                    continue;
                }
                Err(e) => return stop(e),
            }
        }
        let proof = async {
            if !safe_archive_name(&anchor.archive_file) {
                return Err(format!(
                    "its archive file name {:?} isn't a plain *.bbka name",
                    anchor.archive_file
                ));
            }
            let path = archives.join(&anchor.archive_file);
            let blob = tokio::fs::read(&path).await.map_err(|e| {
                format!(
                    "its archive {} can't be read ({e}); put it back, move the head \
                     checkpoint aside and restart the server",
                    path.display()
                )
            })?;
            let archive =
                audit_archive::open_archive(&enc_key, &blob).map_err(|e| e.to_string())?;
            let v = audit_archive::verify_archive(key, &archive);
            audit_integrity::legacy_anchor_matches_archive(&anchor, &archive, v.ok, prev)
        }
        .await;
        if let Err(e) = proof {
            return stop(e);
        }
        let Some(final_hash) = audit_integrity::hex32(anchor.final_row_hash.trim()) else {
            return stop("its final_row_hash isn't hex".into());
        };
        let mac = audit_integrity::anchor_mac(key, through, &final_hash, &anchor.archive_file);
        if let Err(e) = audit_integrity::set_anchor_mac(&state.db, row_id, &mac).await {
            return stop(format!("database: {e}"));
        }
        log::info!(
            "audit: authenticated the archive anchor through id {through} from its archive {}",
            anchor.archive_file
        );
        audit(
            &state.db,
            &state.audit_hmac_key,
            &state.metadata_enc_key,
            None,
            "audit.anchor",
            Some(&anchor.archive_file),
            AuditStatus::Ok,
            Some(&format!(
                "MAC'd the archive anchor through id {through}, written before anchors \
                 carried a MAC, after its archive proved it"
            )),
        )
        .await;
        prev = ChainStart {
            through_id: through,
            prev_hash: final_hash,
        };
    }
}

// ---------------------------------------------------------------------------
// Audit-log archival (compress + encrypt + chain-verify old rows off the DB)
// ---------------------------------------------------------------------------

/// Dedicated AES key for encrypting archive files — domain-separated from the
/// metadata key and the audit MAC key.
fn audit_archive_enc_key(keys: &BlackbookKey) -> std::result::Result<Vec<u8>, String> {
    keys.index
        .handle_with_info(b"audit-archive-enc/v1")
        .map_err(|e| e.to_string())
}

/// Best-effort timestamp parse for the `before` cutoff.
fn parse_audit_ts(s: &str) -> Option<chrono::NaiveDateTime> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(dt.naive_utc());
    }
    for fmt in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"] {
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(s, fmt) {
            return Some(dt);
        }
        if fmt == "%Y-%m-%d" {
            if let Ok(d) = chrono::NaiveDate::parse_from_str(s, fmt) {
                return d.and_hms_opt(0, 0, 0);
            }
        }
    }
    None
}

/// Reject path traversal: an archive name must be a bare `*.bbka` filename.
fn safe_archive_name(name: &str) -> bool {
    !name.is_empty()
        && name.ends_with(".bbka")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
}

#[derive(Debug, Deserialize)]
pub struct ArchiveQuery {
    /// Archive rows older than this timestamp (RFC3339 / `YYYY-MM-DD[ HH:MM:SS]`).
    pub before: Option<String>,
    /// Keep the most recent N rows un-archived (mutually exclusive with `before`).
    pub keep_last: Option<i64>,
    /// Delete the archived rows from the DB and record a chain anchor.
    #[serde(default)]
    pub prune: bool,
}

/// Export the oldest contiguous run of audit rows to a compressed, encrypted,
/// chain-verifiable archive on the data volume; optionally prune them. Admin.
/// At least one row is always kept live so the running chain head stays a real
/// row.
///
/// It refuses unless the anchor it continues from is authenticated and the
/// database still holds the checkpointed head row, and it holds the head
/// checkpoint throughout, so a prune can't archive past rows deleted behind
/// the checkpoint and launder their deletion. The prune's DELETE and its new,
/// MAC'd anchor commit in one transaction.
pub async fn audit_archive_create(
    state: web::Data<AppState>,
    q: web::Query<ArchiveQuery>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    let key = state.audit_hmac_key.as_slice();
    let head_path = audit_head_path(&state);
    let mut head = audit_integrity::lock_head(&head_path).await;
    let refuse = |why: String| {
        log::error!("audit archive refused: {why}");
        HttpResponse::Conflict()
            .json(serde_json::json!({"error": format!("refusing to archive: {why}")}))
    };
    audit_integrity::confirm_written(&state.db, key).await;
    if let Err(e) = audit_integrity::inspect_guard(&state.db).await {
        return Ok(refuse(e));
    }
    let findings = audit_integrity::findings();
    if !findings.is_empty() {
        audit_integrity::persist_findings(key, &head_path, &mut head).await;
        return Ok(refuse(findings.join("; ")));
    }
    let file = audit_integrity::read_checkpoint(key, &head_path).await;
    let checkpoint = match audit_integrity::reference_checkpoint(head.pinned(), &file) {
        Ok(c) => c,
        Err(e) => return Ok(refuse(e)),
    };
    if let Some(why) = earlier_findings(checkpoint.as_ref()) {
        return Ok(refuse(why));
    }
    let (anchor, rows) = audit_snapshot(&state.db)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let start = match audit_integrity::authenticate_anchor(key, anchor.as_ref()) {
        Ok(s) => s,
        Err(e) => return Ok(refuse(e)),
    };
    if let Some(first) = rows.first() {
        if first.0 <= start.through_id {
            return Ok(refuse(format!(
                "row id {} is at or before the archive anchor's last archived id {}",
                first.0, start.through_id
            )));
        }
    }
    if let Some(cp) = &checkpoint {
        let view = audit_integrity::ChainView::from_rows(
            start,
            rows.iter().map(|r| (r.0, r.8.as_deref().unwrap_or(""))),
            cp.last_id,
        );
        if let Err(e) = audit_integrity::check_head(cp, &view) {
            return Ok(refuse(e));
        }
    }
    let (anchor_id, genesis_prev) = (start.through_id, start.prev_hash);
    let total = rows.len();
    if total <= 1 {
        return Ok(HttpResponse::Ok().json(serde_json::json!({
            "archived": 0, "message": "fewer than 2 live rows — nothing to archive"})));
    }

    // How many of the oldest rows to archive. Always keep >= 1 row live.
    let mut cutoff = if let Some(keep) = q.keep_last {
        total.saturating_sub(keep.max(0) as usize)
    } else if let Some(before) = &q.before {
        match parse_audit_ts(before) {
            Some(b) => rows.iter().take_while(|r| r.1 < b).count(),
            None => {
                return Ok(HttpResponse::BadRequest()
                    .json(serde_json::json!({"error":"unparseable 'before' timestamp"})))
            }
        }
    } else {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error":"specify 'keep_last' (keep N most recent) or 'before' (timestamp)"})));
    };
    cutoff = cutoff.min(total - 1); // never archive the very last live row
    if cutoff == 0 {
        return Ok(HttpResponse::Ok()
            .json(serde_json::json!({"archived":0,"message":"nothing matched the cutoff"})));
    }

    let mut arows = Vec::with_capacity(cutoff);
    for (id, ts, client_id, action, resource_enc, status, message_enc, prev_hash, row_hash) in
        rows.iter().take(cutoff)
    {
        let dec = |b: &Option<Vec<u8>>| -> std::result::Result<Option<String>, actix_web::Error> {
            match b {
                Some(x) => Ok(Some(
                    dec_str(&state.metadata_enc_key, x)
                        .map_err(actix_web::error::ErrorInternalServerError)?,
                )),
                None => Ok(None),
            }
        };
        arows.push(audit_archive::ArchivedRow {
            id: *id,
            ts_micros: ts.and_utc().timestamp_micros(),
            client_id: client_id.clone(),
            action: action.clone(),
            status: status.clone(),
            resource: dec(resource_enc)?,
            message: dec(message_enc)?,
            prev_hash: prev_hash.clone().unwrap_or_default(),
            row_hash: row_hash.clone().unwrap_or_default(),
        });
    }
    let first_id = arows.first().unwrap().id;
    let last_id = arows.last().unwrap().id;
    let final_row_hash = arows.last().unwrap().row_hash.clone();
    let archive = audit_archive::AuditArchive {
        v: audit_archive::ARCHIVE_VERSION,
        created_at: chrono::Utc::now().to_rfc3339(),
        count: arows.len(),
        first_id,
        last_id,
        genesis_prev: hex::encode(genesis_prev),
        final_row_hash: final_row_hash.clone(),
        rows: arows,
    };
    // Refuse to archive if the live chain over this range doesn't verify.
    let v = audit_archive::verify_archive(&state.audit_hmac_key, &archive);
    if !v.ok {
        return Ok(HttpResponse::Conflict().json(serde_json::json!({
            "error":"the live audit chain does not verify over the selected range; refusing to archive",
            "detail": v})));
    }
    let enc_key = {
        let keys = state.keys.read().await;
        audit_archive_enc_key(&keys)
    }
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let blob = audit_archive::build_archive(&enc_key, &archive)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    let size_bytes = blob.len();

    let dir = state.data_dir.join("audit-archives");
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let fname = format!(
        "audit-{first_id:010}-{last_id:010}-{}.bbka",
        chrono::Utc::now().format("%Y%m%dT%H%M%SZ")
    );
    // On disk (fsync'd) before any row is deleted: after a prune the archive
    // is the only copy of these rows.
    let target = dir.join(&fname);
    tokio::task::spawn_blocking(move || audit_integrity::write_private_atomic(&target, &blob))
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?
        .map_err(actix_web::error::ErrorInternalServerError)?;

    let mut pruned = 0u64;
    if q.prune {
        let final_hash = audit_integrity::hex32(&final_row_hash)
            .ok_or_else(|| actix_web::error::ErrorInternalServerError("row_hash is not hex"))?;
        let mac = audit_integrity::anchor_mac(key, last_id, &final_hash, &fname);
        match prune_audit_rows(
            &state.db,
            anchor_id,
            last_id,
            archive.count,
            &final_row_hash,
            &fname,
            &mac,
        )
        .await
        {
            Ok(n) => pruned = n,
            Err(e) => {
                log::error!("audit prune failed; nothing was deleted: {e}");
                return Ok(HttpResponse::Conflict().json(serde_json::json!({
                    "error": format!("archived to {fname}, but the prune failed and nothing was deleted: {e}"),
                    "file": fname,
                })));
            }
        }
    }
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "audit.archive",
        Some(&fname),
        AuditStatus::Ok,
        Some(&format!(
            "archived {} rows (id {first_id}..{last_id}); pruned {pruned}",
            archive.count
        )),
    )
    .await;
    // A prune moved the start of the chain: record that in the checkpoint now.
    let _ = audit_integrity::advance_head(&state.db, key, &head_path, &mut head).await;
    drop(head);
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "archived": archive.count, "first_id": first_id, "last_id": last_id,
        "file": fname, "pruned": pruned, "size_bytes": size_bytes,
    })))
}

/// Delete the archived rows `(anchor_id, last_id]` and record their MAC'd
/// anchor, in one transaction: both happen, or neither.
async fn prune_audit_rows(
    db: &PgPool,
    anchor_id: i64,
    last_id: i64,
    expected: usize,
    final_row_hash: &str,
    archive_file: &str,
    mac: &str,
) -> std::result::Result<u64, String> {
    let e = |e: sqlx::Error| format!("database: {e}");
    if !audit_integrity::app_owns_tables(db).await.map_err(e)? {
        // This role may not delete; the owner's function does, with the same
        // checks as below (scripts/02-blackbook-audit-owner.sh).
        let deleted: i64 =
            sqlx::query_scalar("SELECT blackbook_audit_prune($1, $2, $3, $4, $5, $6)")
                .bind(anchor_id)
                .bind(last_id)
                .bind(i64::try_from(expected).map_err(|e| e.to_string())?)
                .bind(final_row_hash)
                .bind(archive_file)
                .bind(mac)
                .fetch_one(db)
                .await
                .map_err(e)?;
        return Ok(deleted.unsigned_abs());
    }
    let mut tx = db.begin().await.map_err(e)?;
    // One prune at a time, across every server on this database.
    sqlx::query("SELECT pg_advisory_xact_lock(7919003)")
        .execute(&mut *tx)
        .await
        .map_err(e)?;
    let latest = audit_integrity::latest_anchor(&mut tx)
        .await
        .map_err(e)?
        .map_or(0, |a| a.archived_through_id);
    if latest != anchor_id {
        return Err(format!(
            "another prune moved the archive anchor to id {latest} meanwhile"
        ));
    }
    // Lets the guard trigger through, for this transaction only.
    sqlx::query("SELECT set_config($1, 'on', true)")
        .bind(audit_integrity::MAINTENANCE_SETTING)
        .execute(&mut *tx)
        .await
        .map_err(e)?;
    let deleted = sqlx::query("DELETE FROM blackbook_audit WHERE id > $1 AND id <= $2")
        .bind(anchor_id)
        .bind(last_id)
        .execute(&mut *tx)
        .await
        .map_err(e)?
        .rows_affected();
    if deleted != expected as u64 {
        // Dropping the transaction rolls the DELETE back.
        return Err(format!(
            "expected to delete {expected} archived row(s) but found {deleted}: \
             the log changed during the prune"
        ));
    }
    sqlx::query(
        "INSERT INTO blackbook_audit_anchors (archived_through_id, final_row_hash, archive_file, mac)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(last_id)
    .bind(final_row_hash)
    .bind(archive_file)
    .bind(mac)
    .execute(&mut *tx)
    .await
    .map_err(e)?;
    tx.commit().await.map_err(e)?;
    Ok(deleted)
}

#[derive(Debug, Deserialize)]
pub struct VerifyArchiveQuery {
    pub file: String,
}

/// Decrypt + decompress a named archive and recompute its hash chain end to
/// end with the master MAC key. Admin.
pub async fn audit_archive_verify(
    state: web::Data<AppState>,
    q: web::Query<VerifyArchiveQuery>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    if !safe_archive_name(&q.file) {
        return Ok(
            HttpResponse::BadRequest().json(serde_json::json!({"error":"invalid archive name"}))
        );
    }
    let path = state.data_dir.join("audit-archives").join(&q.file);
    let blob = match tokio::fs::read(&path).await {
        Ok(b) => b,
        Err(_) => {
            return Ok(HttpResponse::NotFound().json(serde_json::json!({"error":"no such archive"})))
        }
    };
    let enc_key = {
        let keys = state.keys.read().await;
        audit_archive_enc_key(&keys)
    }
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let archive = match audit_archive::open_archive(&enc_key, &blob) {
        Ok(a) => a,
        Err(e) => {
            return Ok(
                HttpResponse::Ok().json(serde_json::json!({"ok":false,"reason":e.to_string()}))
            )
        }
    };
    let v = audit_archive::verify_archive(&state.audit_hmac_key, &archive);
    Ok(HttpResponse::Ok().json(v))
}

/// List archive files on the data volume. Admin.
pub async fn audit_archive_list(
    state: web::Data<AppState>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = require_admin(&caller) {
        return Ok(resp);
    }
    let dir = state.data_dir.join("audit-archives");
    let mut files: Vec<serde_json::Value> = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.ends_with(".bbka") {
                continue;
            }
            let size = entry.metadata().await.map(|m| m.len()).unwrap_or(0);
            files.push(serde_json::json!({"file": name, "size_bytes": size}));
        }
    }
    files.sort_by(|a, b| a["file"].as_str().cmp(&b["file"].as_str()));
    Ok(HttpResponse::Ok().json(serde_json::json!({"archives": files, "count": files.len()})))
}

// ---------------------------------------------------------------------------
// TLS / mTLS bootstrap
// ---------------------------------------------------------------------------

/// The key exchange groups the API server accepts: the hybrid post-quantum
/// X25519MLKEM768 (ML-KEM-768 with X25519) and nothing else, the one group
/// `bbk` offers. A client that can't do it (OpenSSL older than 3.5, an older
/// curl) fails the handshake. It doesn't settle for a classical exchange whose
/// recorded traffic a quantum computer could later decrypt.
pub const TLS_GROUPS: &str = "X25519MLKEM768";

/// Build the OpenSSL acceptor for the API server.
///
/// - Pins to TLS 1.3 (no SSLv3/TLS1.0/1.1/1.2 fallback).
/// - Key exchange: [`TLS_GROUPS`], post-quantum only.
/// - Takes the server cert, its private key and the CA cert from memory, as
///   persistence loaded and checked them (the key rests sealed under the
///   master key), so no file can be swapped between that check and this use.
/// - Trusts only our internal CA for client cert verification.
/// - Accepts client certs (`SslVerifyMode::PEER`) but does NOT require them
///   at the TLS layer — the app layer decides between cert-or-token paths.
fn build_ssl_acceptor(
    cert_pem: &str,
    key_pem: &[u8],
    ca_pem: &str,
) -> std::io::Result<openssl::ssl::SslAcceptorBuilder> {
    use openssl::ssl::{SslAcceptor, SslMethod, SslOptions, SslVerifyMode, SslVersion};

    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    acceptor.set_options(SslOptions::NO_COMPRESSION | SslOptions::NO_RENEGOTIATION);
    acceptor
        .set_groups_list(TLS_GROUPS)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;

    let cert = openssl::x509::X509::from_pem(cert_pem.as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    acceptor
        .set_certificate(&cert)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    let key = openssl::pkey::PKey::private_key_from_pem(key_pem)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    acceptor
        .set_private_key(&key)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    acceptor
        .check_private_key()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;

    let ca = openssl::x509::X509::from_pem(ca_pem.as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    acceptor
        .cert_store_mut()
        .add_cert(ca)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    // PEER alone = request and validate cert if presented; no failure if absent.
    // The app layer then decides whether to accept token-only requests.
    acceptor.set_verify(SslVerifyMode::PEER);
    // actix-web's `bind_openssl` wants the builder, not the built acceptor.
    Ok(acceptor)
}

// ---------------------------------------------------------------------------
// Tunnels — relay opaque E2E frames between two mTLS-authenticated clients.
// The server pairs them and vouches each peer's name + cert fingerprint; it
// never sees the ephemeral keys, so it cannot read or forge the channel.
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct OfferTunnelRequest {
    /// Client name the offerer wants to reach.
    pub target: String,
}

/// Look up a client's current cert fingerprint by name (the value the relay
/// vouches to the peer). Returns None if no active client by that name.
async fn client_fingerprint(state: &AppState, name: &str) -> Option<String> {
    let name_id = client_name_id_hex(&state.name_index_key, name);
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT cert_fingerprint FROM blackbook_clients WHERE name_id = $1 AND revoked_at IS NULL",
    )
    .bind(&name_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    row.map(|(fp,)| fp)
}

/// Offer a tunnel to another client. Returns a tunnel id the offerer then opens
/// a WebSocket on; the target joins the same id.
pub async fn offer_tunnel(
    state: web::Data<AppState>,
    req: web::Json<OfferTunnelRequest>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    if req.target.trim().is_empty() {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "target is required",
        ));
    }
    if req.target == client.name {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "cannot tunnel to yourself",
        ));
    }
    // The target must exist (so the offerer gets a clear error, and so we don't
    // mint dangling offers). Its fingerprint is resolved at attach time.
    if client_fingerprint(&state, &req.target).await.is_none() {
        return Ok(err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("no active client named '{}'", req.target),
        ));
    }
    let my_fp = match client_fingerprint(&state, &client.name).await {
        Some(fp) => fp,
        None => {
            return Ok(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "own fingerprint not found",
            ))
        }
    };
    let id = state.tunnels.offer(&client.name, &my_fp, &req.target).await;
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "tunnel.offer",
        Some(&req.target),
        AuditStatus::Ok,
        Some(&format!("tunnel {id}")),
    )
    .await;
    Ok(HttpResponse::Created().json(serde_json::json!({ "tunnel_id": id, "target": req.target })))
}

/// List tunnels this client offered or is the target of.
pub async fn list_tunnels(
    state: web::Data<AppState>,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    let items = state.tunnels.list_for(&client.name).await;
    Ok(HttpResponse::Ok().json(serde_json::json!({ "tunnels": items, "count": items.len() })))
}

/// WebSocket endpoint: both peers connect here with the tunnel id. The server
/// pairs them, vouches each to the other, then relays opaque binary frames.
pub async fn tunnel_ws(
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: actix_web::HttpRequest,
    body: web::Payload,
    client: AuthenticatedClient,
) -> Result<HttpResponse> {
    let tunnel_id = path.into_inner();
    use crate::tunnel_relay::{RelayMsg, Vouch};
    use futures_util::StreamExt as _;

    // Identify this caller's role within the tunnel, and the peer's name, and
    // reject anyone who isn't one of the two authorized parties.
    let role = state
        .tunnels
        .with_lock(|map| {
            map.get(&tunnel_id).map(|t| {
                if t.offerer_name == client.name {
                    // offerer/initiator
                    Some((true, t.target_name.clone()))
                } else if t.target_name == client.name {
                    // target/answerer
                    Some((false, t.offerer_name.clone()))
                } else {
                    None
                }
            })
        })
        .await;
    let (is_initiator, peer_name) = match role {
        Some(Some(r)) => r,
        Some(None) => {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "tunnel.attach",
                None,
                AuditStatus::Denied,
                Some(&format!("not a party to tunnel {tunnel_id}")),
            )
            .await;
            return Ok(err(
                StatusCode::FORBIDDEN,
                "forbidden",
                "not a party to this tunnel",
            ));
        }
        None => return Ok(err(StatusCode::NOT_FOUND, "not_found", "no such tunnel")),
    };

    // An answerer must declare that it enforces `--from` and `--allow`. Older
    // `bbk tunnel accept` takes any offer and dials whatever the peer sends,
    // so the relay won't connect one. The offerer needs no marker: its side
    // never dials for the peer.
    if !is_initiator {
        let marker = req
            .headers()
            .get(crate::tunnel_relay::ACCEPTOR_HEADER)
            .and_then(|v| v.to_str().ok());
        if !crate::tunnel_relay::acceptor_declares_policy(marker) {
            audit(
                &state.db,
                &state.audit_hmac_key,
                &state.metadata_enc_key,
                Some(&client.id),
                "tunnel.attach",
                Some(&peer_name),
                AuditStatus::Denied,
                Some(&format!("outdated acceptor, tunnel {tunnel_id}")),
            )
            .await;
            return Ok(err(
                StatusCode::UPGRADE_REQUIRED,
                "client_outdated",
                "update bbk to accept tunnels; this version would dial anything the peer \
                 asks. Then run: bbk tunnel accept --from PEER --allow HOST:PORT",
            ));
        }
    }

    // The vouch carries this client's current certificate fingerprint. A
    // client revoked since its request authenticated has none: refuse it
    // rather than vouch an empty fingerprint.
    let Some(my_fp) = client_fingerprint(&state, &client.name).await else {
        return Ok(err(
            StatusCode::FORBIDDEN,
            "forbidden",
            "no active certificate for this client",
        ));
    };

    let (resp, ws_session, mut msg_stream) = actix_ws::handle(&req, body)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    // Channel the *peer's* WS task uses to push frames toward us.
    let (my_tx, mut my_rx) = mpsc::unbounded_channel::<RelayMsg>();

    // Register our side and, if the peer is already attached, capture both
    // vouches + the peer's sender so we can wire the pair.
    let my_name = client.name.clone();
    let tunnels = state.tunnels.clone();
    let tid = tunnel_id.clone();

    struct Wiring {
        peer_tx: Option<mpsc::UnboundedSender<RelayMsg>>,
        my_vouch: Option<Vouch>,
        peer_vouch_and_tx: Option<(Vouch, mpsc::UnboundedSender<RelayMsg>)>,
    }
    let wiring = tunnels
        .with_lock(|map| {
            // Gone since the role check: the peer left, or a party was revoked.
            let Some(t) = map.get_mut(&tid) else {
                return Err((StatusCode::NOT_FOUND, "not_found", "no such tunnel"));
            };
            // One connection per side. A second attach would take over the
            // first one's frames and re-run the introduction mid-session.
            let taken = if is_initiator {
                t.to_offerer.is_some()
            } else {
                t.to_answerer.is_some()
            };
            if taken {
                return Err((
                    StatusCode::CONFLICT,
                    "conflict",
                    "already attached to this tunnel",
                ));
            }
            if is_initiator {
                t.offerer_name = my_name.clone();
                t.offerer_fp = my_fp.clone();
                t.to_offerer = Some(my_tx.clone());
            } else {
                t.answerer_name = Some(my_name.clone());
                t.answerer_fp = Some(my_fp.clone());
                t.to_answerer = Some(my_tx.clone());
            }
            // If both sides are now present, produce both vouches.
            if t.to_offerer.is_some() && t.to_answerer.is_some() {
                let off_v = Vouch {
                    you_are_initiator: true,
                    tunnel_id: tid.clone(),
                    peer_name: t.answerer_name.clone().unwrap_or_default(),
                    peer_fingerprint: t.answerer_fp.clone().unwrap_or_default(),
                };
                let ans_v = Vouch {
                    you_are_initiator: false,
                    tunnel_id: tid.clone(),
                    peer_name: t.offerer_name.clone(),
                    peer_fingerprint: t.offerer_fp.clone(),
                };
                // "my" vouch describes the peer to me; "peer" vouch goes to them.
                let (my_vouch, peer_vouch, peer_tx) = if is_initiator {
                    (off_v, ans_v, t.to_answerer.clone().unwrap())
                } else {
                    (ans_v, off_v, t.to_offerer.clone().unwrap())
                };
                Ok(Wiring {
                    peer_tx: Some(peer_tx.clone()),
                    my_vouch: Some(my_vouch),
                    peer_vouch_and_tx: Some((peer_vouch, peer_tx)),
                })
            } else {
                Ok(Wiring {
                    peer_tx: None,
                    my_vouch: None,
                    peer_vouch_and_tx: None,
                })
            }
        })
        .await;
    let wiring = match wiring {
        Ok(w) => w,
        // Not upgraded: dropping the session and stream answers plain HTTP.
        Err((code, kind, message)) => return Ok(err(code, kind, message)),
    };

    // If we completed the pair, deliver both vouches now (mine into my own
    // queue, the peer's into theirs). If we're first, the second arrival does it.
    let peer_tx_for_frames = wiring.peer_tx.clone();
    if let Some(v) = wiring.my_vouch {
        let _ = my_tx.send(RelayMsg::Vouch(v));
    }
    if let Some((v, ptx)) = wiring.peer_vouch_and_tx {
        let _ = ptx.send(RelayMsg::Vouch(v));
    }
    audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "tunnel.attach",
        Some(&peer_name),
        AuditStatus::Ok,
        Some(&format!("tunnel {tunnel_id}")),
    )
    .await;

    // Outbound pump: RelayMsg → this WebSocket.
    let mut out = ws_session.clone();
    actix_web::rt::spawn(async move {
        while let Some(msg) = my_rx.recv().await {
            match msg {
                RelayMsg::Vouch(v) => {
                    let json = serde_json::to_string(&v).unwrap_or_default();
                    if out.text(json).await.is_err() {
                        break;
                    }
                }
                RelayMsg::Frame(bytes) => {
                    if out.binary(bytes).await.is_err() {
                        break;
                    }
                }
                RelayMsg::PeerGone => {
                    let _ = out.close(None).await;
                    break;
                }
            }
        }
    });

    // Inbound pump: this WebSocket → peer's queue. Resolve the peer sender
    // lazily (the peer may attach after us) by re-reading the hub on first frame.
    let tunnels2 = state.tunnels.clone();
    let tid2 = tunnel_id.clone();
    let state2 = state.clone();
    let my_id = client.id.clone();
    actix_web::rt::spawn(async move {
        let mut peer_tx = peer_tx_for_frames;
        while let Some(Ok(msg)) = msg_stream.next().await {
            match msg {
                actix_ws::Message::Binary(b) => {
                    if peer_tx.is_none() {
                        let lookup = tunnels2
                            .with_lock(|map| {
                                map.get(&tid2).map(|t| {
                                    if is_initiator {
                                        t.to_answerer.clone()
                                    } else {
                                        t.to_offerer.clone()
                                    }
                                })
                            })
                            .await;
                        // Gone from the hub (the peer left, or a party was
                        // revoked or rotated): stop relaying.
                        let Some(tx) = lookup else { break };
                        peer_tx = tx;
                    }
                    if let Some(tx) = &peer_tx {
                        if tx.send(RelayMsg::Frame(b.to_vec())).is_err() {
                            break;
                        }
                    }
                }
                actix_ws::Message::Ping(p) => {
                    let _ = ws_session.clone().pong(&p).await;
                }
                actix_ws::Message::Close(_) => break,
                _ => {}
            }
        }
        // Teardown: tell the peer and drop the tunnel.
        let peer = tunnels2
            .with_lock(|map| {
                let peer = map.get(&tid2).and_then(|t| {
                    if is_initiator {
                        t.to_answerer.clone()
                    } else {
                        t.to_offerer.clone()
                    }
                });
                map.remove(&tid2);
                peer
            })
            .await;
        if let Some(tx) = peer {
            let _ = tx.send(RelayMsg::PeerGone);
        }
        audit(
            &state2.db,
            &state2.audit_hmac_key,
            &state2.metadata_enc_key,
            Some(&my_id),
            "tunnel.close",
            Some(&peer_name),
            AuditStatus::Ok,
            Some(&format!("tunnel {tid2}")),
        )
        .await;
    });

    Ok(resp)
}

/// Rate-limit key for a request: the mTLS client-cert CN if present (every
/// request is mTLS-authenticated), else the peer IP.
fn net_client_key(req: &actix_web::dev::ServiceRequest) -> String {
    if let Some(p) = req.conn_data::<crate::auth::PeerCertInfo>() {
        if !p.common_name.is_empty() {
            return format!("cn:{}", p.common_name);
        }
    }
    let ci = req.connection_info();
    let ip = ci.realip_remote_addr().unwrap_or("?").to_string();
    format!("ip:{ip}")
}

/// What the request log prints, in place of the path, for a request that
/// matched no route.
const UNMATCHED_ROUTE: &str = "<unmatched>";

/// The request log's label for a request: its method and the route *pattern*
/// it matched (`PUT /api/v1/files/{name}`). Never the concrete path or the
/// query, which carry item, key, client and domain names. A method outside
/// the standard set prints as `OTHER`, so a client can't write its own text
/// into the log.
fn request_log_label(method: &actix_web::http::Method, pattern: Option<&str>) -> String {
    use actix_web::http::Method;
    let method = [
        Method::GET,
        Method::HEAD,
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        Method::OPTIONS,
        Method::CONNECT,
        Method::TRACE,
    ]
    .iter()
    .find(|m| *m == method)
    .map_or("OTHER", |m| m.as_str());
    format!("{method} {}", pattern.unwrap_or(UNMATCHED_ROUTE))
}

/// The request-log middleware: method and route pattern, status, and time
/// taken, e.g. `PUT /api/v1/files/{name} 200 3.141593ms`. No path, query,
/// header, peer address or body. `match_pattern` looks the path up in the
/// route table itself, so it holds here, before the router runs.
fn request_logger() -> middleware::Logger {
    middleware::Logger::new("%{route}xi %s %Dms").custom_request_replace("route", |req| {
        request_log_label(req.method(), req.match_pattern().as_deref())
    })
}

#[cfg(test)]
mod request_log_tests {
    use super::*;
    use actix_web::http::Method;
    use actix_web::test as atest;

    #[test]
    fn label_is_method_and_pattern() {
        assert_eq!(
            request_log_label(&Method::PUT, Some("/api/v1/files/{name}")),
            "PUT /api/v1/files/{name}"
        );
        assert_eq!(
            request_log_label(
                &Method::DELETE,
                Some("/api/v1/domains/{name}/members/{client}")
            ),
            "DELETE /api/v1/domains/{name}/members/{client}"
        );
        assert_eq!(request_log_label(&Method::GET, None), "GET <unmatched>");
        let custom = Method::from_bytes(b"SECRET-NAME").unwrap();
        assert_eq!(request_log_label(&custom, None), "OTHER <unmatched>");
    }

    /// The label as the logger computes it: from an App-level middleware,
    /// before routing, the way `Logger` calls `custom_request_replace`.
    async fn labels(requests: Vec<atest::TestRequest>) -> Vec<String> {
        use actix_web::dev::Service as _;
        use futures_util::future::FutureExt as _;
        let app = atest::init_service(
            App::new()
                .wrap_fn(|req, srv| {
                    let label = request_log_label(req.method(), req.match_pattern().as_deref());
                    srv.call(req).map(move |res| {
                        res.map(|mut r| {
                            r.headers_mut().insert(
                                actix_web::http::header::HeaderName::from_static("x-label"),
                                actix_web::http::header::HeaderValue::from_str(&label).unwrap(),
                            );
                            r
                        })
                    })
                })
                .route("/api/v1/files/{name}", web::put().to(HttpResponse::Ok))
                .route(
                    "/api/v1/files/{name}/rotate",
                    web::post().to(HttpResponse::Ok),
                )
                .route(
                    "/api/v1/domains/{name}/members/{client}",
                    web::delete().to(HttpResponse::Ok),
                ),
        )
        .await;
        let mut out = Vec::new();
        for r in requests {
            let res = atest::call_service(&app, r.to_request()).await;
            out.push(
                res.headers()
                    .get("x-label")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string(),
            );
        }
        out
    }

    #[actix_web::test]
    async fn label_never_carries_the_path_or_query() {
        let got = labels(vec![
            atest::TestRequest::put()
                .uri("/api/v1/files/payroll.xlsx?domain=finance&key_component=S2V5SGFsZg%3D%3D"),
            atest::TestRequest::post().uri("/api/v1/files/payroll.xlsx/rotate?domain=finance"),
            atest::TestRequest::delete().uri("/api/v1/domains/finance/members/alice"),
            atest::TestRequest::get().uri("/api/v1/files/payroll.xlsx/extra?domain=finance"),
            atest::TestRequest::get().uri("/finance/payroll.xlsx"),
        ])
        .await;
        assert_eq!(
            got,
            vec![
                "PUT /api/v1/files/{name}",
                "POST /api/v1/files/{name}/rotate",
                "DELETE /api/v1/domains/{name}/members/{client}",
                "GET <unmatched>",
                "GET <unmatched>",
            ]
        );
        for label in &got {
            for leak in ["payroll", "finance", "alice", "S2V5", "key_component", "?"] {
                assert!(!label.contains(leak), "{label} carries {leak}");
            }
        }
    }

    /// Collects what actix-web's request logger writes.
    struct Capture(std::sync::Mutex<Vec<String>>);
    impl log::Log for Capture {
        fn enabled(&self, m: &log::Metadata) -> bool {
            m.target() == "actix_web::middleware::logger"
        }
        fn log(&self, r: &log::Record) {
            if self.enabled(r.metadata()) {
                self.0.lock().unwrap().push(r.args().to_string());
            }
        }
        fn flush(&self) {}
    }
    static CAPTURE: Capture = Capture(std::sync::Mutex::new(Vec::new()));

    #[actix_web::test]
    async fn request_log_line_is_label_status_and_time() {
        log::set_logger(&CAPTURE).expect("only this test installs a global logger");
        log::set_max_level(log::LevelFilter::Info);
        let app = atest::init_service(
            App::new()
                .wrap(request_logger())
                .route("/api/v1/files/{name}", web::put().to(HttpResponse::Ok)),
        )
        .await;
        let req = atest::TestRequest::put()
            .uri("/api/v1/files/payroll-zq7.xlsx?domain=finance-zq7&key_component=S2V5SGFsZg%3D%3D")
            .insert_header((KEY_COMPONENT_HEADER, "S2V5SGFsZg=="))
            .insert_header(("authorization", "Bearer bbk_token-zq7"))
            .to_request();
        let res = atest::call_service(&app, req).await;
        // The line is written once the body has gone out.
        let _ = atest::read_body(res).await;
        let lines = CAPTURE.0.lock().unwrap().clone();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let (label, rest) = lines[0]
            .split_once(" 200 ")
            .unwrap_or_else(|| panic!("unexpected line: {}", lines[0]));
        assert_eq!(label, "PUT /api/v1/files/{name}");
        let ms = rest.strip_suffix("ms").expect("time in ms");
        assert!(ms.parse::<f64>().is_ok(), "{rest}");
        for leak in ["zq7", "S2V5", "key_component", "Bearer"] {
            assert!(!lines[0].contains(leak), "{} carries {leak}", lines[0]);
        }
    }
}

pub async fn run_server(
    state: AppState,
    bind_addr: &str,
    cert_pem: &str,
    key_pem: zeroize::Zeroizing<Vec<u8>>,
    ca_pem: &str,
) -> std::io::Result<()> {
    log::info!("Starting Blackbook HTTPS server on {bind_addr}");
    let acceptor = build_ssl_acceptor(cert_pem, &key_pem, ca_pem)?;
    drop(key_pem); // OpenSSL holds its own copy now; wipe ours.

    // Tier 1: one shared, loose per-client network rate limiter across workers.
    let net_limiter = std::sync::Arc::new(crate::net_ratelimit::NetRateLimiter::from_env());
    let at_the_end = state.clone();

    HttpServer::new(move || {
        let nl = net_limiter.clone();
        App::new()
            .app_data(web::Data::new(state.clone()))
            // Generous-ish payload limit so file uploads work; per-route guard
            // also enforces MAX_FILE_BYTES.
            .app_data(web::PayloadConfig::new(MAX_FILE_BYTES))
            .wrap(request_logger())
            .wrap(middleware::Compress::default())
            // Coarse anti-DoS gate before anything else runs.
            .wrap_fn(move |req, srv| {
                use actix_web::dev::Service as _;
                use futures_util::future::FutureExt as _;
                if nl.allow(&net_client_key(&req)) {
                    srv.call(req)
                        .map(|r| r.map(|sr| sr.map_into_boxed_body()))
                        .boxed_local()
                } else {
                    let resp = req
                        .into_response(HttpResponse::TooManyRequests().json(serde_json::json!({
                            "error": "rate_limited",
                            "message": "too many requests from this client; slow down",
                        })))
                        .map_into_boxed_body();
                    async move { Ok(resp) }.boxed_local()
                }
            })
            // Public
            .route("/health", web::get().to(health_check))
            // Authenticated user-level
            .route(auth::WHOAMI_ROUTE, web::get().to(whoami))
            // Secrets
            .route("/api/v1/store", web::post().to(store_data))
            .route("/api/v1/retrieve", web::post().to(retrieve_data))
            .route("/api/v1/delete", web::post().to(delete_data))
            .route("/api/v1/list", web::get().to(list_resources))
            .route("/api/v1/cleanup", web::post().to(cleanup_secrets))
            // Files
            .route("/api/v1/files", web::get().to(list_files))
            .route("/api/v1/files/{name}", web::put().to(upload_file))
            .route("/api/v1/files/{name}", web::get().to(download_file))
            .route("/api/v1/files/{name}", web::delete().to(delete_file))
            .route("/api/v1/files/{name}/rotate", web::post().to(rotate_file))
            // Managed keys — encryption / signing / HMAC / tokens as a service
            .route("/api/v1/keys", web::post().to(keys_api::create_key))
            .route("/api/v1/keys", web::get().to(keys_api::list_keys))
            .route("/api/v1/keys/{name}", web::get().to(keys_api::show_key))
            .route(
                "/api/v1/keys/{name}",
                web::delete().to(keys_api::delete_key),
            )
            .route(
                "/api/v1/keys/{name}/jwks",
                web::get().to(keys_api::key_jwks),
            )
            .route(
                "/api/v1/keys/{name}/rotate",
                web::post().to(keys_api::rotate_key),
            )
            .route(
                "/api/v1/keys/{name}/encrypt",
                web::post().to(keys_api::encrypt),
            )
            .route(
                "/api/v1/keys/{name}/decrypt",
                web::post().to(keys_api::decrypt),
            )
            .route(
                "/api/v1/keys/{name}/datakey",
                web::post().to(keys_api::datakey),
            )
            .route("/api/v1/keys/{name}/sign", web::post().to(keys_api::sign))
            .route("/api/v1/keys/{name}/hmac", web::post().to(keys_api::hmac))
            .route(
                "/api/v1/keys/{name}/verify",
                web::post().to(keys_api::verify),
            )
            .route(
                "/api/v1/keys/{name}/token",
                web::post().to(keys_api::issue_token),
            )
            .route(
                "/api/v1/keys/{name}/token/verify",
                web::post().to(keys_api::verify_token),
            )
            // Admin
            .route("/api/v1/clients", web::post().to(create_client_endpoint))
            .route("/api/v1/clients", web::get().to(list_clients_endpoint))
            .route(
                "/api/v1/clients/{name}/revoke",
                web::post().to(revoke_client_endpoint),
            )
            .route(
                "/api/v1/clients/{name}/rotate",
                web::post().to(rotate_client_endpoint),
            )
            .route("/api/v1/acl", web::post().to(grant_acl))
            .route("/api/v1/acl", web::get().to(list_acl))
            .route("/api/v1/acl/{id}", web::delete().to(revoke_acl))
            // MFA
            .route(crate::mfa_policy::ENROLL_ROUTE, web::post().to(mfa_enroll))
            .route(crate::mfa_policy::VERIFY_ROUTE, web::post().to(mfa_verify))
            .route(
                "/api/v1/mfa/rules",
                web::post().to(crate::mfa_policy::set_rule),
            )
            .route(
                "/api/v1/mfa/rules",
                web::get().to(crate::mfa_policy::list_rules),
            )
            .route(
                "/api/v1/clients/{name}/mfa-reset",
                web::post().to(mfa_reset_endpoint),
            )
            // Threshold approvals
            .route(
                "/api/v1/access-requests",
                web::get().to(list_access_requests),
            )
            .route(
                "/api/v1/access-requests/{id}/approve",
                web::post().to(approve_access_request),
            )
            .route(
                "/api/v1/access-requests/{id}",
                web::get().to(get_access_request),
            )
            .route("/api/v1/access-grants", web::post().to(create_access_grant))
            .route("/api/v1/access-grants", web::get().to(list_access_grants))
            .route(
                "/api/v1/access-grants/{id}",
                web::delete().to(revoke_access_grant),
            )
            // Domains + memberships
            .route("/api/v1/domains", web::post().to(create_domain))
            .route("/api/v1/domains", web::get().to(list_domains))
            .route(
                "/api/v1/domains/{name}/members",
                web::post().to(add_domain_member),
            )
            .route(
                "/api/v1/domains/{name}/members",
                web::get().to(list_domain_members),
            )
            .route(
                "/api/v1/domains/{name}/members/{client}",
                web::delete().to(remove_domain_member),
            )
            .route("/api/v1/audit", web::get().to(list_audit))
            .route("/api/v1/audit/verify", web::get().to(verify_audit))
            .route(
                "/api/v1/audit/anchor/accept",
                web::post().to(audit_anchor_accept),
            )
            .route(
                "/api/v1/audit/archive",
                web::post().to(audit_archive_create),
            )
            .route(
                "/api/v1/audit/archive/verify",
                web::get().to(audit_archive_verify),
            )
            .route("/api/v1/audit/archives", web::get().to(audit_archive_list))
            // Tunnels — client↔client E2E relay
            // Key sharing for external items (share_api.rs)
            .route(
                "/api/v1/share/identity",
                web::put().to(share_api::publish_identity),
            )
            .route(
                "/api/v1/share/request",
                web::post().to(share_api::request_key),
            )
            .route("/api/v1/share/pickup", web::get().to(share_api::pickup))
            .route("/api/v1/share/ack", web::post().to(share_api::ack))
            .route(
                "/api/v1/share/requests",
                web::get().to(share_api::list_requests),
            )
            .route(
                "/api/v1/share/rotations",
                web::get().to(share_api::list_rotations),
            )
            .route("/api/v1/share/deliver", web::post().to(share_api::deliver))
            .route("/api/v1/share/reject", web::post().to(share_api::reject))
            .route("/api/v1/tunnels", web::post().to(offer_tunnel))
            .route("/api/v1/tunnels", web::get().to(list_tunnels))
            .route("/api/v1/tunnels/{id}/ws", web::get().to(tunnel_ws))
    })
    // Hand the OpenSSL stream's peer cert info to per-request extractors.
    // actix-tls's `TlsStream<IO>` derefs to the inner `SslStream<IO>` via its
    // `Deref` impl, so we can call `.ssl()` directly on the wrapper.
    .on_connect(|conn, ext| {
        use actix_tls::accept::openssl::TlsStream;
        if let Some(stream) = conn.downcast_ref::<TlsStream<tokio::net::TcpStream>>() {
            if let Some(cert) = stream.ssl().peer_certificate() {
                let der = cert.to_der().unwrap_or_default();
                use sha3::Digest;
                let mut h = sha3::Sha3_256::new();
                h.update(&der);
                let fingerprint = hex::encode(h.finalize());
                if let Some(cn) = cert
                    .subject_name()
                    .entries_by_nid(openssl::nid::Nid::COMMONNAME)
                    .next()
                    // `to_string` keeps interior NULs, so a CN like
                    // "alice\0x" can't be read back as "alice".
                    .and_then(|e| e.data().to_string().ok())
                {
                    ext.insert(PeerCertInfo {
                        common_name: cn,
                        fingerprint,
                    });
                }
            }
        }
    })
    .bind_openssl(bind_addr, acceptor)?
    .run()
    .await?;
    finish_audit_head(&at_the_end).await;
    Ok(())
}

#[cfg(test)]
mod tls_tests {
    use super::build_ssl_acceptor;
    use rustls::crypto::{aws_lc_rs, SupportedKxGroup};
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    use std::sync::Arc;

    /// What a TLS 1.3 handshake with the API server's acceptor came to, from
    /// a client offering `groups`: the client's error or the group it
    /// negotiated, and whether the server finished its side.
    fn handshake(
        groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> (Result<Option<rustls::NamedGroup>, String>, bool) {
        let ca = crate::tls::Ca::generate().unwrap();
        let leaf = crate::tls::issue_server_cert(&ca, &["localhost".into()]).unwrap();
        let acceptor = build_ssl_acceptor(&leaf.cert_pem, leaf.key_pem.as_bytes(), &ca.cert_pem)
            .unwrap()
            .build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            acceptor.accept(sock).is_ok()
        });

        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).unwrap())
            .unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut conn =
            rustls::ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap())
                .unwrap();
        let mut sock = std::net::TcpStream::connect(addr).unwrap();
        let client = conn
            .complete_io(&mut sock)
            .map_err(|e| e.to_string())
            .map(|_| {
                while conn.wants_write() {
                    conn.write_tls(&mut sock).unwrap();
                }
                conn.negotiated_key_exchange_group().map(|g| g.name())
            });
        // The server finishes its side after the client's (an OpenSSL 1.3
        // server then sends session tickets), so the socket stays open until it has.
        let server_ok = srv.join().unwrap();
        drop(sock);
        (client, server_ok)
    }

    #[test]
    fn api_server_negotiates_post_quantum() {
        let (client, server_ok) = handshake(vec![aws_lc_rs::kx_group::X25519MLKEM768]);
        assert_eq!(client, Ok(Some(rustls::NamedGroup::X25519MLKEM768)));
        assert!(server_ok);
    }

    /// Classical key exchange is refused: X25519, P-256 and P-384 each alone.
    #[test]
    fn api_server_refuses_classical_key_exchange() {
        for group in [
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ] {
            let (client, server_ok) = handshake(vec![group]);
            assert!(client.is_err(), "{:?} was accepted", group.name());
            assert!(!server_ok, "{:?}", group.name());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::name_id_hex;

    #[test]
    fn name_id_is_deterministic_and_hex64() {
        let key = b"index-key-32-bytes-xxxxxxxxxxxxxx";
        let a = name_id_hex(key, "default", "api-key");
        let b = name_id_hex(key, "default", "api-key");
        assert_eq!(a, b, "same (domain,name) must map to the same id");
        assert_eq!(a.len(), 64, "name_id must be 64 hex chars to fit CHAR(64)");
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn name_id_separates_domain_and_name() {
        let key = b"index-key-32-bytes-xxxxxxxxxxxxxx";
        // Same name, different domain → different id (no cross-domain collision).
        assert_ne!(
            name_id_hex(key, "default", "api-key"),
            name_id_hex(key, "eng", "api-key")
        );
        // Different name, same domain → different id.
        assert_ne!(
            name_id_hex(key, "default", "api-key"),
            name_id_hex(key, "default", "db-key")
        );
        // Length-prefix framing: ("ab","c") must not collide with ("a","bc").
        assert_ne!(name_id_hex(key, "ab", "c"), name_id_hex(key, "a", "bc"));
    }

    #[test]
    fn name_id_depends_on_key() {
        assert_ne!(
            name_id_hex(b"key-aaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "default", "api-key"),
            name_id_hex(b"key-bbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "default", "api-key")
        );
    }

    fn policy(k: i32, sigs: &[&str]) -> super::AccessPolicy {
        super::AccessPolicy {
            threshold_k: k,
            signatories: sigs.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn a_store_over_an_item_without_the_protection_asked_for_is_caught() {
        use super::{missing_protections, ResourceFlags};
        let none = ResourceFlags::default();
        let mfa = ResourceFlags {
            mfa_required: true,
            ..Default::default()
        };
        let strict = ResourceFlags {
            mfa_required: true,
            delete_on_read: true,
            max_reads: Some(3),
            ..Default::default()
        };
        let two = policy(2, &["b", "c"]);
        // Asking for nothing is fine, whatever the item has.
        assert!(missing_protections(&strict, Some(&two), &none, None).is_empty());
        // So is asking for what it has, in any order.
        assert!(missing_protections(&strict, None, &mfa, None).is_empty());
        let same = policy(2, &["c", "b"]);
        assert!(missing_protections(&none, Some(&two), &none, Some(&same)).is_empty());
        // Anything else is missing.
        assert_eq!(
            missing_protections(&none, None, &strict, Some(&two)),
            ["mfa-required", "delete-on-read", "max-reads", "quorum"]
        );
        let five = ResourceFlags {
            max_reads: Some(5),
            ..Default::default()
        };
        assert_eq!(
            missing_protections(&strict, None, &five, None),
            ["max-reads"]
        );
        for other in [policy(1, &["b", "c"]), policy(2, &["b", "d"])] {
            assert_eq!(
                missing_protections(&none, Some(&two), &none, Some(&other)),
                ["quorum"]
            );
        }
    }

    #[test]
    fn policy_threshold_counts_distinct_signatories() {
        use super::invalid_policy;
        assert!(invalid_policy(&policy(2, &["bob", "carol"])).is_none());
        assert!(invalid_policy(&policy(1, &["bob"])).is_none());
        // A repeated name is one signatory: 2 of {bob, bob} could never be met.
        assert!(invalid_policy(&policy(2, &["bob", "bob"])).is_some());
        assert!(invalid_policy(&policy(0, &["bob"])).is_some());
        assert!(invalid_policy(&policy(-1, &["bob"])).is_some());
        assert!(invalid_policy(&policy(3, &["bob", "carol"])).is_some());
        assert!(invalid_policy(&policy(1, &[])).is_some());
    }

    #[test]
    fn a_sealer_signatory_needs_k_others() {
        use super::unrotatable_policy;
        let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        // Not a signatory: anything the store path already accepts is fine.
        assert!(unrotatable_policy("alice", &ids(&["bob", "carol"]), 2).is_none());
        // A signatory with enough others.
        assert!(unrotatable_policy("alice", &ids(&["alice", "bob", "carol"]), 2).is_none());
        // A signatory who would have to approve their own rotation.
        assert!(unrotatable_policy("alice", &ids(&["alice", "bob"]), 2).is_some());
        assert!(unrotatable_policy("alice", &ids(&["alice"]), 1).is_some());
    }

    #[test]
    fn grants_fill_only_the_gap_live_approvals_leave() {
        use super::grants_to_spend;
        use std::collections::HashSet;
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<HashSet<String>>();
        let advance = vec![
            ("bob".to_string(), "g-bob".to_string()),
            ("carol".to_string(), "g-carol".to_string()),
            ("dave".to_string(), "g-dave".to_string()),
        ];
        // Live approvals already meet k = 2: no grant is spent.
        let spent = grants_to_spend(
            &advance,
            &set(&["bob", "carol"]),
            &set(&["bob", "carol"]),
            2,
        );
        assert!(spent.is_empty());
        // One live approval (bob): exactly one grant fills the gap, never bob's.
        let spent = grants_to_spend(&advance, &set(&["bob", "carol", "dave"]), &set(&["bob"]), 2);
        assert_eq!(spent.len(), 1);
        assert!(!spent.contains(&"g-bob".to_string()));
        // A grant whose signatory didn't count (not in `effective`) is never spent.
        let spent = grants_to_spend(&advance, &set(&["carol"]), &set(&[]), 1);
        assert_eq!(spent, vec!["g-carol".to_string()]);
    }
}
