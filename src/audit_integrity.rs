//! Tamper evidence for the ends of the audit log.
//!
//! Each audit row's keyed hash covers the previous row's hash
//! ([`crate::auth::compute_audit_hash`]), so editing, deleting or reordering a
//! row *between* two others breaks the chain. The chain alone can't see its
//! ends, though: delete the newest rows, or empty the table, and what's left
//! still chains. This module closes those gaps as far as the server can.
//!
//! - **Anchors.** When old rows are archived and pruned, the row recording
//!   where the live chain now starts (`blackbook_audit_anchors`) carries a MAC
//!   under a key derived from the audit MAC key. A database writer can't forge
//!   one, so it can't delete a prefix and claim it was archived.
//! - **The head checkpoint.** The server keeps a MAC'd record of the newest
//!   row it has seen (id, hash, live row count, anchor) in its data directory,
//!   outside the database, and moves it forward as rows are added. Verification
//!   fails if that row is gone or changed. The checkpoint never moves backwards.
//!   Rows written after the last checkpoint can still be removed without trace;
//!   the window is [`CHECKPOINT_INTERVAL`], or since the last verify.
//! - **The guard.** A trigger refuses `UPDATE`, `DELETE` and `TRUNCATE` on the
//!   audit tables except inside the prune's own transaction. The table owner
//!   can drop or disable it; the checkpoint is what catches that.
//!
//! The decisions (MACs, the checkpoint format, the comparisons) are pure
//! functions, unit-tested without a database; the server's audit endpoints and
//! the checkpoint task in `server.rs` do the I/O around them.

use crate::audit_archive::AuditArchive;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use std::io::Write;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

type HmacSha3 = Hmac<Sha3_256>;

/// How often the server moves the head checkpoint forward while rows are
/// being added. Truncating rows newer than the last checkpoint is undetectable,
/// so this is the size of that window.
pub const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(60);

/// The transaction-local setting that lets the guard trigger through the one
/// legitimate deletion (the prune) and the one legitimate update (MAC'ing a
/// pre-MAC anchor). Set only with `set_config(…, true)`, which is `SET LOCAL`.
pub const MAINTENANCE_SETTING: &str = "blackbook.audit_maintenance";

const ANCHOR_KEY_LABEL: &[u8] = b"blackbook-audit-anchor-key/v1";
const HEAD_KEY_LABEL: &[u8] = b"blackbook-audit-head-key/v1";
const ANCHOR_TAG: &[u8] = b"blackbook-audit-anchor/v1\0";
const HEAD_TAG: &[u8] = b"blackbook-audit-head/v1\0";
const HEAD_VERSION: u8 = 1;

/// A key for one purpose, derived from the audit MAC key with HMAC as the PRF,
/// so an anchor MAC can never be replayed as a head MAC or as a row hash.
fn subkey(audit_key: &[u8], label: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut m = HmacSha3::new_from_slice(audit_key).expect("HMAC accepts any key length");
    m.update(label);
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&m.finalize().into_bytes());
    k
}

fn keyed(audit_key: &[u8], label: &[u8], tag: &[u8]) -> HmacSha3 {
    let k = subkey(audit_key, label);
    let mut m = HmacSha3::new_from_slice(&k[..]).expect("HMAC accepts any key length");
    m.update(tag);
    m
}

fn put_str(m: &mut HmacSha3, s: &str) {
    m.update(&(s.len() as u64).to_be_bytes());
    m.update(s.as_bytes());
}

/// Parse exactly 64 hex characters into 32 bytes.
pub fn hex32(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok().map(|_| out)
}

// ---------------------------------------------------------------------------
// Anchors
// ---------------------------------------------------------------------------

/// A `blackbook_audit_anchors` row, as read from the database.
#[derive(Debug, Clone)]
pub struct AnchorRow {
    pub archived_through_id: i64,
    pub final_row_hash: String,
    pub archive_file: String,
    pub mac: Option<String>,
}

/// Where the live chain starts: after `through_id`, chaining from `prev_hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainStart {
    pub through_id: i64,
    pub prev_hash: [u8; 32],
}

impl ChainStart {
    /// Nothing has been pruned: the chain starts from all zeros.
    pub const GENESIS: ChainStart = ChainStart {
        through_id: 0,
        prev_hash: [0u8; 32],
    };
}

fn anchor_hmac(audit_key: &[u8], through: i64, final_hash: &[u8; 32], file: &str) -> HmacSha3 {
    let mut m = keyed(audit_key, ANCHOR_KEY_LABEL, ANCHOR_TAG);
    m.update(&through.to_be_bytes());
    m.update(final_hash);
    put_str(&mut m, file);
    m
}

/// The MAC (lowercase hex) an anchor row carries: over the last archived id,
/// the chain value there, and the archive file holding the archived rows.
pub fn anchor_mac(audit_key: &[u8], through: i64, final_hash: &[u8; 32], file: &str) -> String {
    hex::encode(
        anchor_hmac(audit_key, through, final_hash, file)
            .finalize()
            .into_bytes(),
    )
}

/// Authenticate the latest anchor and return where the live chain starts.
/// No anchor means nothing was pruned (genesis). An anchor without a valid MAC
/// is refused: anyone with write access to the database could have made it.
pub fn authenticate_anchor(
    audit_key: &[u8],
    anchor: Option<&AnchorRow>,
) -> Result<ChainStart, String> {
    let Some(a) = anchor else {
        return Ok(ChainStart::GENESIS);
    };
    if a.archived_through_id <= 0 {
        return Err(format!(
            "the archive anchor's archived_through_id ({}) is not a row id",
            a.archived_through_id
        ));
    }
    let hash = hex32(a.final_row_hash.trim())
        .ok_or("the archive anchor's final_row_hash is not 32-byte hex")?;
    let Some(mac) = a.mac.as_deref() else {
        return Err(format!(
            "the archive anchor through id {} has no MAC. Anchors written before anchors \
             were MAC'd are authenticated from their archive file when the server first starts \
             without a head checkpoint; see the server log for why this one wasn't",
            a.archived_through_id
        ));
    };
    let mac = hex::decode(mac.trim()).map_err(|_| "the archive anchor's MAC is not hex")?;
    anchor_hmac(audit_key, a.archived_through_id, &hash, &a.archive_file)
        .verify_slice(&mac)
        .map_err(|_| {
            format!(
                "the archive anchor through id {} fails its MAC: it was forged or altered",
                a.archived_through_id
            )
        })?;
    Ok(ChainStart {
        through_id: a.archived_through_id,
        prev_hash: hash,
    })
}

/// May an anchor written before anchors carried a MAC be MAC'd now? Only if
/// the archive file it names, which is sealed under a key derived from the
/// master key and so can't be forged from the database, ends exactly where the
/// anchor says (same id, same chain value) and continues exactly from the
/// anchor before it (`prev`). Then the anchor states nothing the archive
/// doesn't already prove, and the rows it accounts for are in that archive.
/// `archive_chain_ok` is the result of [`crate::audit_archive::verify_archive`].
pub fn legacy_anchor_matches_archive(
    anchor: &AnchorRow,
    archive: &AuditArchive,
    archive_chain_ok: bool,
    prev: ChainStart,
) -> Result<(), String> {
    if !archive_chain_ok {
        return Err("the archive's own hash chain doesn't verify".into());
    }
    let (Some(first), Some(last)) = (archive.rows.first(), archive.rows.last()) else {
        return Err("the archive holds no rows".into());
    };
    if archive.count != archive.rows.len()
        || first.id != archive.first_id
        || last.id != archive.last_id
        || archive.rows.windows(2).any(|w| w[0].id >= w[1].id)
    {
        return Err("the archive's ids or count are inconsistent".into());
    }
    if archive.last_id != anchor.archived_through_id {
        return Err(format!(
            "the archive ends at id {}, the anchor says {}",
            archive.last_id, anchor.archived_through_id
        ));
    }
    if hex32(archive.final_row_hash.trim()) != hex32(anchor.final_row_hash.trim()) {
        return Err("the archive ends on a different chain value than the anchor".into());
    }
    if archive.first_id <= prev.through_id {
        return Err(format!(
            "the archive starts at id {}, not after the previous anchor (id {})",
            archive.first_id, prev.through_id
        ));
    }
    if hex32(archive.genesis_prev.trim()) != Some(prev.prev_hash) {
        return Err("the archive doesn't continue from the previous anchor's chain value".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Head checkpoint
// ---------------------------------------------------------------------------

/// The head checkpoint file: the newest audit row the server has seen, MAC'd
/// under a key derived from the audit MAC key. `last_id` 0 means the log was
/// empty. `live_count` is the number of rows in the database after the anchor
/// through `last_id`; `anchor_through_id` is that anchor (0 for none).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadCheckpoint {
    pub v: u8,
    pub last_id: i64,
    pub row_hash: String,
    pub live_count: i64,
    pub anchor_through_id: i64,
    pub written_at: String,
    pub mac: String,
}

fn head_hmac(
    audit_key: &[u8],
    last_id: i64,
    row_hash: &[u8; 32],
    live_count: i64,
    anchor_through_id: i64,
    written_at: &str,
) -> HmacSha3 {
    let mut m = keyed(audit_key, HEAD_KEY_LABEL, HEAD_TAG);
    m.update(&[HEAD_VERSION]);
    m.update(&last_id.to_be_bytes());
    m.update(row_hash);
    m.update(&live_count.to_be_bytes());
    m.update(&anchor_through_id.to_be_bytes());
    put_str(&mut m, written_at);
    m
}

impl HeadCheckpoint {
    pub fn seal(
        audit_key: &[u8],
        last_id: i64,
        row_hash: &[u8; 32],
        live_count: i64,
        anchor_through_id: i64,
        written_at: String,
    ) -> Self {
        let mac = head_hmac(
            audit_key,
            last_id,
            row_hash,
            live_count,
            anchor_through_id,
            &written_at,
        )
        .finalize()
        .into_bytes();
        HeadCheckpoint {
            v: HEAD_VERSION,
            last_id,
            row_hash: hex::encode(row_hash),
            live_count,
            anchor_through_id,
            written_at,
            mac: hex::encode(mac),
        }
    }

    /// The file's contents.
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            serde_json::to_vec_pretty(self).expect("a struct of strings and ints serializes");
        out.push(b'\n');
        out
    }

    /// Parse a checkpoint file and check its MAC. Anything malformed, from
    /// another version, or with a bad MAC is refused.
    pub fn decode(audit_key: &[u8], bytes: &[u8]) -> Result<Self, String> {
        let cp: HeadCheckpoint =
            serde_json::from_slice(bytes).map_err(|e| format!("not a head checkpoint: {e}"))?;
        if cp.v != HEAD_VERSION {
            return Err(format!("unknown head checkpoint version {}", cp.v));
        }
        if cp.last_id < 0 || cp.live_count < 0 || cp.anchor_through_id < 0 {
            return Err("negative id or count".into());
        }
        let hash = hex32(&cp.row_hash).ok_or("row_hash is not 32-byte hex")?;
        let mac = hex::decode(&cp.mac).map_err(|_| "mac is not hex")?;
        head_hmac(
            audit_key,
            cp.last_id,
            &hash,
            cp.live_count,
            cp.anchor_through_id,
            &cp.written_at,
        )
        .verify_slice(&mac)
        .map_err(|_| "its MAC doesn't verify")?;
        Ok(cp)
    }
}

/// What the database holds now, as far as the head checks need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainView {
    /// Where the live chain starts (the authenticated anchor, or genesis).
    pub start: ChainStart,
    /// The newest live row: id and stored `row_hash`.
    pub head: Option<(i64, String)>,
    /// Number of live rows.
    pub live_count: i64,
    /// Stored `row_hash` of the live row whose id is the checkpoint's `last_id`.
    pub checkpoint_row: Option<String>,
    /// Number of live rows with an id up to the checkpoint's `last_id`.
    pub live_through_checkpoint: i64,
}

impl ChainView {
    /// Build the view from every live row's `(id, row_hash)`, in id order.
    pub fn from_rows<'a>(
        start: ChainStart,
        rows: impl IntoIterator<Item = (i64, &'a str)>,
        checkpoint_id: i64,
    ) -> Self {
        let mut v = ChainView {
            start,
            head: None,
            live_count: 0,
            checkpoint_row: None,
            live_through_checkpoint: 0,
        };
        for (id, hash) in rows {
            v.live_count += 1;
            if id <= checkpoint_id {
                v.live_through_checkpoint += 1;
            }
            if id == checkpoint_id {
                v.checkpoint_row = Some(hash.to_string());
            }
            if v.head.as_ref().is_none_or(|(h, _)| id > *h) {
                v.head = Some((id, hash.to_string()));
            }
        }
        v
    }
}

/// Does the database still hold everything the checkpoint saw? An error means
/// rows the checkpoint recorded were deleted, changed, or rolled back.
///
/// The checkpointed row may be gone legitimately only if a prune archived it
/// after the checkpoint was written, which shows as a newer authenticated
/// anchor at or past it. A prune holds the checkpoint lock and refuses to run
/// unless this check passes first, so it can't archive past a truncation.
pub fn check_head(cp: &HeadCheckpoint, view: &ChainView) -> Result<(), String> {
    if view.start.through_id < cp.anchor_through_id {
        return Err(format!(
            "the archive anchor moved backwards: the head checkpoint saw rows archived through \
             id {}, the database's latest anchor is through id {} (an anchor was deleted)",
            cp.anchor_through_id, view.start.through_id
        ));
    }
    if cp.last_id == 0 {
        return Ok(()); // checkpointed while the log was empty
    }
    let cp_hash = hex32(&cp.row_hash).ok_or("the head checkpoint's row_hash is not hex")?;
    if cp.last_id <= view.start.through_id {
        if view.start.through_id == cp.anchor_through_id {
            return Err(format!(
                "the head checkpoint's row id {} is not after its own anchor",
                cp.last_id
            ));
        }
        if cp.last_id == view.start.through_id && view.start.prev_hash != cp_hash {
            return Err(format!(
                "the archive anchor ends at the checkpointed row id {} with a different hash",
                cp.last_id
            ));
        }
        return Ok(()); // archived by a later prune, which checked this checkpoint first
    }
    match view.checkpoint_row.as_deref() {
        None => {
            return Err(format!(
                "row id {} is missing: the head checkpoint (written {}) recorded it as the \
                 newest row, so rows were deleted or the table was truncated",
                cp.last_id, cp.written_at
            ));
        }
        Some(h) if hex32(h.trim()) != Some(cp_hash) => {
            return Err(format!(
                "row id {} no longer has the hash the head checkpoint recorded",
                cp.last_id
            ));
        }
        Some(_) => {}
    }
    if view.start.through_id == cp.anchor_through_id
        && view.live_through_checkpoint != cp.live_count
    {
        return Err(format!(
            "the database holds {} live row(s) up to id {}, the head checkpoint recorded {}",
            view.live_through_checkpoint, cp.last_id, cp.live_count
        ));
    }
    Ok(())
}

/// The checkpoint to write next, given the one in force (if any) and what the
/// database holds now: `Ok(None)` when nothing has changed, an error when the
/// database is behind the checkpoint (which is then kept, never replaced).
pub fn next_checkpoint(
    audit_key: &[u8],
    current: Option<&HeadCheckpoint>,
    view: &ChainView,
    now: String,
) -> Result<Option<HeadCheckpoint>, String> {
    if let Some(cp) = current {
        check_head(cp, view)?;
    }
    let (last_id, hash) = match &view.head {
        Some((id, h)) => (
            *id,
            hex32(h.trim()).ok_or_else(|| format!("row id {id}'s stored row_hash is not hex"))?,
        ),
        None if view.start.through_id > 0 => {
            return Err(
                "the log has an archive anchor but no live rows: a prune always keeps one, \
                 so the newest rows were deleted"
                    .into(),
            );
        }
        None => (0, [0u8; 32]),
    };
    if last_id > 0 && last_id <= view.start.through_id {
        return Err(format!(
            "the newest row id {last_id} is not after the archive anchor (id {})",
            view.start.through_id
        ));
    }
    if let Some(cp) = current {
        if last_id < cp.last_id || view.start.through_id < cp.anchor_through_id {
            return Err("the head checkpoint would move backwards".into());
        }
        if last_id == cp.last_id && view.start.through_id == cp.anchor_through_id {
            return Ok(None);
        }
    }
    Ok(Some(HeadCheckpoint::seal(
        audit_key,
        last_id,
        &hash,
        view.live_count,
        view.start.through_id,
        now,
    )))
}

/// The head checkpoint file as found on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointFile {
    Missing,
    /// Unreadable, malformed, or its MAC fails.
    Invalid(String),
    Valid(HeadCheckpoint),
}

/// Authenticate the result of reading the checkpoint file. Any read error
/// other than "not found" counts as invalid, so it fails closed.
pub fn parse_checkpoint_file(audit_key: &[u8], read: std::io::Result<Vec<u8>>) -> CheckpointFile {
    match read {
        Ok(bytes) => match HeadCheckpoint::decode(audit_key, &bytes) {
            Ok(cp) => CheckpointFile::Valid(cp),
            Err(e) => CheckpointFile::Invalid(e),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => CheckpointFile::Missing,
        Err(e) => CheckpointFile::Invalid(e.to_string()),
    }
}

/// Read and authenticate the checkpoint file at `path`.
pub async fn read_checkpoint(audit_key: &[u8], path: &Path) -> CheckpointFile {
    parse_checkpoint_file(audit_key, tokio::fs::read(path).await)
}

/// The checkpoint to check against: the file, unless it has gone backwards
/// from the one this process last wrote (`pinned`, kept in memory). A file
/// that was deleted, rolled back to an older copy, or altered while the server
/// runs is itself tampering, and is reported rather than replaced.
pub fn reference_checkpoint(
    pinned: Option<&HeadCheckpoint>,
    file: &CheckpointFile,
) -> Result<Option<HeadCheckpoint>, String> {
    match (pinned, file) {
        (_, CheckpointFile::Invalid(e)) => Err(format!(
            "the head checkpoint file fails authentication ({e}): it was altered or corrupted"
        )),
        (None, CheckpointFile::Missing) => Ok(None),
        (Some(p), CheckpointFile::Missing) => Err(format!(
            "the head checkpoint file was deleted while the server was running (it last \
             recorded row id {})",
            p.last_id
        )),
        (None, CheckpointFile::Valid(f)) => Ok(Some(f.clone())),
        (Some(p), CheckpointFile::Valid(f)) => {
            if f.last_id < p.last_id || f.anchor_through_id < p.anchor_through_id {
                Err(format!(
                    "the head checkpoint file was rolled back from row id {} to {}",
                    p.last_id, f.last_id
                ))
            } else {
                Ok(Some(f.clone()))
            }
        }
    }
}

/// Write `bytes` to `path` so that a reader sees either the old file or the
/// whole new one: a temporary file created with mode 0600, fsync'd, then
/// renamed over `path`, and the directory fsync'd (Unix).
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("path has no parent directory"))?;
    let mut tmp_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("path has no file name"))?
        .to_os_string();
    tmp_name.push(".tmp");
    let tmp = dir.join(tmp_name);
    // A leftover from a crash: remove it so the file is created afresh with
    // this mode (an existing file would keep its old one).
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Moving the checkpoint forward (database and file system)
// ---------------------------------------------------------------------------

/// The checkpoint this process last wrote or checked against. A copy in memory
/// survives the file being deleted or rolled back while the server runs.
static PINNED: tokio::sync::Mutex<Option<HeadCheckpoint>> = tokio::sync::Mutex::const_new(None);

/// Exclusive use of the head checkpoint, held across "read the checkpoint,
/// look at the database, act, write the checkpoint". Within this process
/// that's a mutex; across processes sharing the data volume, an advisory lock
/// on a file beside the checkpoint.
pub struct HeadLock {
    pinned: tokio::sync::MutexGuard<'static, Option<HeadCheckpoint>>,
    _file: Option<std::fs::File>,
}

impl HeadLock {
    pub fn pinned(&self) -> Option<&HeadCheckpoint> {
        self.pinned.as_ref()
    }
}

pub async fn lock_head(checkpoint_path: &Path) -> HeadLock {
    let pinned = PINNED.lock().await;
    let mut lock_path = checkpoint_path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let lock_path = std::path::PathBuf::from(lock_path);
    let shown = lock_path.display().to_string();
    let file = tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let f = opts.open(&lock_path)?;
        f.lock()?;
        Ok(f)
    })
    .await;
    let file = match file {
        Ok(Ok(f)) => Some(f),
        // Without it, two servers sharing one data volume could race and
        // report a false alarm; one server is still serialized by the mutex.
        Ok(Err(e)) => {
            log::warn!("audit head: can't lock {shown}: {e}");
            None
        }
        Err(e) => {
            log::warn!("audit head: can't lock {shown}: {e}");
            None
        }
    };
    HeadLock {
        pinned,
        _file: file,
    }
}

/// Start a read-only transaction that sees one snapshot of the database, so
/// a prune committing halfway through can't make the anchor and the rows
/// disagree.
pub async fn snapshot(
    pool: &sqlx::PgPool,
) -> sqlx::Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// The anchor the live chain starts from: the one with the highest
/// `archived_through_id` (the newest such row, should there be two).
pub async fn latest_anchor(conn: &mut sqlx::PgConnection) -> sqlx::Result<Option<AnchorRow>> {
    let row: Option<(i64, String, String, Option<String>)> = sqlx::query_as(
        "SELECT archived_through_id, final_row_hash, archive_file, mac
         FROM blackbook_audit_anchors ORDER BY archived_through_id DESC, id DESC LIMIT 1",
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.map(
        |(archived_through_id, final_row_hash, archive_file, mac)| AnchorRow {
            archived_through_id,
            final_row_hash,
            archive_file,
            mac,
        },
    ))
}

enum ViewError {
    Db(sqlx::Error),
    /// The latest anchor fails authentication.
    Anchor(String),
}

/// The database's side of the head checks, without reading every row.
async fn head_view(
    pool: &sqlx::PgPool,
    audit_key: &[u8],
    checkpoint_id: i64,
) -> Result<ChainView, ViewError> {
    let db = ViewError::Db;
    let mut tx = snapshot(pool).await.map_err(db)?;
    let anchor = latest_anchor(&mut tx).await.map_err(db)?;
    let start = authenticate_anchor(audit_key, anchor.as_ref()).map_err(ViewError::Anchor)?;
    let (live_count, live_through_checkpoint, checkpoint_row, head_id, head_hash): (
        i64,
        i64,
        Option<String>,
        Option<i64>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM blackbook_audit),
                (SELECT count(*) FROM blackbook_audit WHERE id <= $1),
                (SELECT row_hash FROM blackbook_audit WHERE id = $1),
                h.id, h.row_hash
         FROM (SELECT 1) AS one
         LEFT JOIN (SELECT id, row_hash FROM blackbook_audit ORDER BY id DESC LIMIT 1) AS h ON true",
    )
    .bind(checkpoint_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(ChainView {
        start,
        head: head_id.zip(head_hash),
        live_count,
        checkpoint_row,
        live_through_checkpoint,
    })
}

/// Move the head checkpoint up to the database's newest row, if the database
/// still holds everything the current checkpoint recorded. If it doesn't,
/// log it loudly and keep the checkpoint as it is: `audit --verify` then
/// reports the tampering. Returns the checkpoint written, if any.
pub async fn advance_head(
    pool: &sqlx::PgPool,
    audit_key: &[u8],
    path: &Path,
    lock: &mut HeadLock,
) -> Result<Option<HeadCheckpoint>, String> {
    let tampering = |e: String| {
        log::error!(
            "AUDIT LOG TAMPERING DETECTED: {e}. The head checkpoint {} is kept as it is; \
             `bbk audit --verify` reports this until it is investigated.",
            path.display()
        );
        e
    };
    let file = read_checkpoint(audit_key, path).await;
    let current = reference_checkpoint(lock.pinned(), &file).map_err(tampering)?;
    let view = head_view(pool, audit_key, current.as_ref().map_or(0, |c| c.last_id))
        .await
        .map_err(|e| match e {
            ViewError::Db(e) => {
                log::warn!("audit head checkpoint not advanced: database: {e}");
                format!("database: {e}")
            }
            ViewError::Anchor(e) => tampering(e),
        })?;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let Some(next) = next_checkpoint(audit_key, current.as_ref(), &view, now).map_err(tampering)?
    else {
        *lock.pinned = current;
        return Ok(None);
    };
    let bytes = next.encode();
    let target = path.to_path_buf();
    tokio::task::spawn_blocking(move || write_private_atomic(&target, &bytes))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()))
        .map_err(|e| {
            log::error!(
                "audit head checkpoint {}: can't write it: {e}",
                path.display()
            );
            e
        })?;
    *lock.pinned = Some(next.clone());
    Ok(Some(next))
}

// ---------------------------------------------------------------------------
// The guard trigger
// ---------------------------------------------------------------------------

/// The trigger function. It lets through only a `DELETE` on the audit table
/// (the prune) or an `UPDATE` on the anchors (MAC'ing a pre-MAC anchor), and
/// only inside a transaction that has set [`MAINTENANCE_SETTING`] locally.
/// `current_setting(…, true)` is NULL when unset, so the default is refuse.
/// The fixed `search_path` stops a session from shadowing `current_setting`.
const GUARD_FUNCTION: &str = r#"CREATE OR REPLACE FUNCTION blackbook_audit_append_only()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $guard$
BEGIN
    IF current_setting('blackbook.audit_maintenance', true) = 'on' AND (
           (TG_TABLE_NAME = 'blackbook_audit' AND TG_OP = 'DELETE')
        OR (TG_TABLE_NAME = 'blackbook_audit_anchors' AND TG_OP = 'UPDATE')) THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'blackbook: % on % refused: the audit log is append-only', TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege',
              HINT = 'Old audit rows leave the database only through bbk audit --archive --prune.';
END
$guard$"#;

/// (Re)install the guard on both audit tables, on every start, so a trigger
/// that was dropped or disabled is back after a restart. `ENABLE ALWAYS` keeps
/// it firing under `session_replication_role = replica` too. The owner of the
/// tables can still drop or disable it; the head checkpoint detects what that
/// allows, except for rows newer than the last checkpoint.
pub async fn install_guard(pool: &sqlx::PgPool) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    // Two servers starting at once would otherwise race on the same objects.
    sqlx::query("SELECT pg_advisory_xact_lock(7919002)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(GUARD_FUNCTION).execute(&mut *tx).await?;
    for table in ["blackbook_audit", "blackbook_audit_anchors"] {
        let trigger = format!("{table}_append_only");
        for stmt in [
            format!("DROP TRIGGER IF EXISTS {trigger} ON {table}"),
            format!(
                "CREATE TRIGGER {trigger} BEFORE UPDATE OR DELETE OR TRUNCATE ON {table}
                 FOR EACH STATEMENT EXECUTE FUNCTION blackbook_audit_append_only()"
            ),
            format!("ALTER TABLE {table} ENABLE ALWAYS TRIGGER {trigger}"),
        ] {
            sqlx::query(&stmt).execute(&mut *tx).await?;
        }
    }
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_archive::{verify_archive, ArchivedRow};
    use crate::auth::compute_audit_hash;

    const KEY: &[u8] = &[7u8; 32];

    fn h(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn anchor(through: i64, hash: [u8; 32], file: &str, mac: Option<String>) -> AnchorRow {
        AnchorRow {
            archived_through_id: through,
            final_row_hash: hex::encode(hash),
            archive_file: file.into(),
            mac,
        }
    }

    fn sealed_anchor(through: i64, hash: [u8; 32], file: &str) -> AnchorRow {
        anchor(
            through,
            hash,
            file,
            Some(anchor_mac(KEY, through, &hash, file)),
        )
    }

    #[test]
    fn subkeys_are_domain_separated() {
        assert_ne!(*subkey(KEY, ANCHOR_KEY_LABEL), *subkey(KEY, HEAD_KEY_LABEL));
        assert_ne!(subkey(KEY, ANCHOR_KEY_LABEL)[..], KEY[..]);
        assert_ne!(
            *subkey(KEY, ANCHOR_KEY_LABEL),
            *subkey(&[8u8; 32], ANCHOR_KEY_LABEL)
        );
    }

    #[test]
    fn no_anchor_is_genesis() {
        assert_eq!(authenticate_anchor(KEY, None), Ok(ChainStart::GENESIS));
    }

    #[test]
    fn anchor_with_valid_mac_is_accepted() {
        let a = sealed_anchor(41, h(3), "audit-1.bbka");
        assert_eq!(
            authenticate_anchor(KEY, Some(&a)),
            Ok(ChainStart {
                through_id: 41,
                prev_hash: h(3)
            })
        );
        // CHAR(64) columns may come back padded; that's not a different value.
        let mut padded = a.clone();
        padded.mac = Some(format!("{} ", a.mac.unwrap()));
        assert!(authenticate_anchor(KEY, Some(&padded)).is_ok());
    }

    #[test]
    fn anchor_without_mac_is_refused() {
        let a = anchor(41, h(3), "audit-1.bbka", None);
        let e = authenticate_anchor(KEY, Some(&a)).unwrap_err();
        assert!(e.contains("no MAC"), "{e}");
    }

    #[test]
    fn anchor_mac_covers_every_field() {
        let good = sealed_anchor(41, h(3), "audit-1.bbka");
        let mut moved = good.clone();
        moved.archived_through_id = 42;
        let mut rehashed = good.clone();
        rehashed.final_row_hash = hex::encode(h(4));
        let mut renamed = good.clone();
        renamed.archive_file = "audit-2.bbka".into();
        let mut garbled = good.clone();
        garbled.mac = Some("zz".into());
        let mut zeroed = good.clone();
        zeroed.mac = Some(hex::encode([0u8; 32]));
        for bad in [moved, rehashed, renamed, garbled, zeroed] {
            assert!(authenticate_anchor(KEY, Some(&bad)).is_err(), "{bad:?}");
        }
        // Another deployment's key doesn't verify it either.
        assert!(authenticate_anchor(&[8u8; 32], Some(&good)).is_err());
    }

    #[test]
    fn anchor_with_bad_fields_is_refused() {
        for bad in [
            sealed_anchor(0, h(3), "a.bbka"),
            sealed_anchor(-5, h(3), "a.bbka"),
            AnchorRow {
                final_row_hash: "not-hex".into(),
                ..sealed_anchor(9, h(3), "a.bbka")
            },
        ] {
            assert!(authenticate_anchor(KEY, Some(&bad)).is_err(), "{bad:?}");
        }
    }

    /// An archive of rows `ids`, chained from `genesis`, as the server builds them.
    fn archive(genesis: [u8; 32], ids: &[i64]) -> AuditArchive {
        let mut prev = genesis;
        let mut rows = Vec::new();
        for &id in ids {
            let hsh = compute_audit_hash(KEY, &prev, id * 10, Some("c"), "read", None, "ok", None);
            rows.push(ArchivedRow {
                id,
                ts_micros: id * 10,
                client_id: Some("c".into()),
                action: "read".into(),
                status: "ok".into(),
                resource: None,
                message: None,
                prev_hash: hex::encode(prev),
                row_hash: hex::encode(hsh),
            });
            prev = hsh;
        }
        AuditArchive {
            v: 1,
            created_at: "now".into(),
            count: rows.len(),
            first_id: ids[0],
            last_id: *ids.last().unwrap(),
            genesis_prev: hex::encode(genesis),
            final_row_hash: hex::encode(prev),
            rows,
        }
    }

    #[test]
    fn legacy_anchor_is_accepted_only_when_its_archive_proves_it() {
        let arc = archive([0u8; 32], &[1, 2, 3]);
        let ok = verify_archive(KEY, &arc).ok;
        assert!(ok);
        let final_hash = hex32(&arc.final_row_hash).unwrap();
        let a = anchor(3, final_hash, "a.bbka", None);
        assert!(legacy_anchor_matches_archive(&a, &arc, ok, ChainStart::GENESIS).is_ok());

        // The anchor claims more than the archive holds.
        let longer = anchor(4, final_hash, "a.bbka", None);
        assert!(legacy_anchor_matches_archive(&longer, &arc, ok, ChainStart::GENESIS).is_err());
        // A different chain value.
        let other = anchor(3, h(9), "a.bbka", None);
        assert!(legacy_anchor_matches_archive(&other, &arc, ok, ChainStart::GENESIS).is_err());
        // The archive's chain is broken.
        assert!(legacy_anchor_matches_archive(&a, &arc, false, ChainStart::GENESIS).is_err());
        // The archive doesn't continue from the previous anchor: rows before
        // it were deleted without being archived.
        let prev = ChainStart {
            through_id: 0,
            prev_hash: h(1),
        };
        assert!(legacy_anchor_matches_archive(&a, &arc, ok, prev).is_err());
        let overlapping = ChainStart {
            through_id: 2,
            prev_hash: [0u8; 32],
        };
        assert!(legacy_anchor_matches_archive(&a, &arc, ok, overlapping).is_err());
        // Header fields that disagree with the rows.
        let mut miscounted = arc.clone();
        miscounted.count = 5;
        assert!(legacy_anchor_matches_archive(&a, &miscounted, ok, ChainStart::GENESIS).is_err());
    }

    #[test]
    fn a_second_legacy_anchor_must_continue_from_the_first() {
        let first = archive([0u8; 32], &[1, 2, 3]);
        let first_end = ChainStart {
            through_id: 3,
            prev_hash: hex32(&first.final_row_hash).unwrap(),
        };
        let second = archive(first_end.prev_hash, &[4, 5]);
        let a2 = anchor(5, hex32(&second.final_row_hash).unwrap(), "b.bbka", None);
        let ok = verify_archive(KEY, &second).ok;
        assert!(legacy_anchor_matches_archive(&a2, &second, ok, first_end).is_ok());
        assert!(legacy_anchor_matches_archive(&a2, &second, ok, ChainStart::GENESIS).is_err());
    }

    fn cp(last_id: i64, hash: [u8; 32], live: i64, anchor: i64) -> HeadCheckpoint {
        HeadCheckpoint::seal(
            KEY,
            last_id,
            &hash,
            live,
            anchor,
            "2026-12-02T00:00:00Z".into(),
        )
    }

    #[test]
    fn checkpoint_roundtrips() {
        let c = cp(120, h(5), 80, 40);
        let bytes = c.encode();
        assert_eq!(HeadCheckpoint::decode(KEY, &bytes), Ok(c));
    }

    #[test]
    fn checkpoint_with_any_field_changed_is_refused() {
        let c = cp(120, h(5), 80, 40);
        let json: serde_json::Value = serde_json::from_slice(&c.encode()).unwrap();
        for (field, value) in [
            ("last_id", serde_json::json!(119)),
            ("row_hash", serde_json::json!(hex::encode(h(6)))),
            ("live_count", serde_json::json!(81)),
            ("anchor_through_id", serde_json::json!(41)),
            ("written_at", serde_json::json!("2027-01-01T00:00:00Z")),
            ("mac", serde_json::json!(hex::encode([0u8; 32]))),
            ("v", serde_json::json!(2)),
        ] {
            let mut j = json.clone();
            j[field] = value;
            let bytes = serde_json::to_vec(&j).unwrap();
            assert!(HeadCheckpoint::decode(KEY, &bytes).is_err(), "{field}");
        }
        let mut extra = json.clone();
        extra["note"] = serde_json::json!("hi");
        assert!(HeadCheckpoint::decode(KEY, &serde_json::to_vec(&extra).unwrap()).is_err());
        assert!(HeadCheckpoint::decode(&[8u8; 32], &c.encode()).is_err());
        assert!(HeadCheckpoint::decode(KEY, b"").is_err());
        assert!(HeadCheckpoint::decode(KEY, b"{}").is_err());
    }

    #[test]
    fn head_and_anchor_macs_do_not_cross() {
        // The same numbers under the two purposes give different MACs.
        let a = anchor_mac(KEY, 5, &h(1), "");
        let c = cp(5, h(1), 0, 0);
        assert_ne!(a, c.mac);
    }

    /// A view of live rows `ids` with hashes `h(id)`, after `start`.
    fn view(start: ChainStart, ids: &[i64], cp_id: i64) -> ChainView {
        let hashes: Vec<(i64, String)> =
            ids.iter().map(|&i| (i, hex::encode(h(i as u8)))).collect();
        ChainView::from_rows(start, hashes.iter().map(|(i, s)| (*i, s.as_str())), cp_id)
    }

    fn anchored(through: i64) -> ChainStart {
        ChainStart {
            through_id: through,
            prev_hash: h(through as u8),
        }
    }

    #[test]
    fn view_from_rows_counts_and_finds() {
        let v = view(ChainStart::GENESIS, &[1, 2, 4, 7], 4);
        assert_eq!(v.live_count, 4);
        assert_eq!(v.live_through_checkpoint, 3);
        assert_eq!(v.checkpoint_row, Some(hex::encode(h(4))));
        assert_eq!(v.head, Some((7, hex::encode(h(7)))));
        let empty = view(ChainStart::GENESIS, &[], 4);
        assert_eq!((empty.head, empty.live_count), (None, 0));
    }

    #[test]
    fn head_check_accepts_an_intact_or_grown_log() {
        let c = cp(4, h(4), 3, 0);
        assert!(check_head(&c, &view(ChainStart::GENESIS, &[1, 2, 4], 4)).is_ok());
        assert!(check_head(&c, &view(ChainStart::GENESIS, &[1, 2, 4, 5, 9], 4)).is_ok());
        // Checkpointed while empty: anything goes, except a lost anchor.
        let empty = cp(0, [0u8; 32], 0, 0);
        assert!(check_head(&empty, &view(ChainStart::GENESIS, &[], 0)).is_ok());
    }

    #[test]
    fn head_check_catches_truncation() {
        let c = cp(4, h(4), 3, 0);
        // The newest rows, including the checkpointed one, were deleted.
        let e = check_head(&c, &view(ChainStart::GENESIS, &[1, 2], 4)).unwrap_err();
        assert!(e.contains("missing"), "{e}");
        // The table was emptied.
        assert!(check_head(&c, &view(ChainStart::GENESIS, &[], 4)).is_err());
        // ...and new rows were written after the truncation.
        assert!(check_head(&c, &view(ChainStart::GENESIS, &[1, 2, 6, 7], 4)).is_err());
    }

    #[test]
    fn head_check_catches_a_changed_head_row() {
        let c = cp(4, h(4), 3, 0);
        let mut v = view(ChainStart::GENESIS, &[1, 2, 4], 4);
        v.checkpoint_row = Some(hex::encode(h(99)));
        assert!(check_head(&c, &v).is_err());
        v.checkpoint_row = Some("garbage".into());
        assert!(check_head(&c, &v).is_err());
    }

    #[test]
    fn head_check_catches_a_shorter_live_chain() {
        let c = cp(4, h(4), 3, 0);
        let e = check_head(&c, &view(ChainStart::GENESIS, &[2, 4], 4)).unwrap_err();
        assert!(e.contains("live row"), "{e}");
    }

    #[test]
    fn head_check_catches_a_lost_anchor() {
        let c = cp(50, h(50), 5, 45);
        let e = check_head(&c, &view(ChainStart::GENESIS, &[46, 47, 48, 49, 50], 50)).unwrap_err();
        assert!(e.contains("backwards"), "{e}");
    }

    #[test]
    fn head_check_allows_a_later_prune_past_the_checkpoint() {
        let c = cp(50, h(50), 5, 45);
        // Pruned through 60 afterwards: the checkpointed row is archived.
        assert!(check_head(&c, &view(anchored(60), &[61, 62], 50)).is_ok());
        // Pruned exactly through it: the anchor must end on its hash.
        assert!(check_head(&c, &view(anchored(50), &[51], 50)).is_ok());
        let wrong = ChainStart {
            through_id: 50,
            prev_hash: h(1),
        };
        assert!(check_head(&c, &view(wrong, &[51], 50)).is_err());
        // Pruned to before it: the row must still be live, though fewer
        // rows precede it now.
        assert!(check_head(&c, &view(anchored(48), &[49, 50, 51], 50)).is_ok());
        assert!(check_head(&c, &view(anchored(48), &[49, 51], 50)).is_err());
    }

    #[test]
    fn head_check_refuses_a_checkpoint_inside_its_own_anchor() {
        let c = cp(40, h(40), 1, 45);
        assert!(check_head(&c, &view(anchored(45), &[46], 40)).is_err());
    }

    #[test]
    fn next_checkpoint_starts_advances_and_holds() {
        let now = || "2026-12-02T00:01:00Z".to_string();
        let first = next_checkpoint(KEY, None, &view(ChainStart::GENESIS, &[1, 2], 0), now())
            .unwrap()
            .unwrap();
        assert_eq!(
            (first.last_id, first.live_count, first.anchor_through_id),
            (2, 2, 0)
        );
        assert_eq!(
            HeadCheckpoint::decode(KEY, &first.encode()),
            Ok(first.clone())
        );

        // Nothing new: nothing to write.
        let same = view(ChainStart::GENESIS, &[1, 2], 2);
        assert_eq!(next_checkpoint(KEY, Some(&first), &same, now()), Ok(None));

        // New rows: move forward.
        let grown = view(ChainStart::GENESIS, &[1, 2, 3], 2);
        let next = next_checkpoint(KEY, Some(&first), &grown, now())
            .unwrap()
            .unwrap();
        assert_eq!((next.last_id, next.live_count), (3, 3));

        // An empty log checkpoints as id 0.
        let empty = next_checkpoint(KEY, None, &view(ChainStart::GENESIS, &[], 0), now())
            .unwrap()
            .unwrap();
        assert_eq!((empty.last_id, empty.row_hash), (0, hex::encode([0u8; 32])));
    }

    #[test]
    fn next_checkpoint_never_moves_backwards() {
        let now = || "t".to_string();
        let c = cp(4, h(4), 3, 0);
        // Rows deleted behind the checkpoint: refuse, and keep the old one.
        assert!(
            next_checkpoint(KEY, Some(&c), &view(ChainStart::GENESIS, &[1, 2], 4), now()).is_err()
        );
        assert!(next_checkpoint(KEY, Some(&c), &view(ChainStart::GENESIS, &[], 4), now()).is_err());
        // An anchor with nothing after it.
        assert!(next_checkpoint(KEY, None, &view(anchored(10), &[], 0), now()).is_err());
    }

    #[test]
    fn reference_prefers_the_file_unless_it_went_backwards() {
        let old = cp(4, h(4), 3, 0);
        let new = cp(9, h(9), 8, 0);
        let valid = |c: &HeadCheckpoint| CheckpointFile::Valid(c.clone());
        assert_eq!(
            reference_checkpoint(None, &CheckpointFile::Missing),
            Ok(None)
        );
        assert_eq!(
            reference_checkpoint(None, &valid(&old)),
            Ok(Some(old.clone()))
        );
        assert_eq!(
            reference_checkpoint(Some(&old), &valid(&new)),
            Ok(Some(new.clone()))
        );
        assert_eq!(
            reference_checkpoint(Some(&new), &valid(&new)),
            Ok(Some(new.clone()))
        );
        // Rolled back, deleted, or altered under a running server.
        assert!(reference_checkpoint(Some(&new), &valid(&old)).is_err());
        assert!(reference_checkpoint(Some(&new), &CheckpointFile::Missing).is_err());
        let bad = CheckpointFile::Invalid("bad mac".into());
        assert!(reference_checkpoint(None, &bad).is_err());
        assert!(reference_checkpoint(Some(&new), &bad).is_err());
        let older_anchor = cp(9, h(9), 8, 0);
        let newer_anchor = cp(9, h(9), 2, 6);
        assert!(reference_checkpoint(Some(&newer_anchor), &valid(&older_anchor)).is_err());
    }

    #[test]
    fn checkpoint_file_reads_missing_invalid_and_valid() {
        let dir = std::env::temp_dir().join(format!("bbk-audit-head-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit-head.json");
        let read = |p: &Path| parse_checkpoint_file(KEY, std::fs::read(p));
        assert_eq!(read(&path), CheckpointFile::Missing);

        let c = cp(4, h(4), 3, 0);
        write_private_atomic(&path, &c.encode()).unwrap();
        assert_eq!(read(&path), CheckpointFile::Valid(c.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Replaced whole, with no temporary file left behind.
        let d = cp(9, h(9), 8, 0);
        write_private_atomic(&path, &d.encode()).unwrap();
        assert_eq!(read(&path), CheckpointFile::Valid(d));
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("audit-head.json")]);

        // A stale temporary file from a crash doesn't get in the way.
        std::fs::write(dir.join("audit-head.json.tmp"), b"partial").unwrap();
        write_private_atomic(&path, &c.encode()).unwrap();
        assert_eq!(read(&path), CheckpointFile::Valid(c));

        std::fs::write(&path, b"{\"v\":1}").unwrap();
        assert!(matches!(read(&path), CheckpointFile::Invalid(_)));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
