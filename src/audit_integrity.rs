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
            "the archive anchor through id {} has no MAC, and its archive file {} hasn't \
             proven it. Put that file back in audit-archives/ and restart the server, or \
             accept the anchor unproven with `bbk audit --accept-anchor`",
            a.archived_through_id, a.archive_file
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
    /// The latest anchor fails its MAC.
    Anchor(String),
    /// The latest anchor predates anchor MACs and hasn't been proven.
    Unproven(String),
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
    let unproven = anchor.as_ref().is_some_and(|a| a.mac.is_none());
    let start = authenticate_anchor(audit_key, anchor.as_ref()).map_err(|e| {
        if unproven {
            ViewError::Unproven(e)
        } else {
            ViewError::Anchor(e)
        }
    })?;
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
            ViewError::Unproven(e) => {
                log::error!("audit head checkpoint paused: {e}");
                e
            }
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

/// Write a MAC into an anchor row that has none. The guard lets the UPDATE
/// through only because this transaction sets the maintenance setting.
pub async fn set_anchor_mac(
    pool: &sqlx::PgPool,
    anchor_row_id: i64,
    mac: &str,
) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config($1, 'on', true)")
        .bind(MAINTENANCE_SETTING)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE blackbook_audit_anchors SET mac = $1 WHERE id = $2 AND mac IS NULL")
        .bind(mac)
        .bind(anchor_row_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

// ---------------------------------------------------------------------------
// Watching for what the chain and the checkpoint can't see
// ---------------------------------------------------------------------------
//
// The role the server connects as owns the audit tables. It can add its own
// trigger that deletes chosen rows right after they're inserted, setting the
// maintenance variable first (the guard can't tell that from the prune); the
// chain then simply continues from the row before. Two checks catch that: the
// catalog is inspected for anything attached to the audit tables besides the
// guard, and the ids this server wrote are checked to still be there.

/// Problems found while the server runs. They stay until it restarts, and
/// make `audit --verify` and archiving fail.
static FINDINGS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Ids of audit rows this server wrote since they were last confirmed present.
static WRITTEN: std::sync::Mutex<Vec<i64>> = std::sync::Mutex::new(Vec::new());
const WRITTEN_CAP: usize = 200_000;

/// Record a tampering finding: logged loudly the first time, kept until restart.
pub fn record_finding(finding: String) {
    let mut f = FINDINGS.lock().unwrap_or_else(|p| p.into_inner());
    if !f.contains(&finding) {
        log::error!("AUDIT LOG TAMPERING DETECTED: {finding}");
        f.push(finding);
    }
}

/// The findings recorded since the server started.
pub fn findings() -> Vec<String> {
    FINDINGS.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// `audit()` calls this with each row id its INSERT returned, after commit.
pub fn note_written(id: i64) {
    let mut w = WRITTEN.lock().unwrap_or_else(|p| p.into_inner());
    if w.len() < WRITTEN_CAP {
        w.push(id);
    }
}

/// Of the ids this server wrote, those that should still be live (after the
/// anchor, so not archived by a prune) but aren't in the database.
pub fn missing_written(written: &[i64], present: &[i64], anchor_through_id: i64) -> Vec<i64> {
    let mut missing: Vec<i64> = written
        .iter()
        .copied()
        .filter(|id| *id > anchor_through_id && !present.contains(id))
        .collect();
    missing.sort_unstable();
    missing.dedup();
    missing
}

/// Check that the rows this server wrote since the last check are still in
/// the database, and record a finding if any are gone.
pub async fn confirm_written(pool: &sqlx::PgPool, audit_key: &[u8]) {
    let written = std::mem::take(&mut *WRITTEN.lock().unwrap_or_else(|p| p.into_inner()));
    if written.is_empty() {
        return;
    }
    let result: sqlx::Result<(Option<AnchorRow>, Vec<i64>)> = async {
        let mut tx = snapshot(pool).await?;
        let anchor = latest_anchor(&mut tx).await?;
        let present: Vec<i64> =
            sqlx::query_scalar("SELECT id FROM blackbook_audit WHERE id = ANY($1)")
                .bind(&written)
                .fetch_all(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok((anchor, present))
    }
    .await;
    match result {
        Ok((anchor, present)) => {
            // Only an authenticated anchor may account for a row as archived;
            // a forged one counts as no anchor.
            let through =
                authenticate_anchor(audit_key, anchor.as_ref()).map_or(0, |s| s.through_id);
            let missing = missing_written(&written, &present, through);
            if !missing.is_empty() {
                record_finding(format!(
                    "{} audit row(s) this server wrote were deleted from the database without \
                     a prune (ids {})",
                    missing.len(),
                    id_list(&missing)
                ));
            }
        }
        Err(e) => {
            log::warn!("audit: can't confirm the rows written are still there: {e}");
            let mut w = WRITTEN.lock().unwrap_or_else(|p| p.into_inner());
            w.extend(written);
        }
    }
}

fn id_list(ids: &[i64]) -> String {
    let shown: Vec<String> = ids.iter().take(10).map(i64::to_string).collect();
    let more = if ids.len() > 10 { ", …" } else { "" };
    format!("{}{more}", shown.join(", "))
}

/// Missing ids in the live sequence: after the anchor and between rows, as
/// inclusive ranges. A gap alone doesn't prove tampering: a sequence skips a
/// value when an INSERT fails or rolls back, and up to 32 after a database
/// crash. The rows this server wrote are checked precisely instead
/// ([`confirm_written`]); gaps are reported so a person can compare them with
/// the server's log.
pub fn id_gaps(anchor_through_id: i64, ids: &[i64]) -> Vec<(i64, i64)> {
    let mut gaps = Vec::new();
    let mut expected = anchor_through_id + 1;
    for &id in ids {
        if id > expected {
            gaps.push((expected, id - 1));
        }
        expected = expected.max(id + 1);
    }
    gaps
}

/// A trigger on an audit table, as the catalog describes it.
#[derive(Debug, Clone)]
pub struct TriggerInfo {
    pub name: String,
    /// `pg_trigger.tgenabled`: "A" fires always, "O" normally, "D" disabled.
    pub enabled: String,
    pub tgtype: i16,
    pub has_when: bool,
    /// The trigger function's source.
    pub source: String,
}

/// What's attached to one audit table. `exists` is false if it was dropped.
#[derive(Debug, Clone)]
pub struct TableCatalog {
    pub table: String,
    pub exists: bool,
    pub row_security: bool,
    pub triggers: Vec<TriggerInfo>,
    pub rules: Vec<String>,
    pub policies: Vec<String>,
}

const AUDIT_TABLES: [&str; 2] = ["blackbook_audit", "blackbook_audit_anchors"];
/// `tgtype` of the guard: BEFORE (2) | DELETE (8) | UPDATE (16) | TRUNCATE (32),
/// statement-level.
const GUARD_TGTYPE: i16 = 2 | 8 | 16 | 32;

/// The guard function's body, as `pg_proc.prosrc` stores it.
fn guard_body() -> &'static str {
    GUARD_FUNCTION.split("$guard$").nth(1).unwrap_or("")
}

/// Everything about the audit tables' catalog entries that isn't exactly the
/// guard: a missing, disabled or altered guard, any other trigger, any rule,
/// any row-level security. Empty means clean.
pub fn guard_problems(tables: &[TableCatalog]) -> Vec<String> {
    let mut problems = Vec::new();
    for t in tables {
        let table = &t.table;
        if !t.exists {
            problems.push(format!("the table {table} is missing"));
            continue;
        }
        let guard = format!("{table}_append_only");
        let mut guard_seen = false;
        for trig in &t.triggers {
            if trig.name != guard {
                problems.push(format!("an unexpected trigger {} is on {table}", trig.name));
                continue;
            }
            guard_seen = true;
            if trig.enabled != "A"
                || trig.tgtype != GUARD_TGTYPE
                || trig.has_when
                || trig.source != guard_body()
            {
                problems.push(format!(
                    "the append-only trigger on {table} was disabled or altered"
                ));
            }
        }
        if !guard_seen {
            problems.push(format!("the append-only trigger on {table} is missing"));
        }
        for r in &t.rules {
            problems.push(format!("an unexpected rule {r} is on {table}"));
        }
        for p in &t.policies {
            problems.push(format!("a row-level security policy {p} is on {table}"));
        }
        if t.row_security {
            problems.push(format!("row-level security is enabled on {table}"));
        }
    }
    problems
}

/// Read the audit tables' triggers, rules and row-level security from the
/// catalog and record a finding for each problem. Returns the problems.
pub async fn inspect_guard(pool: &sqlx::PgPool) -> Vec<String> {
    let result: sqlx::Result<Vec<TableCatalog>> = async {
        let mut out = Vec::new();
        for table in AUDIT_TABLES {
            let rls: Option<(bool,)> =
                sqlx::query_as("SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass($1)")
                    .bind(table)
                    .fetch_optional(pool)
                    .await?;
            let triggers: Vec<(String, String, i16, bool, String)> = sqlx::query_as(
                "SELECT t.tgname::text, t.tgenabled::text, t.tgtype, t.tgqual IS NOT NULL, p.prosrc
                 FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
                 WHERE t.tgrelid = to_regclass($1) AND NOT t.tgisinternal",
            )
            .bind(table)
            .fetch_all(pool)
            .await?;
            let rules: Vec<String> = sqlx::query_scalar(
                "SELECT rulename::text FROM pg_rewrite WHERE ev_class = to_regclass($1)",
            )
            .bind(table)
            .fetch_all(pool)
            .await?;
            let policies: Vec<String> = sqlx::query_scalar(
                "SELECT polname::text FROM pg_policy WHERE polrelid = to_regclass($1)",
            )
            .bind(table)
            .fetch_all(pool)
            .await?;
            out.push(TableCatalog {
                table: table.to_string(),
                exists: rls.is_some(),
                row_security: rls.is_some_and(|(r,)| r),
                triggers: triggers
                    .into_iter()
                    .map(|(name, enabled, tgtype, has_when, source)| TriggerInfo {
                        name,
                        enabled,
                        tgtype,
                        has_when,
                        source,
                    })
                    .collect(),
                rules,
                policies,
            });
        }
        Ok(out)
    }
    .await;
    let problems = match result {
        Ok(tables) => guard_problems(&tables),
        Err(e) => vec![format!(
            "the audit tables' catalog entries can't be read: {e}"
        )],
    };
    for p in &problems {
        record_finding(p.clone());
    }
    problems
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

    fn guard_trigger(table: &str) -> TriggerInfo {
        TriggerInfo {
            name: format!("{table}_append_only"),
            enabled: "A".into(),
            tgtype: GUARD_TGTYPE,
            has_when: false,
            source: guard_body().to_string(),
        }
    }

    fn clean_tables() -> Vec<TableCatalog> {
        AUDIT_TABLES
            .iter()
            .map(|t| TableCatalog {
                table: t.to_string(),
                exists: true,
                row_security: false,
                triggers: vec![guard_trigger(t)],
                rules: vec![],
                policies: vec![],
            })
            .collect()
    }

    #[test]
    fn guard_body_is_the_function_source() {
        assert!(guard_body().contains("RAISE EXCEPTION"));
        assert!(!guard_body().contains("$guard$"));
    }

    #[test]
    fn clean_catalog_has_no_problems() {
        assert!(guard_problems(&clean_tables()).is_empty());
    }

    #[test]
    fn foreign_trigger_rule_policy_and_rls_are_problems() {
        let mut t = clean_tables();
        t[0].triggers.push(TriggerInfo {
            name: "drop_alices_rows".into(),
            ..guard_trigger("blackbook_audit")
        });
        t[0].rules.push("hide".into());
        t[1].policies.push("only_some".into());
        t[1].row_security = true;
        let p = guard_problems(&t);
        assert_eq!(p.len(), 4, "{p:?}");
        assert!(p[0].contains("drop_alices_rows"));
    }

    #[test]
    fn missing_or_altered_guard_is_a_problem() {
        let altered: [fn(&mut TriggerInfo); 4] = [
            |g| g.enabled = "D".into(),
            |g| g.enabled = "O".into(),
            |g| g.tgtype = GUARD_TGTYPE & !8, // no longer fires on DELETE
            |g| g.source = "BEGIN RETURN NULL; END".into(),
        ];
        for alter in altered {
            let mut t = clean_tables();
            alter(&mut t[0].triggers[0]);
            assert_eq!(guard_problems(&t).len(), 1);
        }
        let mut when = clean_tables();
        when[1].triggers[0].has_when = true;
        assert_eq!(guard_problems(&when).len(), 1);
        let mut gone = clean_tables();
        gone[0].triggers.clear();
        assert!(guard_problems(&gone)[0].contains("missing"));
        let mut dropped = clean_tables();
        dropped[1].exists = false;
        assert!(guard_problems(&dropped)[0].contains("table blackbook_audit_anchors"));
    }

    #[test]
    fn id_gaps_finds_missing_ranges() {
        assert!(id_gaps(0, &[1, 2, 3]).is_empty());
        assert!(id_gaps(10, &[11, 12]).is_empty());
        assert!(id_gaps(0, &[]).is_empty());
        assert_eq!(id_gaps(0, &[1, 3, 4, 8]), vec![(2, 2), (5, 7)]);
        // Rows missing right after the anchor, or before the first row.
        assert_eq!(id_gaps(10, &[13, 14]), vec![(11, 12)]);
        assert_eq!(id_gaps(0, &[2]), vec![(1, 1)]);
    }

    #[test]
    fn missing_written_ignores_archived_and_present_rows() {
        assert!(missing_written(&[5, 6, 7], &[5, 6, 7], 0).is_empty());
        assert_eq!(missing_written(&[5, 6, 7, 6], &[5], 0), vec![6, 7]);
        // Archived by a prune through id 6: only 7 should still be live.
        assert_eq!(missing_written(&[5, 6, 7], &[], 6), vec![7]);
        assert!(missing_written(&[5, 6], &[], 6).is_empty());
    }
}
