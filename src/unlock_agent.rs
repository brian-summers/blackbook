//! The background process that holds an unlocked profile's key (KEK) in memory
//! on Unix systems without a private runtime directory (macOS, chiefly), so
//! that it's never in a file. See [`crate::credstore`] for who uses it when.
//!
//! `bbk unlock` starts one process per profile, `bbk __unlock-agent`, and hands
//! it the key over a pipe. It listens on a socket in `~/.bbk/agent`, a `0700`
//! directory, answers only its own user, and exits when the unlock expires,
//! when `bbk lock` says so, or at logout or shutdown. The key goes with it.
//!
//! The protocol is one connection per request. The client sends one byte:
//! [`GET`] is answered with the 32-byte key, [`STOP`] with [`STOPPED`] once the
//! socket is gone.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const GET: u8 = b'G';
const STOP: u8 = b'S';
const STOPPED: u8 = b'K';
/// What the process prints once it's listening.
const READY: &[u8; 6] = b"ready\n";
const KEK_LEN: usize = 32;
/// The longest either side waits for the other.
const PATIENCE: Duration = Duration::from_secs(2);
/// How often the process compares the wall clock with the expiry (timers stop
/// while a laptop sleeps; the wall clock doesn't), and checks that its socket
/// is still there: without it nobody can reach the key, or tell it to stop.
const CLOCK_CHECK: Duration = Duration::from_secs(15);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The profile's socket in `dir`. Named by a hash, since a socket's whole path
/// may be only about 100 bytes long and a profile's name up to 200.
fn socket_path(dir: &Path, profile: &str) -> PathBuf {
    use sha2::Digest as _;
    let h = sha2::Sha256::digest(profile.as_bytes());
    dir.join(format!("{}.sock", hex::encode(&h[..8])))
}

/// Connect to the process at `path`. A socket nobody listens on is left from
/// one that was killed: it's deleted.
fn connect(path: &Path) -> Option<UnixStream> {
    match UnixStream::connect(path) {
        Ok(s) => {
            s.set_read_timeout(Some(PATIENCE)).ok()?;
            s.set_write_timeout(Some(PATIENCE)).ok()?;
            Some(s)
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::ConnectionRefused {
                let _ = std::fs::remove_file(path);
            }
            None
        }
    }
}

/// The key held for `profile`, if a process holds one.
pub fn get(dir: &Path, profile: &str) -> Option<Zeroizing<[u8; KEK_LEN]>> {
    let mut s = connect(&socket_path(dir, profile))?;
    s.write_all(&[GET]).ok()?;
    let mut kek = Zeroizing::new([0u8; KEK_LEN]);
    s.read_exact(kek.as_mut_slice()).ok()?;
    Some(kek)
}

/// Tell the process holding `profile`'s key to forget it and exit. Returns
/// whether there was one.
pub fn stop(dir: &Path, profile: &str) -> bool {
    stop_at(&socket_path(dir, profile))
}

fn stop_at(path: &Path) -> bool {
    let Some(mut s) = connect(path) else {
        return false;
    };
    let mut answer = [0u8; 1];
    s.write_all(&[STOP]).is_ok() && s.read_exact(&mut answer).is_ok() && answer[0] == STOPPED
}

/// [`stop`] for every profile.
pub fn stop_all(dir: &Path) {
    use std::os::unix::fs::FileTypeExt as _;
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|t| t.is_socket()) {
            stop_at(&entry.path());
        }
    }
}

/// Start a process that holds `kek` for `profile` until `expires_at` (Unix
/// seconds), in place of any that does now, and wait until it answers. `dir`
/// must exist, and be its owner's alone.
// Not waited for: it outlives this command, which exits right after.
#[allow(clippy::zombie_processes)]
pub fn start(dir: &Path, profile: &str, kek: &[u8], expires_at: u64) -> std::io::Result<()> {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};
    let path = socket_path(dir, profile);
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("__unlock-agent")
        .arg("--socket")
        .arg(&path)
        .arg("--expires-at")
        .arg(expires_at.to_string())
        // Nothing of this command's environment: it may hold the passphrase.
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Its own process group, so that Ctrl-C in this terminal isn't for it.
        .process_group(0);
    if let Some(home) = std::env::var_os("HOME") {
        cmd.env("HOME", home);
    }
    let mut child = cmd.spawn()?;
    let sent = match child.stdin.take() {
        Some(mut pipe) => pipe.write_all(kek),
        None => Err(std::io::Error::other("no pipe to it")),
    };
    let mut said = [0u8; READY.len()];
    let heard = match child.stdout.take() {
        // If it exits without saying it's ready, this ends too, with an error.
        Some(mut pipe) => pipe.read_exact(&mut said),
        None => Err(std::io::Error::other("no pipe from it")),
    };
    if sent.is_ok() && heard.is_ok() && said == *READY {
        return Ok(());
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(std::io::Error::other(format!(
        "the background process that keeps the profile unlocked didn't start (socket {})",
        path.display()
    )))
}

/// `bbk __unlock-agent`: take the key from stdin, listen, say so on stdout,
/// and serve until `expires_at`.
pub async fn run(socket: &Path, expires_at: u64) -> std::io::Result<()> {
    let mut kek = Zeroizing::new([0u8; KEK_LEN]);
    lock_in_ram(kek.as_slice());
    // Not `std::io::stdin()`, whose buffer would keep a copy.
    std::fs::File::open("/dev/stdin")?.read_exact(kek.as_mut_slice())?;
    let listener = listen(socket)?;
    std::io::stdout().write_all(READY)?;
    std::io::stdout().flush()?;
    serve(listener, socket, &kek, expires_at).await;
    Ok(())
}

/// Listen at `path`, after stopping the process that does now, if any.
fn listen(path: &Path) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt as _;
    stop_at(path);
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    // The directory already keeps others out; Linux checks this as well.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Answer requests until the unlock expires, someone says [`STOP`], or the
/// process is told to end. The socket is gone when this returns.
async fn serve(
    listener: tokio::net::UnixListener,
    path: &Path,
    kek: &Zeroizing<[u8; KEK_LEN]>,
    expires_at: u64,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::signal::unix::{signal, SignalKind};
    // Closing the terminal isn't locking the profile; logging out ends the
    // user's processes by other means.
    let mut hangup = signal(SignalKind::hangup()).ok();
    let mut terminate = signal(SignalKind::terminate()).ok();
    let own = socket_id(path);
    let mut asked_to_stop = None;
    loop {
        let left = expires_at.saturating_sub(now_secs());
        if left == 0 {
            break;
        }
        // Deleted (`~/.bbk` was, by hand), or another process's by now, which
        // is then not this one's to delete.
        if socket_id(path) != own {
            return;
        }
        let conn = tokio::select! {
            c = listener.accept() => c,
            () = tokio::time::sleep(Duration::from_secs(left).min(CLOCK_CHECK)) => continue,
            () = received(&mut hangup) => continue,
            () = received(&mut terminate) => break,
        };
        let Ok((mut conn, _)) = conn else {
            // Out of file descriptors, say: don't spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        // The socket's owner is whoever made it: this process's user.
        let theirs = conn.peer_cred().ok().map(|c| c.uid());
        if theirs.is_none() || theirs != own.map(|(uid, ..)| uid) || now_secs() >= expires_at {
            continue;
        }
        let mut request = [0u8; 1];
        let read = tokio::time::timeout(PATIENCE, conn.read_exact(&mut request)).await;
        match (read, request[0]) {
            (Ok(Ok(_)), GET) => {
                let _ = tokio::time::timeout(PATIENCE, conn.write_all(kek.as_slice())).await;
            }
            (Ok(Ok(_)), STOP) => {
                asked_to_stop = Some(conn);
                break;
            }
            _ => {}
        }
    }
    // The socket goes first, so that once the answer is out, another process
    // can listen in its place without this one deleting its socket.
    let _ = std::fs::remove_file(path);
    if let Some(mut conn) = asked_to_stop {
        let _ = tokio::time::timeout(PATIENCE, conn.write_all(&[STOPPED])).await;
    }
}

/// The socket file's owner, and what tells it from another at the same path.
fn socket_id(path: &Path) -> Option<(u32, u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::symlink_metadata(path).ok()?;
    Some((m.uid(), m.dev(), m.ino()))
}

/// Resolves when the signal arrives; never, if it couldn't be listened for.
async fn received(s: &mut Option<tokio::signal::unix::Signal>) {
    match s {
        Some(s) => {
            s.recv().await;
        }
        None => std::future::pending().await,
    }
}

/// Keep the key's page out of swap. Best effort: a limit may refuse it.
#[allow(unsafe_code)] // the crate denies unsafe_code; this is an audited exception
fn lock_in_ram(bytes: &[u8]) {
    // SAFETY: `mlock` only reads the address and the length, of a live slice.
    unsafe {
        libc::mlock(bytes.as_ptr().cast(), bytes.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new, empty directory with a short path (a socket's is limited), and
    /// never `~/.bbk`.
    fn scratch_dir() -> PathBuf {
        let d = Path::new("/tmp").join(format!("bbk-ua-{:08x}", rand::random::<u32>()));
        std::fs::create_dir(&d).unwrap();
        d
    }

    /// Serve `kek` for `profile` from a task in this process.
    fn spawn_agent(
        dir: &Path,
        profile: &str,
        kek: [u8; 32],
        ttl: u64,
    ) -> tokio::task::JoinHandle<()> {
        let path = socket_path(dir, profile);
        let listener = listen(&path).unwrap();
        tokio::spawn(
            async move { serve(listener, &path, &Zeroizing::new(kek), now_secs() + ttl).await },
        )
    }

    /// The blocking client calls, off the runtime's threads.
    async fn off<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        tokio::task::spawn_blocking(f).await.unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn it_hands_out_the_key_until_told_to_stop() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir();
        let task = spawn_agent(&dir, "alice", [7; 32], 600);
        let path = socket_path(&dir, "alice");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // More than once, and only for its profile.
        for _ in 0..2 {
            let d = dir.clone();
            assert_eq!(
                off(move || get(&d, "alice").map(|k| *k)).await,
                Some([7; 32])
            );
        }
        let d = dir.clone();
        assert!(off(move || get(&d, "bob").is_none() && !stop(&d, "bob")).await);

        let d = dir.clone();
        assert!(off(move || stop(&d, "alice")).await);
        task.await.unwrap();
        assert!(!path.exists());
        let d = dir.clone();
        assert!(off(move || get(&d, "alice").is_none() && !stop(&d, "alice")).await);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn it_forgets_the_key_when_the_unlock_expires() {
        let dir = scratch_dir();
        let task = spawn_agent(&dir, "alice", [7; 32], 1);
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("it exits on its own")
            .unwrap();
        assert!(!socket_path(&dir, "alice").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// It looks each time it wakes: here, woken by a connection.
    #[tokio::test(flavor = "multi_thread")]
    async fn it_exits_once_its_socket_is_gone() {
        let dir = scratch_dir();
        let task = spawn_agent(&dir, "alice", [7; 32], 600);
        let path = socket_path(&dir, "alice");
        let conn = off(move || {
            let s = connect(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            s
        })
        .await;
        drop(conn);
        tokio::time::timeout(CLOCK_CHECK + Duration::from_secs(5), task)
            .await
            .expect("it exits")
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_it_does_not_know_gets_nothing() {
        let dir = scratch_dir();
        let task = spawn_agent(&dir, "alice", [7; 32], 600);
        let path = socket_path(&dir, "alice");
        let answer = off(move || {
            let mut s = connect(&path).unwrap();
            s.write_all(b"x").unwrap();
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
            out
        })
        .await;
        assert!(answer.is_empty());
        let d = dir.clone();
        off(move || stop_all(&d)).await;
        task.await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_dead_socket_is_cleared_away() {
        let dir = scratch_dir();
        let path = socket_path(&dir, "alice");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        assert!(get(&dir, "alice").is_none());
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
