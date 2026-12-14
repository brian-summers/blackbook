//! `bbk unlock` and `bbk lock`, run for real against a saved profile in a
//! throwaway home directory: where the key goes, that it opens the profile
//! without the passphrase, and that nothing on disk does.
//!
//! Unix only. There `$HOME` decides where `~/.bbk` is; on Windows the profile
//! directory can't be redirected, so a test would use the real one (the
//! sealing itself is unit-tested in `credstore.rs`).
#![cfg(unix)]

use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PASSPHRASE: &str = "fixture passphrase";

/// A profile sealed under [`PASSPHRASE`]: no credentials, a made-up client
/// master key, and a server nothing here contacts.
const PROFILE: &str = r#"{"v":2,"enc":"argon2id-aes256gcm","salt":"oLDzalG2nYAKSphrcohWRQ==","m_cost":65536,"t_cost":3,"p_cost":1,"ct":"GMXtdTga0GJD4PqVKc4SpAxz7HZHiXESpdQ8Jy4YwdWlanqEhBIwR7QftttQuo0JKRojP9r2VPj71thriGBkf3zBSRxtB1v82Ox2tfWccgskI6D7bWW/aw8DiCBp+KACDla9AI7447Sbp7JWU8wxvij8zMgNo60OLuXmnYjGR4Q7iK45zis9cGMCwsIK5MttLxBxEZIX+GrJbtfugqsYEdmOksn/b02g/4X+"}"#;

struct Home(PathBuf);

impl Home {
    /// A home directory holding the profile `alice`. Its path is short: the
    /// path of a socket in it may only be about 100 bytes.
    fn new() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        // Tests start together, and some clocks tick only every microsecond:
        // the time alone doesn't tell two homes apart.
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let home = Path::new("/tmp").join(format!("bbk-t{}-{n}-{nanos:x}", std::process::id()));
        std::fs::create_dir(&home).expect("a home of its own");
        std::fs::create_dir_all(home.join(".bbk/profiles")).unwrap();
        std::fs::write(home.join(".bbk/profiles/alice.json"), PROFILE).unwrap();
        Home(home)
    }

    fn agent_dir(&self) -> PathBuf {
        self.0.join(".bbk/agent")
    }

    fn bbk(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bbk"))
            .args(["-P", "alice"])
            .args(args)
            .env_clear()
            .env("HOME", &self.0)
            .env("BLACKBOOK_NO_PROMPT", "1")
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn unlock(&self, env: &[(&str, &str)]) {
        let mut env = env.to_vec();
        env.push(("BLACKBOOK_PASSPHRASE", PASSPHRASE));
        ok(&self.bbk(&["unlock", "--ttl-minutes", "5"], &env));
    }

    /// Whether a command opens the profile with no passphrase to go by.
    fn opens(&self, env: &[(&str, &str)]) -> bool {
        self.bbk(&["crypto", "hash", "--cmk", "--text", "x"], env)
            .status
            .success()
    }

    /// What the unlock cache holds: each name, and whether it's a socket.
    fn cached(&self) -> Vec<(String, bool)> {
        std::fs::read_dir(self.agent_dir())
            .into_iter()
            .flatten()
            .map(|e| {
                let e = e.unwrap();
                let name = e.file_name().to_string_lossy().into_owned();
                (name, e.file_type().unwrap().is_socket())
            })
            .collect()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        // End the process an unlock left, if a test failed before it did.
        self.bbk(&["lock"], &[]);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ok(o: &Output) {
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

/// In a container the key goes in a sealed file instead.
fn in_container() -> bool {
    Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
}

#[test]
fn an_unlocked_key_is_in_no_file() {
    if in_container() {
        return;
    }
    let home = Home::new();
    assert!(!home.opens(&[]), "locked to begin with");

    home.unlock(&[]);
    assert!(home.opens(&[]) && home.opens(&[]));
    let cached = home.cached();
    assert!(matches!(&cached[..], [(_, true)]), "{cached:?}");
    let mode = std::fs::metadata(home.agent_dir())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);

    // A copy of ~/.bbk taken now, with the profile unlocked, is inert.
    let copy = Home::new();
    ok(&Command::new("cp")
        .args(["-R", "-p"])
        .arg(home.0.join(".bbk/profiles"))
        .arg(copy.0.join(".bbk"))
        .output()
        .unwrap());
    assert!(!copy.opens(&[]));

    // Unlocking again replaces the process rather than adding one.
    home.unlock(&[]);
    assert!(home.opens(&[]));
    assert_eq!(home.cached().len(), 1);

    ok(&home.bbk(&["lock"], &[]));
    assert!(!home.opens(&[]));
    assert!(home.cached().is_empty(), "{:?}", home.cached());
}

#[test]
fn reset_ends_the_process_holding_the_key() {
    if in_container() {
        return;
    }
    let home = Home::new();
    home.unlock(&[]);
    ok(&home.bbk(&["reset", "-y"], &[]));
    assert!(!home.0.join(".bbk").exists());
    // The profile back in place, nothing remembers its key.
    std::fs::create_dir_all(home.0.join(".bbk/profiles")).unwrap();
    std::fs::write(home.0.join(".bbk/profiles/alice.json"), PROFILE).unwrap();
    assert!(!home.opens(&[]));
}

#[test]
fn a_key_an_older_version_left_in_a_file_is_deleted_not_used() {
    let home = Home::new();
    // The key itself, as 0.5.1 and older stored it: expired long ago, and not.
    for expires_at in [1, u64::MAX / 2] {
        std::fs::create_dir_all(home.agent_dir()).unwrap();
        let path = home.agent_dir().join("alice");
        std::fs::write(
            &path,
            format!(r#"{{"kek":"AAAA","expires_at":{expires_at}}}"#),
        )
        .unwrap();
        ok(&home.bbk(&["profile", "ls"], &[]));
        assert!(!path.exists());
    }
}

#[test]
fn a_private_runtime_directory_is_used_when_there_is_one() {
    let home = Home::new();
    let rt = home.0.join("run");
    std::fs::create_dir(&rt).unwrap();
    std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).unwrap();
    let env = [("XDG_RUNTIME_DIR", rt.to_str().unwrap())];
    home.unlock(&env);
    assert!(home.opens(&env));
    assert!(rt.join("bbk-agent/alice").is_file());
    assert!(home.cached().is_empty());
    ok(&home.bbk(&["lock"], &env));
    assert!(!home.opens(&env) && !rt.join("bbk-agent/alice").exists());
}
