//! `bbk reset`: delete everything bbk keeps on this machine, for every
//! profile, so the CLI is as it was before its first login.
//!
//! That's each entry of [`ENTRIES`] under `~/.bbk`, and the unlock cache
//! wherever else it is (`$XDG_RUNTIME_DIR/bbk-agent`). Processes that hold
//! unlocked keys in memory are ended first. No profile is opened,
//! so it works without any passphrase, which is when it's most likely needed.
//! Anything else in `~/.bbk` wasn't made by bbk: it's named, and left alone.
//!
//! Files are overwritten before they're deleted, a best effort that SSDs and
//! copy-on-write filesystems may not honour (see [`crate::credstore::secure_delete`]).
//! Links are deleted, never followed, and a file with other hard links isn't
//! overwritten, so nothing outside these paths changes.
//!
//! Nothing changes on the server: the clients the profiles logged in as are
//! still valid until an admin revokes them.

use std::path::{Path, PathBuf};

/// Every file and directory bbk makes under `~/.bbk`, now or in any earlier
/// version, in the order `reset` deletes them: the unlock cache first, since
/// it opens profiles without a passphrase. A new one must be added here, or
/// `reset` leaves it behind.
pub const ENTRIES: &[&str] = &[
    "agent", // the unlock cache (files or sockets), where there's no private runtime directory
    "session.json", // the profile of the first versions, unencrypted
    "profiles", // <name>.json, and <name>.json.replaced-<time> from `login --replace`
    "share", // each profile's key store
    "resident", // resident files, and their index
    "domains", // each profile's default domain
    "sync",  // each profile's sync settings and lock
    "active", // which profile is active
];

/// What a reset would delete, found by looking, without opening anything.
#[derive(Debug, Default)]
pub struct Plan {
    /// `~/.bbk`.
    pub bbk: PathBuf,
    /// What to delete, in order: unlock caches outside `~/.bbk`, then the
    /// entries of [`ENTRIES`] that exist.
    pub targets: Vec<PathBuf>,
    /// The saved profiles, by name.
    pub profiles: Vec<String>,
    /// Profile files `login --replace` set aside.
    pub set_aside: usize,
    /// Cached unlock keys.
    pub unlock_keys: usize,
    /// Resident files.
    pub resident: usize,
    /// Profiles' key stores.
    pub key_stores: usize,
    /// What else is in `~/.bbk`. bbk didn't make it, so it's left alone.
    pub foreign: Vec<PathBuf>,
}

/// What a reset did.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Files overwritten and deleted.
    pub files: usize,
    /// Links deleted. What they pointed to wasn't touched.
    pub links: Vec<PathBuf>,
    /// What couldn't be deleted, and why.
    pub failed: Vec<(PathBuf, std::io::Error)>,
}

/// Whether `path` exists, as itself (a dangling link exists).
fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

/// Whether `path` is a directory, not a link to one.
fn real_dir(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_dir())
}

/// The names in a real directory (a link to one isn't listed: its contents
/// aren't deleted), sorted.
fn names(dir: &Path) -> Vec<String> {
    if !real_dir(dir) {
        return Vec::new();
    }
    listing(dir)
}

/// The regular files in a real directory (not links), by name, sorted: what
/// [`Plan`] counts.
fn files(dir: &Path) -> Vec<String> {
    names(dir)
        .into_iter()
        .filter(|n| dir.join(n).symlink_metadata().is_ok_and(|m| m.is_file()))
        .collect()
}

/// Whether an entry of an unlock cache stands for a key: a file with one, or
/// the socket of a process that holds one (see `crate::unlock_agent`).
fn holds_a_key(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| {
        #[cfg(unix)]
        if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) {
            return true;
        }
        m.is_file()
    })
}

/// The names in `dir`, or where it links to, sorted.
fn listing(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .map(|it| {
            it.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Why `bbk` (`~/.bbk`) mustn't be reset, if it mustn't: it's a link to the
/// home directory it's in, or to one above it. Then the entries of
/// [`ENTRIES`] would be the user's own (`~/sync`, `~/share`), not bbk's.
pub fn refusal(bbk: &Path) -> Option<String> {
    let real = bbk.canonicalize().ok()?;
    let home = bbk.parent()?.canonicalize().ok()?;
    home.starts_with(&real).then(|| {
        format!(
            "{} leads to {}, which holds your home directory; resetting it would delete \
             your own files. Nothing was deleted.",
            bbk.display(),
            real.display()
        )
    })
}

/// What resetting `bbk` (`~/.bbk`) and the unlock caches in `agent_dirs`
/// would delete.
pub fn plan(bbk: &Path, agent_dirs: &[PathBuf]) -> Plan {
    let mut p = Plan {
        bbk: bbk.to_path_buf(),
        ..Plan::default()
    };
    let mut caches = Vec::new();
    for d in agent_dirs {
        if !d.starts_with(bbk) && exists(d) && !p.targets.contains(d) {
            p.targets.push(d.clone());
            caches.push(d.clone());
        }
    }
    for e in ENTRIES {
        let path = bbk.join(e);
        if exists(&path) {
            p.targets.push(path);
        }
    }
    caches.push(bbk.join("agent"));

    for n in files(&bbk.join("profiles")) {
        if n.contains(".json.replaced-") {
            p.set_aside += 1;
        } else if let Some(stem) = n.strip_suffix(".json") {
            if crate::client::local_profile_name_problem(stem).is_none() {
                p.profiles.push(stem.to_string());
            }
        }
    }
    let legacy = bbk.join("session.json");
    if legacy.symlink_metadata().is_ok_and(|m| m.is_file())
        && !p.profiles.iter().any(|n| n == "default")
    {
        p.profiles.push("default".into());
        p.profiles.sort();
    }
    p.unlock_keys = caches
        .iter()
        .flat_map(|d| names(d).into_iter().map(move |n| (d, n)))
        .filter(|(d, n)| !n.starts_with('.') && holds_a_key(&d.join(n)))
        .count();
    p.resident = files(&bbk.join("resident"))
        .iter()
        .filter(|n| n.ends_with(".bbkr"))
        .count();
    p.key_stores = files(&bbk.join("share"))
        .iter()
        .filter(|n| n.ends_with(".json"))
        .count();
    // `~/.bbk` may be a link: what's where it points is listed.
    p.foreign = listing(bbk)
        .into_iter()
        .filter(|n| !ENTRIES.contains(&n.as_str()))
        .map(|n| bbk.join(n))
        .collect();
    p
}

impl Plan {
    /// Whether there's nothing to delete.
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// What will be deleted, and what can't be had back afterwards: shown
    /// before asking.
    pub fn describe(&self) -> String {
        let n =
            |k: usize, one: &str, many: &str| format!("{k} {}", if k == 1 { one } else { many });
        let mut lines = Vec::new();
        if !self.profiles.is_empty() {
            lines.push(format!(
                "{}: {}",
                n(self.profiles.len(), "profile", "profiles"),
                self.profiles.join(", ")
            ));
        }
        if self.set_aside > 0 {
            lines.push(format!(
                "{} set aside by `login --replace`",
                n(self.set_aside, "profile file", "profile files")
            ));
        }
        if self.unlock_keys > 0 {
            lines.push(n(
                self.unlock_keys,
                "cached unlock key",
                "cached unlock keys",
            ));
        }
        if self.resident > 0 {
            lines.push(format!(
                "{}, which only this machine can open",
                n(self.resident, "resident file", "resident files")
            ));
        }
        if self.key_stores > 0 {
            lines.push(format!(
                "{}: share identities, and the keys other clients sent",
                n(self.key_stores, "key store", "key stores")
            ));
        }
        let rest: Vec<&str> = [
            ("domains", "default domains"),
            ("sync", "sync settings"),
            ("active", "which profile is active"),
        ]
        .iter()
        .filter(|(e, _)| exists(&self.bbk.join(e)))
        .map(|(_, what)| *what)
        .collect();
        if !rest.is_empty() {
            lines.push(rest.join(", "));
        }
        let mut out = String::from(
            "`bbk reset` deletes everything bbk keeps on this machine, for every profile:\n",
        );
        for l in lines {
            out.push_str(&format!("  - {l}\n"));
        }
        let wheres: Vec<String> = self
            .targets
            .iter()
            .filter(|t| !t.starts_with(&self.bbk))
            .map(|t| t.display().to_string())
            .chain(
                self.targets
                    .iter()
                    .any(|t| t.starts_with(&self.bbk))
                    .then(|| self.bbk.display().to_string()),
            )
            .collect();
        out.push_str(&format!("in {}.\n", wheres.join(" and ")));
        if !self.foreign.is_empty() {
            out.push_str(&format!(
                "Left alone, since bbk didn't make them: {}.\n",
                display_list(&self.foreign)
            ));
        }
        out.push_str(
            "\nIt can't be undone. Resident files, and items sealed with a profile's client \
             master key (--external, --external-key, --cmk), won't open again: logging in \
             again makes a new key. Keys other clients sent you are gone too; they'd have \
             to send them again. Nothing changes on the server.\n",
        );
        out
    }
}

/// Paths, comma-separated.
fn display_list(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Delete what `plan` found, then `~/.bbk` itself if that leaves it empty.
/// It goes on past a failure, so as much as possible is gone; each one is in
/// [`Outcome::failed`].
pub fn execute(plan: &Plan) -> Outcome {
    let mut out = Outcome::default();
    for t in &plan.targets {
        wipe(t, &mut out);
    }
    // Empty and a directory of its own (not a link, nor a mount point such as
    // the Docker wrapper's volume, which can't be removed): then it goes too.
    if real_dir(&plan.bbk) && names(&plan.bbk).is_empty() {
        let _ = std::fs::remove_dir(&plan.bbk);
    }
    out
}

/// Delete `path` and, if it's a directory, everything in it: files
/// overwritten first, links deleted without being followed.
fn wipe(path: &Path, out: &mut Outcome) {
    let meta = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                out.failed.push((path.to_path_buf(), e));
            }
            return;
        }
    };
    let kind = meta.file_type();
    if kind.is_symlink() {
        // On Windows a link to a directory (or a junction, which std counts as
        // a link) is removed as a directory; neither call follows it.
        match std::fs::remove_file(path).or_else(|_| std::fs::remove_dir(path)) {
            Ok(()) => out.links.push(path.to_path_buf()),
            Err(e) => out.failed.push((path.to_path_buf(), e)),
        }
    } else if kind.is_dir() {
        match std::fs::read_dir(path) {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(entry) => wipe(&entry.path(), out),
                        Err(e) => out.failed.push((path.to_path_buf(), e)),
                    }
                }
            }
            Err(e) => {
                out.failed.push((path.to_path_buf(), e));
                return;
            }
        }
        if let Err(e) = std::fs::remove_dir(path) {
            out.failed.push((path.to_path_buf(), e));
        }
    } else {
        match crate::credstore::secure_delete_no_follow(path) {
            Ok(()) => out.files += 1,
            Err(e) => out.failed.push((path.to_path_buf(), e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new, empty directory under the system temp dir: never `~/.bbk`.
    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bbk-reset-{tag}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn put(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    /// A `~/.bbk` with something in every entry, and a runtime unlock cache.
    fn populated(root: &Path) -> (PathBuf, PathBuf) {
        let bbk = root.join(".bbk");
        let runtime = root.join("run").join("bbk-agent");
        put(&bbk.join("profiles/alice.json"), b"{}");
        put(&bbk.join("profiles/ops@corp.json"), b"{}");
        put(&bbk.join("profiles/alice.json.replaced-1700000000"), b"{}");
        put(&bbk.join("profiles/.alice.json.1.0.tmp"), b"{");
        put(&bbk.join("session.json"), b"{\"token\":\"plaintext\"}");
        put(&bbk.join("active"), b"alice");
        put(&bbk.join("domains/alice"), b"~alice");
        put(&bbk.join("agent/alice"), b"{}");
        put(&runtime.join("ops@corp"), b"{}");
        put(&bbk.join("resident/index.json"), b"{}");
        put(
            &bbk.join(format!("resident/{}.bbkr", "ab".repeat(16))),
            b"ciphertext",
        );
        put(&bbk.join("share/alice.json"), b"sealed");
        put(&bbk.join("sync/alice.json"), b"{}");
        put(&bbk.join("sync/alice.lock"), b"");
        (bbk, runtime)
    }

    #[test]
    fn it_finds_everything_bbk_keeps_and_nothing_else() {
        let root = scratch("plan");
        let (bbk, runtime) = populated(&root);
        put(&bbk.join("notes.txt"), b"the user's own");
        let p = plan(&bbk, &[runtime.clone(), bbk.join("agent")]);
        assert_eq!(p.profiles, ["alice", "default", "ops@corp"]);
        assert_eq!(p.set_aside, 1);
        assert_eq!(p.unlock_keys, 2);
        assert_eq!(p.resident, 1);
        assert_eq!(p.key_stores, 1);
        assert_eq!(p.foreign, [bbk.join("notes.txt")]);
        // The unlock caches first; ~/.bbk/agent only once.
        assert_eq!(p.targets[0], runtime);
        assert_eq!(p.targets[1], bbk.join("agent"));
        assert_eq!(p.targets.len(), 1 + ENTRIES.len());
        let d = p.describe();
        for want in [
            "3 profiles: alice, default, ops@corp",
            "1 profile file set aside",
            "2 cached unlock keys",
            "1 resident file,",
            "1 key store:",
            "default domains, sync settings, which profile is active",
            "Left alone, since bbk didn't make them",
            "can't be undone",
        ] {
            assert!(d.contains(want), "{want:?} missing from:\n{d}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn nothing_there_is_nothing_to_do() {
        let root = scratch("empty");
        let p = plan(&root.join(".bbk"), &[root.join("run/bbk-agent")]);
        assert!(p.is_empty());
        let out = execute(&p);
        assert_eq!((out.files, out.links.len(), out.failed.len()), (0, 0, 0));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn it_deletes_all_of_it_and_then_bbk_itself() {
        let root = scratch("wipe");
        let (bbk, runtime) = populated(&root);
        let p = plan(&bbk, std::slice::from_ref(&runtime));
        let out = execute(&p);
        assert!(out.failed.is_empty(), "{:?}", out.failed);
        assert_eq!(out.files, 14);
        assert!(!exists(&runtime), "the runtime unlock cache is gone");
        assert!(!exists(&bbk), "an empty ~/.bbk goes too");
        assert!(exists(&root.join("run")), "but not the runtime directory");
        assert!(plan(&bbk, &[runtime]).is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn what_bbk_didnt_make_stays() {
        let root = scratch("foreign");
        let (bbk, runtime) = populated(&root);
        put(&bbk.join("notes.txt"), b"the user's own");
        let out = execute(&plan(&bbk, &[runtime]));
        assert!(out.failed.is_empty(), "{:?}", out.failed);
        assert_eq!(
            std::fs::read(bbk.join("notes.txt")).unwrap(),
            b"the user's own"
        );
        assert_eq!(names(&bbk), ["notes.txt"]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Links in `~/.bbk`, to a file or a directory, are deleted; what they
    /// point to isn't touched, and isn't counted as bbk's.
    #[cfg(unix)]
    #[test]
    fn links_are_deleted_not_followed() {
        use std::os::unix::fs::symlink;
        let root = scratch("links");
        let (bbk, runtime) = populated(&root);
        let elsewhere = root.join("elsewhere");
        put(&elsewhere.join("thesis.txt"), b"years of work");
        put(&elsewhere.join("a.bbkr"), b"not bbk's");
        symlink(elsewhere.join("thesis.txt"), bbk.join("profiles/bob.json")).unwrap();
        std::fs::remove_dir_all(bbk.join("resident")).unwrap();
        symlink(&elsewhere, bbk.join("resident")).unwrap();
        std::fs::hard_link(elsewhere.join("thesis.txt"), bbk.join("share/bob.json")).unwrap();

        let p = plan(&bbk, &[runtime]);
        assert_eq!(
            p.profiles,
            ["alice", "default", "ops@corp"],
            "a link isn't a profile"
        );
        assert_eq!(p.resident, 0, "a linked directory's contents aren't bbk's");
        let out = execute(&p);
        assert!(out.failed.is_empty(), "{:?}", out.failed);
        assert_eq!(out.links.len(), 2);
        assert!(!exists(&bbk), "everything in ~/.bbk is gone");
        assert_eq!(names(&elsewhere), ["a.bbkr", "thesis.txt"]);
        assert_eq!(
            std::fs::read(elsewhere.join("thesis.txt")).unwrap(),
            b"years of work"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A `~/.bbk` that's a link to the home directory, or above it, isn't
    /// reset: its entries would be the user's own.
    #[cfg(unix)]
    #[test]
    fn a_bbk_leading_to_home_is_refused() {
        let root = scratch("home-link");
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        assert_eq!(refusal(&home.join(".bbk")), None, "no ~/.bbk yet");
        std::fs::create_dir(home.join(".bbk")).unwrap();
        assert_eq!(refusal(&home.join(".bbk")), None, "a directory of its own");
        std::fs::remove_dir(home.join(".bbk")).unwrap();
        for target in [&home, &root] {
            std::os::unix::fs::symlink(target, home.join(".bbk")).unwrap();
            let why = refusal(&home.join(".bbk")).expect("refused");
            assert!(why.contains("home directory"), "{why}");
            std::fs::remove_file(home.join(".bbk")).unwrap();
        }
        std::fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), home.join(".bbk")).unwrap();
        assert_eq!(
            refusal(&home.join(".bbk")),
            None,
            "a link to a directory of its own"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A `~/.bbk` that's a link: what bbk keeps where it points is deleted,
    /// and the link and the directory stay.
    #[cfg(unix)]
    #[test]
    fn a_linked_bbk_is_emptied_not_removed() {
        let root = scratch("linked-bbk");
        let (real, runtime) = populated(&root.join("real"));
        let bbk = root.join(".bbk");
        std::os::unix::fs::symlink(&real, &bbk).unwrap();
        let p = plan(&bbk, &[runtime]);
        assert_eq!(p.profiles.len(), 3);
        let out = execute(&p);
        assert!(out.failed.is_empty(), "{:?}", out.failed);
        assert!(bbk.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(names(&real).is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
