//! The courier's folders on the Mac.
//!
//! Private to the dedicated `courier` user (all 0700, under
//! `~courier/.local/share/grid/courier/`, C-2):
//! - `done/<id>-<UTC>/`: published, with `result.txt`;
//! - `blocked/<id>-<UTC>/`: refused, with `report.txt`;
//! - `failed/<id>-<UTC>/`: an error (network, gh, bad bundle), with `error.txt`;
//! - `work/`: scratch repositories, removed after each run;
//! - `published.log` and `published.head`: the append-only, hash-chained log
//!   and its anchor (C-4);
//! - `FROZEN`: present = the courier refuses every run until a human checks
//!   it and deletes it (a private-list hit, a log that could not be written);
//! - `alerts.log`: the alert hook's record (ntfy later, D-089);
//! - `watchdog-waiver`: an optional, short, human-written waiver of the FLYNN
//!   LIVES freshness check (bootstrap only);
//! - `watchdog-pin`: what the courier last verified about FLYNN LIVES and its
//!   ledger (W-1a, N-3);
//! - `held/<UTC>/`: courier-owned copies of every request of a batch that
//!   froze the courier, with the findings (for Joshua; never shown to agents);
//! - `courier.lock`: one run at a time.
//!
//! Shared with Joshua's user (production: `/Users/Shared/grid-courier`):
//! - `inbox/` (mode 1730, group staff): agents drop `<id>.bundle`, then
//!   `<id>.toml` (write it as `.<id>.toml.tmp` and rename it). They can add
//!   files but cannot list the folder;
//! - `status.txt` (0644): the only output the agents' user can read.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const ROOT_SUBDIR: &str = ".local/share/grid/courier";
/// The folder Joshua's user shares with the courier (inbox and status only).
pub const SHARED_DIR: &str = "/Users/Shared/grid-courier";

#[derive(Clone, Debug)]
pub struct Layout {
    pub root: PathBuf,
    /// Holds `inbox/` and `status.txt`.
    pub shared: PathBuf,
}

impl Layout {
    /// Everything under `home` (tests, and `verify-log`).
    pub fn under_home(home: &Path) -> Layout {
        let root = home.join(ROOT_SUBDIR);
        Layout {
            shared: root.join("shared"),
            root,
        }
    }

    /// The real thing: private folders in the courier's home, the inbox in
    /// [`SHARED_DIR`].
    pub fn production(home: &Path) -> Layout {
        Layout {
            root: home.join(ROOT_SUBDIR),
            shared: PathBuf::from(SHARED_DIR),
        }
    }

    pub fn inbox(&self) -> PathBuf {
        self.shared.join("inbox")
    }
    pub fn status(&self) -> PathBuf {
        self.shared.join("status.txt")
    }
    pub fn frozen(&self) -> PathBuf {
        self.root.join("FROZEN")
    }
    pub fn alerts(&self) -> PathBuf {
        self.root.join("alerts.log")
    }
    pub fn waiver(&self) -> PathBuf {
        self.root.join("watchdog-waiver")
    }
    pub fn pin(&self) -> PathBuf {
        self.root.join("watchdog-pin")
    }
    /// Courier-owned copies of a frozen batch (C-1, N-1, N-8).
    pub fn held(&self) -> PathBuf {
        self.root.join("held")
    }
    pub fn done(&self) -> PathBuf {
        self.root.join("done")
    }
    pub fn blocked(&self) -> PathBuf {
        self.root.join("blocked")
    }
    pub fn failed(&self) -> PathBuf {
        self.root.join("failed")
    }
    pub fn work(&self) -> PathBuf {
        self.root.join("work")
    }
    pub fn log(&self) -> PathBuf {
        self.root.join("published.log")
    }
    pub fn lock(&self) -> PathBuf {
        self.root.join("courier.lock")
    }

    /// Create every folder (0700) and refuse folders others can write to.
    /// The shared folder and the inbox may be created 0700 here (tests); the
    /// setup script gives them their shared modes. Either way the inbox
    /// must pass [`check_inbox`].
    pub fn ensure(&self) -> Result<(), String> {
        for d in [
            self.root.clone(),
            self.done(),
            self.blocked(),
            self.failed(),
            self.work(),
            self.held(),
            self.shared.clone(),
        ] {
            make_private_dir(&d)?;
        }
        let inbox = self.inbox();
        if fs::symlink_metadata(&inbox).is_err() {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&inbox)
                .map_err(|e| format!("cannot create {}: {e}", inbox.display()))?;
        }
        check_inbox(&inbox, current_uid(&self.root)?)
    }
}

/// Groups every macOS account is in: wheel (0), staff (20), everyone (12).
pub const BROAD_GIDS: [u32; 3] = [0, 12, 20];

/// The inbox: a real folder owned by the courier, no access for others, not
/// listable by the group; group write (agents dropping requests) only with
/// the sticky bit, so nobody but the courier can rename or delete what
/// someone else dropped.
pub fn check_inbox(d: &Path, uid: u32) -> Result<(), String> {
    check_inbox_groups(d, uid, &BROAD_GIDS)
}

/// [`check_inbox`] with the list of refused groups given.
pub fn check_inbox_groups(d: &Path, uid: u32, broad: &[u32]) -> Result<(), String> {
    let md = fs::symlink_metadata(d).map_err(|e| format!("cannot stat {}: {e}", d.display()))?;
    if !md.file_type().is_dir() {
        return Err(format!("{} is not a directory", d.display()));
    }
    if md.uid() != uid {
        return Err(format!("{} is not owned by the courier", d.display()));
    }
    let mode = md.permissions().mode();
    if mode & 0o007 != 0 || mode & 0o040 != 0 {
        return Err(format!(
            "{} is readable or usable by others (want mode 1730)",
            d.display()
        ));
    }
    if mode & 0o020 != 0 && mode & 0o1000 == 0 {
        return Err(format!(
            "{} is group-writable without the sticky bit (want mode 1730)",
            d.display()
        ));
    }
    // N-11: the group that may drop requests is `grid-agents` (Joshua's user
    // only), never a group every account is in.
    if mode & 0o020 != 0 && broad.contains(&md.gid()) {
        return Err(format!(
            "{} is writable by a group every account is in (want group grid-agents)",
            d.display()
        ));
    }
    Ok(())
}

/// `mkdir -p` with 0700 for what it creates; an existing folder must be a real
/// directory (not a symlink) owned by this user and not writable by others.
pub fn make_private_dir(d: &Path) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(d)
        .map_err(|e| format!("cannot create {}: {e}", d.display()))?;
    let md = fs::symlink_metadata(d).map_err(|e| format!("cannot stat {}: {e}", d.display()))?;
    if !md.file_type().is_dir() {
        return Err(format!("{} is not a directory", d.display()));
    }
    if md.uid() != current_uid(d)? {
        return Err(format!("{} is not owned by you", d.display()));
    }
    if md.permissions().mode() & 0o022 != 0 {
        return Err(format!("{} is writable by group or others", d.display()));
    }
    Ok(())
}

/// The uid of this process, read from a file it just created (no libc).
pub fn current_uid(scratch_dir: &Path) -> Result<u32, String> {
    let probe = scratch_dir.join(format!(".uid-probe-{}", std::process::id()));
    let f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe);
    let uid = match f {
        Ok(f) => f.metadata().map(|m| m.uid()),
        Err(e) => Err(e),
    };
    let _ = fs::remove_file(&probe);
    uid.map_err(|e| format!("cannot probe {}: {e}", scratch_dir.display()))
}

/// Write a new private file (0600), refusing to follow or replace anything.
pub fn write_new_private(p: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| format!("cannot create {}: {e}", p.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", p.display()))
}

/// A regular file (not a symlink, not a device), at most `max` bytes, read once.
pub fn read_regular(p: &Path, max: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    // O_NONBLOCK: opening a FIFO (an agent can make one in the inbox) must
    // not wait for a writer; fstat then refuses it (N-4).
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NONBLOCK)
        .open(p)
        .map_err(|e| format!("cannot open {}: {e}", p.display()))?;
    let md = f
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", p.display()))?;
    if !md.file_type().is_file() {
        return Err(format!("{} is not a regular file", p.display()));
    }
    // A hard link could make a file the agents cannot read (the private
    // list, the log) appear in the inbox under a request's name.
    if md.nlink() != 1 {
        return Err(format!("{} has more than one hard link", p.display()));
    }
    // Read at most one byte more than allowed: a file that grows after the
    // stat still cannot exceed the limit unnoticed.
    let mut buf = Vec::with_capacity(md.len().min(max) as usize);
    f.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", p.display()))?;
    if buf.len() as u64 > max {
        return Err(format!("{} is larger than {max} bytes", p.display()));
    }
    Ok(buf)
}

/// `O_NOFOLLOW` (open fails on a symlink). The value differs by platform:
/// macOS 0x0100, Linux 0o400000 (x86_64 and aarch64; no libc dependency).
#[cfg(target_os = "macos")]
pub const O_NOFOLLOW: i32 = 0x0100;
#[cfg(not(target_os = "macos"))]
pub const O_NOFOLLOW: i32 = 0o400_000;
/// `O_NONBLOCK`: macOS 0x0004, Linux 0o4000.
#[cfg(target_os = "macos")]
pub const O_NONBLOCK: i32 = 0x0004;
#[cfg(not(target_os = "macos"))]
pub const O_NONBLOCK: i32 = 0o4000;

/// `O_NOFOLLOW | O_NONBLOCK` as one constant. The two bits are disjoint, so
/// `|`, `^` and `+` all give this value and a mutation test cannot tell them
/// apart; a unit test ties the constant to its two parts instead.
#[cfg(target_os = "macos")]
pub const O_NOFOLLOW_NONBLOCK: i32 = 0x0104;
#[cfg(not(target_os = "macos"))]
pub const O_NOFOLLOW_NONBLOCK: i32 = 0o404_000;

/// Refuse a file that group or others can write (someone else could change
/// what the courier trusts). `what` names it in the error.
pub fn check_not_shared_writable(p: &Path, what: &str) -> Result<(), String> {
    let md = fs::metadata(p).map_err(|e| format!("{what} {}: {e}", p.display()))?;
    if md.permissions().mode() & 0o022 != 0 {
        return Err(format!(
            "{what} {} is writable by group or others",
            p.display()
        ));
    }
    Ok(())
}

/// A file only the courier may touch (C-2, C-5): opened without following a
/// symlink, a regular file with one link, owned by `uid`, mode 0600 or
/// tighter. Returns the open file. `what` names it in the error; the
/// content is never part of an error.
pub fn open_private_file(p: &Path, uid: u32, what: &str) -> Result<fs::File, String> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NONBLOCK)
        .open(p)
        .map_err(|e| format!("{what} {}: {e}", p.display()))?;
    let md = f
        .metadata()
        .map_err(|e| format!("{what} {}: {e}", p.display()))?;
    if !md.file_type().is_file() || md.nlink() != 1 {
        return Err(format!(
            "{what} {} is not a plain file with one link",
            p.display()
        ));
    }
    if md.uid() != uid {
        return Err(format!(
            "{what} {} is not owned by the courier",
            p.display()
        ));
    }
    if md.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{what} {} is readable or writable by group or others (chmod 600 it)",
            p.display()
        ));
    }
    Ok(f)
}

/// [`open_private_file`] when the file exists; Ok(false) when it does not.
pub fn check_private_if_present(p: &Path, uid: u32, what: &str) -> Result<bool, String> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => open_private_file(p, uid, what).map(|_| true),
    }
}

/// A folder only the courier may use: a real directory owned by `uid`,
/// mode 0700 or tighter.
pub fn check_private_dir(d: &Path, uid: u32, what: &str) -> Result<(), String> {
    let md = fs::symlink_metadata(d).map_err(|e| format!("{what} {}: {e}", d.display()))?;
    if !md.file_type().is_dir() {
        return Err(format!("{what} {} is not a directory", d.display()));
    }
    if md.uid() != uid {
        return Err(format!(
            "{what} {} is not owned by the courier",
            d.display()
        ));
    }
    if md.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{what} {} is open to group or others (chmod 700 it)",
            d.display()
        ));
    }
    Ok(())
}

/// Replace `p` atomically with `bytes` (a 0600 temporary file next to it,
/// synced, then renamed over it).
pub fn replace_private(p: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write;
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("bad file name")?;
    let tmp = p.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
    let done = f
        .write_all(bytes)
        .and_then(|()| f.set_permissions(fs::Permissions::from_mode(mode)))
        .and_then(|()| f.sync_all())
        .and_then(|()| fs::rename(&tmp, p));
    if let Err(e) = done {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", p.display()));
    }
    Ok(())
}

/// A fresh, unused directory `<parent>/<name>` (suffix `-2`, `-3`, ... if taken).
pub fn fresh_dir(parent: &Path, name: &str) -> Result<PathBuf, String> {
    for n in 1..1000 {
        let p = if n == 1 {
            parent.join(name)
        } else {
            parent.join(format!("{name}-{n}"))
        };
        match fs::DirBuilder::new().mode(0o700).create(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create {}: {e}", p.display())),
        }
    }
    Err(format!("no free directory name for {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = crate::test_dir(&format!("courier-layout-{tag}"));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn layout_paths_and_private_dirs() {
        let home = tmp("home");
        fs::create_dir_all(&home).unwrap();
        let l = Layout::under_home(&home);
        assert_eq!(l.root, home.join(".local/share/grid/courier"));
        assert_eq!(l.shared, l.root.join("shared"));
        assert_eq!(l.inbox(), l.shared.join("inbox"));
        assert_eq!(l.status(), l.shared.join("status.txt"));
        assert_eq!(l.frozen(), l.root.join("FROZEN"));
        assert_eq!(l.alerts(), l.root.join("alerts.log"));
        assert_eq!(l.waiver(), l.root.join("watchdog-waiver"));
        let p = Layout::production(Path::new("/private/var/courier"));
        assert_eq!(
            p.root,
            Path::new("/private/var/courier/.local/share/grid/courier")
        );
        assert_eq!(p.inbox(), Path::new("/Users/Shared/grid-courier/inbox"));
        assert_eq!(
            p.status(),
            Path::new("/Users/Shared/grid-courier/status.txt")
        );
        assert_eq!(l.done(), l.root.join("done"));
        assert_eq!(l.blocked(), l.root.join("blocked"));
        assert_eq!(l.failed(), l.root.join("failed"));
        assert_eq!(l.work(), l.root.join("work"));
        assert_eq!(l.log(), l.root.join("published.log"));
        assert_eq!(l.lock(), l.root.join("courier.lock"));
        l.ensure().unwrap();
        for d in [l.inbox(), l.done(), l.blocked(), l.failed(), l.work()] {
            let m = fs::metadata(&d).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o700, "{}", d.display());
        }
        // A folder others can write is refused.
        fs::set_permissions(l.done(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            l.ensure()
                .unwrap_err()
                .contains("writable by group or others")
        );
        fs::set_permissions(l.done(), fs::Permissions::from_mode(0o700)).unwrap();
        // The inbox: 1730 (the shared mode) and 0700 are fine, nothing looser.
        let uid = current_uid(&l.root).unwrap();
        for (mode, ok) in [
            (0o1730, true),
            (0o700, true),
            (0o730, false),
            (0o1770, false),
            (0o1731, false),
            (0o1734, false),
            (0o704, false),
        ] {
            fs::set_permissions(l.inbox(), fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                check_inbox_groups(&l.inbox(), uid, &[]).is_ok(),
                ok,
                "{mode:o}"
            );
        }
        // N-11: group-writable only for a group that not every account is in.
        fs::set_permissions(l.inbox(), fs::Permissions::from_mode(0o1730)).unwrap();
        let gid = fs::metadata(l.inbox()).unwrap().gid();
        assert!(
            check_inbox_groups(&l.inbox(), uid, &[gid])
                .unwrap_err()
                .contains("every account")
        );
        assert_eq!(
            check_inbox(&l.inbox(), uid).is_ok(),
            !BROAD_GIDS.contains(&gid)
        );
        fs::set_permissions(l.inbox(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            check_inbox_groups(&l.inbox(), uid, &[gid]).is_ok(),
            "not group-writable"
        );
        assert!(l.ensure().is_ok());
        fs::set_permissions(l.inbox(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            check_inbox(&l.inbox(), uid + 1)
                .unwrap_err()
                .contains("not owned")
        );
        assert!(check_inbox(&l.root.join("missing"), uid).is_err());
        assert!(
            check_inbox(&l.log(), uid).is_err(),
            "a missing file is not an inbox"
        );
        fs::write(l.root.join("plain"), b"x").unwrap();
        assert!(
            check_inbox(&l.root.join("plain"), uid)
                .unwrap_err()
                .contains("not a directory")
        );
        // A symlink in place of a folder is refused.
        fs::remove_dir(l.failed()).unwrap();
        std::os::unix::fs::symlink(l.done(), l.failed()).unwrap();
        assert!(l.ensure().unwrap_err().contains("not a directory"));
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn private_files_are_new_0600_and_never_replace() {
        let d = tmp("files");
        fs::create_dir_all(&d).unwrap();
        let p = d.join("r.txt");
        write_new_private(&p, b"hello").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"hello");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_new_private(&p, b"again").is_err());
        assert_eq!(read_regular(&p, 5).unwrap(), b"hello");
        assert_eq!(read_regular(&p, 100).unwrap(), b"hello");
        assert!(read_regular(&p, 4).unwrap_err().contains("larger than"));
        let link = d.join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(
            read_regular(&link, 100).is_err(),
            "symlinks are not followed"
        );
        assert!(read_regular(&d, 100).is_err(), "directories are refused");
        // N-4: a FIFO is refused at once, not waited on.
        let fifo = d.join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let t = std::time::Instant::now();
        assert!(
            read_regular(&fifo, 100)
                .unwrap_err()
                .contains("not a regular file")
        );
        assert!(open_private_file(&fifo, current_uid(&d).unwrap(), "x").is_err());
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        fs::remove_file(&fifo).unwrap();
        assert!(read_regular(&d.join("missing"), 100).is_err());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o622)).unwrap();
        assert!(
            check_not_shared_writable(&p, "list")
                .unwrap_err()
                .contains("writable")
        );
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(check_not_shared_writable(&p, "list").is_ok());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o602)).unwrap();
        assert!(check_not_shared_writable(&p, "list").is_err());
        assert!(check_not_shared_writable(&d.join("missing"), "list").is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn open_flags_are_nofollow_and_nonblock() {
        assert_eq!(O_NOFOLLOW & O_NONBLOCK, 0, "disjoint bits");
        assert_eq!(O_NOFOLLOW_NONBLOCK, O_NOFOLLOW | O_NONBLOCK);
    }

    #[test]
    fn private_files_and_dirs_are_owner_only() {
        let d = tmp("private");
        fs::create_dir_all(&d).unwrap();
        let uid = current_uid(&d).unwrap();
        let p = d.join("list.txt");
        fs::write(&p, b"secret-content-xyz").unwrap();
        for (mode, ok) in [
            (0o600, true),
            (0o400, true),
            (0o640, false),
            (0o604, false),
            (0o610, false),
        ] {
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            let r = open_private_file(&p, uid, "list");
            assert_eq!(r.is_ok(), ok, "{mode:o}");
            if let Err(e) = r {
                assert!(
                    e.contains("chmod 600") && !e.contains("secret-content"),
                    "{e}"
                );
            }
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            open_private_file(&p, uid + 1, "list")
                .unwrap_err()
                .contains("not owned")
        );
        let link = d.join("link.txt");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(
            open_private_file(&link, uid, "list").is_err(),
            "no symlinks"
        );
        let hard = d.join("hard.txt");
        fs::hard_link(&p, &hard).unwrap();
        assert!(
            open_private_file(&p, uid, "list")
                .unwrap_err()
                .contains("one link")
        );
        assert!(read_regular(&hard, 100).unwrap_err().contains("hard link"));
        fs::remove_file(&hard).unwrap();
        assert!(open_private_file(&d, uid, "list").is_err(), "a folder");
        assert!(!check_private_if_present(&d.join("none"), uid, "x").unwrap());
        assert!(check_private_if_present(&p, uid, "x").unwrap());
        assert!(check_private_if_present(&link, uid, "x").is_err());
        // Only "not there" means absent: a path that cannot even be looked
        // at (under a file: ENOTDIR) is an error, not a missing file.
        let e = check_private_if_present(&p.join("x"), uid, "ids").unwrap_err();
        assert!(e.starts_with("ids "), "{e}");
        // Folders.
        let sub = d.join("sub");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check_private_dir(&sub, uid, "gh").is_ok());
        assert!(
            check_private_dir(&sub, uid + 1, "gh")
                .unwrap_err()
                .contains("not owned")
        );
        for m in [0o750, 0o701, 0o710] {
            fs::set_permissions(&sub, fs::Permissions::from_mode(m)).unwrap();
            assert!(
                check_private_dir(&sub, uid, "gh")
                    .unwrap_err()
                    .contains("chmod 700")
            );
        }
        assert!(
            check_private_dir(&p, uid, "gh")
                .unwrap_err()
                .contains("not a directory")
        );
        assert!(check_private_dir(&d.join("none"), uid, "gh").is_err());
        // Atomic replace.
        let r = d.join("anchor");
        replace_private(&r, b"one", 0o600).unwrap();
        replace_private(&r, b"two", 0o644).unwrap();
        assert_eq!(fs::read(&r).unwrap(), b"two");
        assert_eq!(
            fs::metadata(&r).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::read_dir(&d).unwrap().count(),
            4,
            "no temporary file left"
        );
        assert!(replace_private(&d.join("none/x"), b"", 0o600).is_err());
        assert!(replace_private(Path::new("/"), b"", 0o600).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn uid_probe_matches_a_file_we_create() {
        let d = tmp("uid");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("mine"), b"x").unwrap();
        let mine = fs::metadata(d.join("mine")).unwrap().uid();
        assert_eq!(current_uid(&d).unwrap(), mine);
        assert!(
            current_uid(&d.join("missing"))
                .unwrap_err()
                .starts_with("cannot probe")
        );
        // The probe file is removed again.
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn fresh_dirs_never_collide() {
        let d = tmp("fresh");
        fs::create_dir_all(&d).unwrap();
        let a = fresh_dir(&d, "x").unwrap();
        let b = fresh_dir(&d, "x").unwrap();
        let c = fresh_dir(&d, "x").unwrap();
        assert_eq!(a, d.join("x"));
        assert_eq!(b, d.join("x-2"));
        assert_eq!(c, d.join("x-3"));
        assert_eq!(
            fs::metadata(&a).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let e = fresh_dir(&d.join("missing/deeper"), "x").unwrap_err();
        assert!(e.starts_with("cannot create"), "{e}");
        fs::remove_dir_all(&d).unwrap();
    }
}
