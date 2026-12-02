//! The courier's folders on the Mac (all mode 0700, under
//! `~/.local/share/grid/courier/`):
//!
//! - `inbox/`: cloud agents drop `<id>.bundle`, then `<id>.toml` (write it as
//!   `.<id>.toml.tmp` and rename it, so a half-written request is never read);
//! - `done/<id>-<UTC>/`: published, with `result.txt`;
//! - `blocked/<id>-<UTC>/`: refused, with `report.txt` (locations only);
//! - `failed/<id>-<UTC>/`: an error (network, gh, bad bundle), with `error.txt`;
//!   move the files back into `inbox/` to retry;
//! - `work/`: scratch repositories, removed after each run;
//! - `published.log`: the append-only, hash-chained log (hashes only);
//! - `courier.lock`: one run at a time.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const ROOT_SUBDIR: &str = ".local/share/grid/courier";

#[derive(Clone, Debug)]
pub struct Layout {
    pub root: PathBuf,
}

impl Layout {
    pub fn under_home(home: &Path) -> Layout {
        Layout {
            root: home.join(ROOT_SUBDIR),
        }
    }

    pub fn inbox(&self) -> PathBuf {
        self.root.join("inbox")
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
    pub fn ensure(&self) -> Result<(), String> {
        for d in [
            self.root.clone(),
            self.inbox(),
            self.done(),
            self.blocked(),
            self.failed(),
            self.work(),
        ] {
            make_private_dir(&d)?;
        }
        Ok(())
    }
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
fn current_uid(scratch_dir: &Path) -> Result<u32, String> {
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
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(p)
        .map_err(|e| format!("cannot open {}: {e}", p.display()))?;
    let md = f
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", p.display()))?;
    if !md.file_type().is_file() {
        return Err(format!("{} is not a regular file", p.display()));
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
        let p = std::env::temp_dir().join(format!("courier-layout-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn layout_paths_and_private_dirs() {
        let home = tmp("home");
        fs::create_dir_all(&home).unwrap();
        let l = Layout::under_home(&home);
        assert_eq!(l.root, home.join(".local/share/grid/courier"));
        assert_eq!(l.inbox(), l.root.join("inbox"));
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
        fs::set_permissions(l.inbox(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            l.ensure()
                .unwrap_err()
                .contains("writable by group or others")
        );
        fs::set_permissions(l.inbox(), fs::Permissions::from_mode(0o700)).unwrap();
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
