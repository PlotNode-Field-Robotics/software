//! C-2: the courier runs only as its own macOS user.
//!
//! Joshua's login (and so every agent that uses it over SSH) must not be able
//! to read the private identifier list, borrow the bot's `gh` login or
//! rewrite the log. Those belong to the hidden user [`COURIER_USER`], which
//! launchd runs the courier as (`tools/courier/setup-macos-user.sh`). The
//! courier refuses to `run` as anyone else, and refuses a home folder that
//! anyone else can enter.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// The dedicated user and its home folder (outside `/Users`: it is not a
/// person's account).
pub const COURIER_USER: &str = "courier";
pub const COURIER_HOME: &str = "/private/var/courier";
/// Where `id` lives on macOS and Linux.
pub const ID: &str = "/usr/bin/id";

fn id(prog: &Path, flag: &str) -> Result<String, String> {
    let o = crate::util::retry_busy(|| {
        std::process::Command::new(prog)
            .env_clear()
            .env("PATH", crate::env::PATH)
            .arg(flag)
            .output()
    })
    .map_err(|e| format!("cannot run {}: {e}", prog.display()))?;
    if !o.status.success() {
        return Err(format!("{} {flag} failed", prog.display()));
    }
    String::from_utf8(o.stdout)
        .map(|s| s.trim_end_matches('\n').to_string())
        .map_err(|_| format!("{} {flag}: not UTF-8", prog.display()))
}

/// `HOME` must be the courier's own home folder.
pub fn check_home_is(home: &Path, want: &Path) -> Result<(), String> {
    if home != want {
        return Err(format!(
            "HOME is {}, not the courier's home {}",
            home.display(),
            want.display()
        ));
    }
    Ok(())
}

/// The effective user must be `want`, and `home` a 0700 folder it owns.
/// Returns the effective uid.
pub fn check(prog: &Path, want: &str, home: &Path) -> Result<u32, String> {
    let name = id(prog, "-un")?;
    if name != want {
        return Err(format!(
            "courier run must run as the dedicated user `{want}` (launchd, see tools/courier/README.md), not `{}`",
            crate::util::clean(&name, 40)
        ));
    }
    let uid: u32 = id(prog, "-u")?
        .parse()
        .map_err(|_| "id -u did not print a number".to_string())?;
    let md = std::fs::symlink_metadata(home).map_err(|e| format!("HOME: {e}"))?;
    if !md.file_type().is_dir() || md.uid() != uid {
        return Err(format!(
            "HOME {} is not a folder owned by `{want}`",
            home.display()
        ));
    }
    if md.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "HOME {} is open to group or others (chmod 700 it)",
            home.display()
        ));
    }
    Ok(uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn only_the_dedicated_user_with_a_private_home() {
        crate::bounded::run(|| {
            let d = crate::test_dir("courier-id");
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            let home = d.join("home");
            fs::create_dir(&home).unwrap();
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
            let my_uid = fs::metadata(&home).unwrap().uid();
            // A stand-in `id` that claims to be the courier user.
            let fake = |name: &str, uid: &str| {
                let p = d.join(format!("id-{name}-{uid}"));
                fs::write(
                    &p,
                    format!("#!/bin/sh\ncase \"$1\" in -un) echo {name};; -u) echo {uid};; *) exit 3;; esac\n"),
                )
                .unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
                p
            };
            let me = my_uid.to_string();
            assert_eq!(
                check(&fake("courier", &me), COURIER_USER, &home).unwrap(),
                my_uid
            );
            // Anyone else is refused, with the name made inert.
            let e = check(&fake("joshua", &me), COURIER_USER, &home).unwrap_err();
            assert!(
                e.contains("dedicated user `courier`") && e.contains("`joshua`"),
                "{e}"
            );
            // The real `id` here is not the courier user.
            assert!(
                check(Path::new(ID), COURIER_USER, &home)
                    .unwrap_err()
                    .contains("dedicated user")
            );
            // HOME owned by someone else, open to others, or not a folder.
            let other = (my_uid + 1).to_string();
            assert!(
                check(&fake("courier", &other), COURIER_USER, &home)
                    .unwrap_err()
                    .contains("not a folder owned")
            );
            assert!(
                check(&fake("courier", "x"), COURIER_USER, &home)
                    .unwrap_err()
                    .contains("number")
            );
            fs::set_permissions(&home, fs::Permissions::from_mode(0o750)).unwrap();
            assert!(
                check(&fake("courier", &me), COURIER_USER, &home)
                    .unwrap_err()
                    .contains("chmod 700")
            );
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
            let file = d.join("file");
            fs::write(&file, b"").unwrap();
            assert!(check(&fake("courier", &me), COURIER_USER, &file).is_err());
            assert!(
                check(&fake("courier", &me), COURIER_USER, &d.join("none"))
                    .unwrap_err()
                    .starts_with("HOME")
            );
            // A broken or missing `id`.
            let bad = d.join("id-bad");
            fs::write(&bad, "#!/bin/sh\nexit 1\n").unwrap();
            fs::set_permissions(&bad, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                check(&bad, COURIER_USER, &home)
                    .unwrap_err()
                    .contains("failed")
            );
            assert!(
                check(&d.join("none"), COURIER_USER, &home)
                    .unwrap_err()
                    .starts_with("cannot run")
            );
            fs::remove_dir_all(&d).unwrap();
        });
    }

    #[test]
    fn home_must_be_the_courier_home() {
        let want = Path::new(COURIER_HOME);
        assert!(check_home_is(want, want).is_ok());
        let e = check_home_is(Path::new("/tmp/elsewhere"), want).unwrap_err();
        assert!(
            e.contains("not the courier's home /private/var/courier"),
            "{e}"
        );
    }

    #[test]
    fn the_setup_script_makes_what_the_courier_checks() {
        let script = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/courier/setup-macos-user.sh"
        ))
        .unwrap();
        let home = format!("H={COURIER_HOME}");
        let shared = format!("SHARED={}", crate::layout::SHARED_DIR);
        let root = format!("$H/{}", crate::layout::ROOT_SUBDIR);
        let list = format!("$H/{}", crate::PRIVATE_IDS_SUBPATH);
        let gh = format!("$H/{}", crate::GH_CONFIG_SUBDIR);
        for want in [
            &format!("U={COURIER_USER}")[..],
            &home,
            &shared,
            &root,
            &list,
            &gh,
            "new_dir \"$SHARED/inbox\" \"$U\" \"$AGENTS\" 1730",
            "AGENTS=grid-agents",
            "umask 077",
            "UserShell /usr/bin/false",
            "IsHidden 1",
            "<key>Umask</key><integer>63</integer>",
            "set -euo pipefail",
        ] {
            assert!(script.contains(want), "setup script lacks {want:?}");
        }
        // Moved, never read: no cat, head or grep of the secret files.
        for line in script
            .lines()
            .filter(|l| l.contains("private-identifiers") || l.contains("gh-grid-bot"))
        {
            for reader in ["cat ", "head ", "less ", "grep ", "echo \"$(", "tee "] {
                assert!(!line.contains(reader), "{line}");
            }
        }
    }

    /// N-2: the setup helpers never follow a symlink, refuse hard-linked
    /// sources and anything already at a target, and copy bytes. Planted
    /// links in a temporary root (any user; root not needed).
    #[test]
    fn the_setup_helpers_refuse_planted_links() {
        use std::process::Command;
        let lib = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/courier/setup-lib.sh"
        );
        let d = crate::test_dir("courier-setup");
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("home")).unwrap();
        let d = d.canonicalize().unwrap();
        let md = fs::metadata(&d).unwrap();
        let (uid, gid) = (md.uid(), md.gid());
        let sh = |script: &str| {
            let o = Command::new("/bin/bash")
                .arg("-c")
                .arg(format!("set -euo pipefail; . '{lib}'; {script}"))
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .output()
                .unwrap();
            (
                o.status.success(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            )
        };
        let src = d.join("home/list.txt");
        let dst = d.join("out/list.txt");
        fs::create_dir(d.join("out")).unwrap();
        let copy = |s: &Path, t: &Path| {
            sh(&format!(
                "copy_private '{}' '{}' {uid} {gid} 0600 {uid}",
                s.display(),
                t.display()
            ))
        };
        // A plain file: copied (new inode, 0600), the source removed.
        fs::write(&src, b"secret-xyz\n").unwrap();
        let (ok, err) = copy(&src, &dst);
        assert!(ok, "{err}");
        assert_eq!(fs::read(&dst).unwrap(), b"secret-xyz\n");
        assert_eq!(
            fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!src.exists());
        assert!(!err.contains("secret-xyz"));
        // The target exists already: refused, untouched.
        fs::write(&src, b"again\n").unwrap();
        let (ok, err) = copy(&src, &dst);
        assert!(!ok && err.contains("already exists"), "{err}");
        assert_eq!(fs::read(&dst).unwrap(), b"secret-xyz\n");
        // A planted symlink to a file the attacker wants re-owned: refused,
        // the target keeps its mode.
        let victim = d.join("victim");
        fs::write(&victim, b"root file\n").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        fs::remove_file(&src).unwrap();
        std::os::unix::fs::symlink(&victim, &src).unwrap();
        let (ok, err) = copy(&src, &d.join("out/x"));
        assert!(!ok && err.contains("symbolic link"), "{err}");
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(src.symlink_metadata().is_ok() && !d.join("out/x").exists());
        fs::remove_file(&src).unwrap();
        // A symlinked folder on the path: refused.
        fs::create_dir(d.join("real")).unwrap();
        fs::write(d.join("real/list.txt"), b"x\n").unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("home/link")).unwrap();
        let (ok, err) = copy(&d.join("home/link/list.txt"), &d.join("out/y"));
        assert!(!ok && err.contains("symbolic link"), "{err}");
        // A hard link (to a file of someone else's, say): refused.
        fs::hard_link(&victim, &src).unwrap();
        let (ok, err) = copy(&src, &d.join("out/z"));
        assert!(!ok && err.contains("hard link"), "{err}");
        assert!(victim.exists() && src.exists(), "nothing removed");
        fs::remove_file(&src).unwrap();
        // Owned by another user: refused.
        fs::write(&src, b"x\n").unwrap();
        let (ok, err) = sh(&format!(
            "copy_private '{}' '{}' {uid} {gid} 0600 {}",
            src.display(),
            d.join("out/w").display(),
            uid + 1
        ));
        assert!(!ok && err.contains("not owned"), "{err}");
        // new_dir: only a name that does not exist yet.
        let nd = |p: &Path| sh(&format!("new_dir '{}' {uid} {gid} 1730", p.display()));
        let (ok, err) = nd(&d.join("shared"));
        assert!(ok, "{err}");
        assert_eq!(
            fs::metadata(d.join("shared")).unwrap().permissions().mode() & 0o7777,
            0o1730
        );
        let (ok, err) = nd(&d.join("shared"));
        assert!(!ok && err.contains("already exists"), "{err}");
        std::os::unix::fs::symlink(d.join("real"), d.join("planted")).unwrap();
        let (ok, err) = nd(&d.join("planted"));
        assert!(!ok && err.contains("already exists"), "{err}");
        let (ok, err) = nd(&d.join("planted/inner"));
        assert!(!ok && err.contains("symbolic link"), "{err}");
        assert!(!d.join("real/inner").exists());
        fs::remove_dir_all(&d).unwrap();
    }
}
