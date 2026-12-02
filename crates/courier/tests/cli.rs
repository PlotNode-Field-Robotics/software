//! The `courier` binary: argument handling, the clean-environment re-exec,
//! and run-level refusals that need no network.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_courier");
const SECRET: &str = "zorblatt orchard lane";

fn home(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = std::env::temp_dir().join(format!(
        "courier-cli-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn list(home: &Path, content: &str) {
    let d = home.join(".config/grid");
    fs::create_dir_all(&d).unwrap();
    let p = d.join("private-identifiers.txt");
    fs::write(&p, content).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
}

/// (exit code, stdout, stderr). The caller's environment is deliberately
/// dirty: the binary must re-exec itself with the clean one.
fn courier(home: &Path, args: &[&str]) -> (i32, String, String) {
    let o = Command::new(BIN)
        .args(args)
        .env("HOME", home)
        .env("GIT_DIR", "/nonexistent")
        .env("GIT_CONFIG_PARAMETERS", "'core.hooksPath=/tmp/evil'")
        .env("GH_TOKEN", "not-a-real-token")
        .env("PATH", "/tmp/evil-bin:/usr/bin:/bin")
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn help_and_usage() {
    let h = home("help");
    for a in ["help", "--help", "-h"] {
        let (c, out, _) = courier(&h, &[a]);
        assert_eq!(c, 0);
        assert!(out.starts_with("usage: courier run [--dry-run]"), "{out}");
        assert!(out.contains("verify-log"));
    }
    for bad in [
        &[][..],
        &["publish"][..],
        &["run", "--force"][..],
        &["run", "--dry-run", "x"][..],
    ] {
        let (c, out, err) = courier(&h, bad);
        assert_eq!(c, 2, "{bad:?}");
        assert!(out.is_empty());
        assert!(err.starts_with("usage:"), "{err}");
    }
    fs::remove_dir_all(&h).unwrap();
}

#[test]
fn run_refuses_without_a_private_list() {
    let h = home("nolist");
    let (c, out, err) = courier(&h, &["run"]);
    assert_eq!(c, 2, "{out}{err}");
    assert!(err.contains("private identifier list"), "{err}");
    list(&h, "# only comments\n");
    let (c, _, err) = courier(&h, &["run", "--dry-run"]);
    assert_eq!(c, 2);
    assert!(err.contains("lists no identifiers"), "{err}");
    fs::remove_dir_all(&h).unwrap();
}

#[test]
fn run_with_an_empty_inbox_needs_no_network_and_prints_no_secret() {
    let h = home("empty");
    list(&h, &format!("{SECRET}\n"));
    let (c, out, err) = courier(&h, &["run"]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("courier: inbox empty"), "{out}");
    assert!(out.contains("0 published, 0 blocked, 0 failed"), "{out}");
    assert!(!out.contains("dry run:"), "{out}");
    let (c, out, err) = courier(&h, &["run", "--dry-run"]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains("courier: dry run: nothing is published"),
        "{out}"
    );
    assert!(!out.contains("zorblatt") && !err.contains("zorblatt"));
    let root = h.join(".local/share/grid/courier");
    for d in ["inbox", "done", "blocked", "failed", "work"] {
        let m = fs::metadata(root.join(d)).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o700, "{d}");
    }
    // The list is never copied into the courier's folders.
    for e in fs::read_dir(&root).unwrap() {
        let p = e.unwrap().path();
        if p.is_file() {
            assert!(
                !fs::read_to_string(&p)
                    .unwrap_or_default()
                    .contains("zorblatt")
            );
        }
    }
    fs::remove_dir_all(&h).unwrap();
}

#[test]
fn verify_log_reports_the_chain() {
    let h = home("log");
    let (c, out, _) = courier(&h, &["verify-log"]);
    assert_eq!(c, 0);
    assert!(out.contains("0 line(s)"), "{out}");
    let root = h.join(".local/share/grid/courier");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("published.log"), "garbage\n").unwrap();
    let (c, _, err) = courier(&h, &["verify-log"]);
    assert_eq!(c, 2);
    assert!(err.contains("published.log line 1"), "{err}");
    // A broken log also stops `run`, before anything else happens.
    list(&h, &format!("{SECRET}\n"));
    let (c, _, err) = courier(&h, &["run"]);
    assert_eq!(c, 2);
    assert!(err.contains("published.log line 1"), "{err}");
    fs::remove_dir_all(&h).unwrap();
}

#[test]
fn the_reexec_marker_never_skips_the_environment_check() {
    let h = home("mark");
    // A caller that passes the marker with a dirty environment gets an error,
    // not a run in the dirty environment.
    let (c, out, err) = courier(&h, &["--courier-clean-env", "help"]);
    assert_eq!(c, 2, "{out}");
    assert!(err.contains("still not clean"), "{err}");
    fs::remove_dir_all(&h).unwrap();
}

#[test]
fn home_must_be_usable() {
    let o = Command::new(BIN)
        .arg("help")
        .env_clear()
        .env("HOME", "relative/home")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("HOME is not an absolute path"));
    let o = Command::new(BIN).arg("help").env_clear().output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("HOME is not set"));
}
