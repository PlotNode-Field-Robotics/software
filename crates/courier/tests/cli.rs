//! The `courier` binary: argument handling, the clean-environment re-exec,
//! and run-level refusals that need no network.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_courier");
const SECRET: &str = "zorblatt orchard lane";

/// True when `d` can be created and written to (create-and-remove probe).
fn writable(d: &std::path::Path) -> bool {
    if std::fs::create_dir_all(d).is_err() {
        return false;
    }
    let probe = d.join(format!(
        ".probe-{}-{:?}-{}",
        std::process::id(),
        std::thread::current().id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(&probe, b"").is_ok() && std::fs::remove_file(&probe).is_ok()
}

/// The scratch root: Cargo's target tmp dir when it is writable (plain CI
/// runners, the mutants sandbox), else `temp_dir()` (the sealed test room
/// mounts the target read-only and gives tests an exec `/tmp`). Both allow exec.
fn scratch_root() -> std::path::PathBuf {
    let t = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    if writable(&t) {
        t
    } else {
        std::env::temp_dir()
    }
}

fn home(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = scratch_root().join(format!(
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
        assert!(out.contains("run only as the user `courier`"), "{out}");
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
fn run_refuses_anyone_but_the_courier_user() {
    // C-2: this test user is not `courier`, so `run` stops before it creates,
    // reads or locks anything (the run itself is tested in tests/courier.rs).
    let h = home("notcourier");
    list(&h, &format!("{SECRET}\n"));
    for args in [&["run"][..], &["run", "--dry-run"][..]] {
        let (c, out, err) = courier(&h, args);
        assert_eq!(c, 2, "{out}{err}");
        assert!(out.is_empty(), "{out}");
        // Here HOME is a temporary folder, so the home check refuses first;
        // the user check itself is tested in `identity`.
        assert!(
            err.contains("not the courier's home /private/var/courier"),
            "{err}"
        );
        assert!(!err.contains("zorblatt"));
    }
    assert!(
        !h.join(".local").exists(),
        "nothing is created for a refused run"
    );
    fs::remove_dir_all(&h).unwrap();
}

#[test]
fn verify_log_reports_the_chain_and_its_anchor() {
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
    // A deleted log is not a fresh one once the anchor exists (C-4).
    fs::remove_file(root.join("published.log")).unwrap();
    fs::write(
        root.join("published.head"),
        courier::log::render_anchor(&courier::log::Head {
            lines: 2,
            hash: "a".repeat(64),
        }),
    )
    .unwrap();
    let (c, _, err) = courier(&h, &["verify-log"]);
    assert_eq!(c, 2);
    assert!(
        err.contains("published.log is missing") && err.contains("2 line(s)"),
        "{err}"
    );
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
