//! R7 (PF-10): judge-tools refuses a `gh` older than 2.97.0 (CVE-2026-64655).
//! Each case puts a fake `gh` first on a private PATH and runs the real
//! `.github/actions/judge-tools/require-gh.sh`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// True when `d` can be created and written to (create-and-remove probe).
fn writable(d: &Path) -> bool {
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
fn scratch_root() -> PathBuf {
    let t = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    if writable(&t) {
        t
    } else {
        std::env::temp_dir()
    }
}

/// A per-test scratch dir: the fake `gh` is run from it, so the root allows exec.
fn scratch(name: &str) -> PathBuf {
    scratch_root().join(format!("{name}-{}", std::process::id()))
}

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/actions/judge-tools/require-gh.sh")
}

/// Exit code of require-gh.sh with a fake `gh` printing `output` (None = no `gh` at all).
fn run(tag: &str, output: Option<&str>) -> i32 {
    let dir = scratch(&format!("require-gh-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    if let Some(o) = output {
        let gh = dir.join("gh");
        std::fs::write(&gh, "#!/bin/sh\ncat \"$0.out\"\n").unwrap();
        std::fs::write(dir.join("gh.out"), o).unwrap();
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    Command::new("/bin/bash")
        .arg(script())
        // The fake gh first; /usr/bin and /bin for `head`. A real gh in /usr/bin would sit behind the fake.
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .status()
        .unwrap()
        .code()
        .unwrap()
}

#[test]
fn accepts_2_97_0_and_newer() {
    for (i, v) in [
        "gh version 2.97.0 (2026-12-01)\nhttps://github.com/cli/cli/releases/tag/v2.97.0\n",
        "gh version 2.97.1 (2026-12-10)\n",
        "gh version 2.100.0 (2027-01-01)\n",
        "gh version 3.0.0\n",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(run(&format!("ok{i}"), Some(v)), 0, "{v}");
    }
}

#[test]
fn refuses_older_than_2_97_0() {
    for (i, v) in [
        "gh version 2.96.9 (2026-11-20)\n",
        "gh version 2.9.0 (2022-01-01)\n",
        "gh version 2.93.0 (2026-06-01)\n",
        "gh version 1.99.99\n",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(run(&format!("old{i}"), Some(v)), 1, "{v}");
    }
}

#[test]
fn refuses_unparsable_or_missing_gh() {
    for (i, v) in [
        "",
        "garbage\n",
        "gh version dev\n",
        "gh version 2.97\n",
        "gh version 2.97.0-rc.1 (2026-11-30)\n",
        "not gh version 9.9.9\n",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(run(&format!("bad{i}"), Some(v)), 1, "{v:?}");
    }
    // No gh on the private PATH part: the script must fail (exit 1), not pass.
    let dir = scratch("require-gh-none");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // `head` only, so that gh really is absent.
    std::os::unix::fs::symlink("/usr/bin/head", dir.join("head")).unwrap();
    let st = Command::new("/bin/bash")
        .arg(script())
        .env("PATH", &dir)
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(1));
}

// ---- verify-attested.sh: gh minimum version and repository/owner id pins (PF-10) ----

use sha2::{Digest, Sha256};

const REPO_ID: &str = "1111111";
const OWNER_ID: &str = "2222222";

fn verify_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.github/actions/judge-tools/verify-attested.sh")
}

/// Runs verify-attested.sh with a fake `gh` (version `ver`; `attestation verify` prints a
/// statement with the given ids and the file's real sha256). Returns the exit code.
fn verify(tag: &str, ver: &str, repo_id: &str, owner_id: &str) -> i32 {
    let dir = scratch(&format!("verify-att-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bin = dir.join("tool");
    std::fs::write(&bin, b"synthetic binary").unwrap();
    let sum: String = Sha256::digest(b"synthetic binary")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let json = format!(
        r#"[{{"verificationResult":{{"signature":{{"certificate":{{"sourceRepositoryIdentifier":"{repo_id}","sourceRepositoryOwnerIdentifier":"{owner_id}"}}}},"statement":{{"subject":[{{"digest":{{"sha256":"{sum}"}}}}]}}}}}}]"#
    );
    std::fs::write(dir.join("att.json"), json).unwrap();
    std::fs::write(
        dir.join("ver.txt"),
        format!("gh version {ver} (2026-12-01)\n"),
    )
    .unwrap();
    let gh = dir.join("gh");
    std::fs::write(
        &gh,
        "#!/bin/sh\nd=$(dirname \"$0\")\nif [ \"$1\" = --version ]; then cat \"$d/ver.txt\"; else cat \"$d/att.json\"; fi\n",
    )
    .unwrap();
    std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
    Command::new("/bin/bash")
        .arg(verify_script())
        .arg(&bin)
        .arg("0123456789abcdef0123456789abcdef01234567")
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env("REPO", "example-org/example-repo")
        .env("REPO_ID", REPO_ID)
        .env("OWNER_ID", OWNER_ID)
        .env("GH_TOKEN", "unused")
        .status()
        .unwrap()
        .code()
        .unwrap()
}

#[test]
fn verify_attested_accepts_matching_ids_and_new_gh() {
    assert_eq!(verify("good", "2.97.0", REPO_ID, OWNER_ID), 0);
}

#[test]
fn verify_attested_refuses_old_gh() {
    assert_eq!(verify("oldgh", "2.96.0", REPO_ID, OWNER_ID), 1);
}

#[test]
fn verify_attested_refuses_wrong_repository_id() {
    assert_eq!(verify("badrepo", "2.97.0", "9999999", OWNER_ID), 1);
}

#[test]
fn verify_attested_refuses_wrong_owner_id() {
    assert_eq!(verify("badowner", "2.97.0", REPO_ID, "9999999"), 1);
}
