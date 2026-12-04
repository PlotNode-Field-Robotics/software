//! `xtask canaries` end to end with the real xtask binary and a stand-in
//! privacy-gate: a checker that never reports must make the gate "blind", and
//! one that always fails must break the clean controls. (The positive run with
//! the real privacy-gate is the judge-selftest `canaries` job.)

use std::path::PathBuf;
use std::process::Command;

fn temp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xtask-canaries-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Synthetic privacy config: made-up canary values, a test identity.
fn privacy_dir(root: &std::path::Path) -> PathBuf {
    let p = root.join("privacy");
    std::fs::create_dir_all(&p).unwrap();
    std::fs::write(
        p.join("canaries.txt"),
        "# synthetic\nchat FIXTURE-MARK-1111\nlog FIXTURE-MARK-2222\n",
    )
    .unwrap();
    std::fs::write(
        p.join("identities.txt"),
        "Fixture Bot <fixture@example.com>\n",
    )
    .unwrap();
    p
}

fn canaries(privacy_gate: &str, tag: &str) -> (Option<i32>, String) {
    let root = temp(tag);
    let xtask = env!("CARGO_BIN_EXE_xtask");
    let out = Command::new(xtask)
        .env_remove("GRID_TEST_SEED") // D-056: the judge sets it; the CLI must not see it
        .args(["canaries", "--xtask", xtask, "--privacy-gate", privacy_gate])
        .arg("--privacy-dir")
        .arg(privacy_dir(&root))
        .arg("--work")
        .arg(root.join("work"))
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn a_checker_that_never_reports_makes_the_gate_blind() {
    let (code, out) = canaries("true", "blind");
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains(
            "gate blind: privacy-gate scan did not catch the privacy canaries in a file canary"
        ),
        "{out}"
    );
    assert!(
        out.contains("gate blind: privacy-gate meta did not catch the privacy canary in a commit message canary"),
        "{out}"
    );
    // xtask's own canaries are still caught by the real xtask.
    for caught in [
        "| credential line | canary | `xtask check-diff` | ok:",
        "| todo!() in shipped code | canary | `xtask check-diff` | ok:",
        "| commented-out assertion | canary | `xtask check-diff` | ok:",
        "| always-true assertion | canary | `xtask check-diff` | ok:",
        "| skipped test | canary | `xtask check-tests` | ok:",
        "| deleted test | canary | `xtask check-tests` | ok:",
        "| deleted product test | canary | `xtask check-tests` | ok: caught (test-removed)",
        "| gate test passed only in the product report | canary | `xtask check-tests` | ok: caught (evidence-wrong-workspace)",
        "| gate test missing from the gate report | canary | `xtask check-tests` | ok: caught (test-not-run)",
        "| product file includes a gate file | canary | `xtask check-tests` | ok: caught (out-of-package-source)",
        "| unlisted escape hatch | canary | `xtask check-tests` | ok:",
        "| weakened assertion (missed mutant) | canary | `xtask check-tests` | ok:",
        "| changed test helper (package run demanded) | canary | `xtask check-tests` | ok:",
        "| clean change | control | `xtask check-diff` | ok:",
        "| all tests passed | control | `xtask check-tests` | ok:",
    ] {
        assert!(out.contains(caught), "missing {caught:?} in\n{out}");
    }
}

#[test]
fn a_checker_that_always_fails_breaks_the_controls() {
    let (code, out) = canaries("false", "broken");
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("gate broken: privacy-gate scan flagged a clean control (clean change)"),
        "{out}"
    );
    assert!(
        out.contains("gate blind: privacy-gate meta did not catch"),
        "{out}"
    );
}

#[test]
fn the_work_directory_must_be_fresh() {
    let root = temp("busy");
    let work = root.join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("leftover"), "x").unwrap();
    let xtask = env!("CARGO_BIN_EXE_xtask");
    let out = Command::new(xtask)
        .env_remove("GRID_TEST_SEED") // D-056: the judge sets it; the CLI must not see it
        .args(["canaries", "--xtask", xtask, "--privacy-gate", "true"])
        .arg("--privacy-dir")
        .arg(privacy_dir(&root))
        .arg("--work")
        .arg(&work)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("not empty"));
}
