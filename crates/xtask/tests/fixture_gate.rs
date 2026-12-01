//! R7 (P4 re-review of ec45415): the runtime fixture gate shared by
//! judge-guard, judge-rectifier and judge-tests-run refuses fixture mode
//! outside judge-selftest.yml, independent of `xtask lint-workflows`.

use std::process::Command;

const REPO: &str = "Org/repo";

fn gate(workflow_ref: &str, fixture: &str) -> (Option<i32>, String) {
    gate_in(workflow_ref, fixture, REPO)
}

fn gate_in(workflow_ref: &str, fixture: &str, repo: &str) -> (Option<i32>, String) {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../.github/actions/judge-tools/fixture-gate.sh"
    );
    let out = Command::new("bash")
        .args([script, workflow_ref, fixture, repo])
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

const SELFTEST: &str = "Org/repo/.github/workflows/judge-selftest.yml@refs/heads/wip/x";

#[test]
fn fixture_outside_the_selftest_is_refused() {
    for r in [
        "Org/repo/.github/workflows/judge.yml@refs/heads/main",
        "Org/repo/.github/workflows/merge.yml@refs/heads/main",
        "Org/repo/.github/workflows/judge-selftest.yml.evil@refs/heads/main",
        "Org/repo/.github/workflows/x/judge-selftest.yml@refs/heads/main",
        "Org/repo/.github/workflows/not-judge-selftest.yml@refs/heads/main",
        "",
    ] {
        let (code, out) = gate(r, "crates/flynn/tests/fixtures/selftest");
        assert_eq!(code, Some(1), "{r}");
        assert!(out.contains("fixture mode refused"), "{r}: {out}");
    }
}

#[test]
fn a_foreign_or_missing_repository_is_refused() {
    // Another repository's judge-selftest.yml does not count.
    let foreign = "evil/repo/.github/workflows/judge-selftest.yml@refs/heads/main";
    assert_eq!(gate(foreign, "fx").0, Some(1));
    let prefix = "Org/repo-evil/.github/workflows/judge-selftest.yml@refs/heads/main";
    assert_eq!(gate(prefix, "fx").0, Some(1));
    // No repository: refused, even for a selftest-shaped ref.
    assert_eq!(gate_in(SELFTEST, "fx", "").0, Some(1));
    assert_eq!(
        gate_in("/.github/workflows/judge-selftest.yml@x", "fx", "").0,
        Some(1)
    );
}

#[test]
fn fixture_in_the_selftest_and_empty_fixture_pass() {
    assert_eq!(
        gate(SELFTEST, "crates/xtask/tests/fixtures/rectifier").0,
        Some(0)
    );
    assert_eq!(
        gate("Org/repo/.github/workflows/judge.yml@refs/heads/main", "").0,
        Some(0)
    );
    assert_eq!(gate("", "").0, Some(0));
}
