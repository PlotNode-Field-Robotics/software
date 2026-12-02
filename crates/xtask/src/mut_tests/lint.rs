use crate::lint::{lint_workflow, parse_actions_lock};

const SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";

fn wf(on: &str, run_name: &str, job_extra: &str, steps: &str) -> String {
    format!(
        "name: t\n{on}\n{run_name}permissions: {{}}\ndefaults:\n  run:\n    shell: bash\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions:\n      contents: read\n{job_extra}    steps:\n{steps}"
    )
}

const ON: &str = "on:\n  pull_request:";
const STEP_ECHO: &str = "      - run: echo hi\n";

fn errs(text: &str) -> Vec<String> {
    lint_workflow("w.yml", text, None)
}

#[test]
fn the_baseline_workflow_is_clean() {
    let e = errs(&wf(ON, "", "", STEP_ECHO));
    assert!(e.is_empty(), "{e:?}");
}

#[test]
fn actions_lock_entries_need_real_owner_and_repo_names() {
    let ok = format!("my-org/re_po.x@{SHA} v1\n");
    assert!(parse_actions_lock(&ok).is_ok());
    for bad in [
        format!("/repo@{SHA}"),
        format!("owner/@{SHA}"),
        format!("./repo@{SHA}"),
        format!("owner/..@{SHA}"),
        format!("../repo@{SHA}"),
        format!("owner/.@{SHA}"),
        format!("bad owner/repo@{SHA}"),
        format!("owner/re po@{SHA}"),
        format!("ow$ner/repo@{SHA}"),
        format!("owner/re*po@{SHA}"),
        format!("owner@{SHA}"),
    ] {
        let e = parse_actions_lock(&format!("{bad}\n")).unwrap_err();
        assert!(e.contains("want owner/repo@<40-hex sha>"), "{bad}: {e}");
    }
}

fn uses_errs(uses: &str) -> Vec<String> {
    errs(&wf(ON, "", "", &format!("      - uses: {uses}\n")))
}

#[test]
fn action_references_are_checked_part_by_part() {
    let e = uses_errs(&format!("bad owner/repo@{SHA}"));
    assert!(
        e.iter().any(|m| m.contains("bad action reference")),
        "{e:?}"
    );
    let e = uses_errs(&format!("owner/re po@{SHA}"));
    assert!(
        e.iter().any(|m| m.contains("bad action reference")),
        "{e:?}"
    );
    let e = uses_errs(&format!("../repo@{SHA}"));
    assert!(
        e.iter().any(|m| m.contains("bad action reference")),
        "{e:?}"
    );
    let e = uses_errs(&format!("owner/..@{SHA}"));
    assert!(
        e.iter().any(|m| m.contains("bad action reference")),
        "{e:?}"
    );
    // Subdirectory actions keep the lock key owner/repo.
    assert!(uses_errs(&format!("owner/repo/sub/dir@{SHA}")).is_empty());
    assert!(uses_errs(&format!("my-org/re_po.x@{SHA}")).is_empty());
    let e = uses_errs("owner/repo@v1");
    assert!(e.iter().any(|m| m.contains("full commit sha")), "{e:?}");
}

#[test]
fn docker_actions_need_a_full_sha256_digest() {
    let hex64 = "a".repeat(64);
    assert!(uses_errs(&format!("docker://img@sha256:{hex64}")).is_empty());
    assert!(
        uses_errs(&format!(
            "docker://img@sha256:{}",
            "AbCdEf0123456789".repeat(4)
        ))
        .is_empty()
    );
    for bad in [
        // right length, not hex
        format!("docker://img@sha256:{}", "z".repeat(64)),
        // hex, wrong length
        "docker://img@sha256:abc".to_string(),
        format!("docker://img@sha256:{}", "a".repeat(63)),
        format!("docker://img@sha256:{}", "a".repeat(65)),
        // no digest at all
        "docker://img:latest".to_string(),
    ] {
        let e = uses_errs(&bad);
        assert!(
            e.iter().any(|m| m.contains("docker action not pinned")),
            "{bad}: {e:?}"
        );
    }
}

#[test]
fn local_actions_may_not_climb_out_of_the_repo() {
    assert!(uses_errs("./.github/actions/x").is_empty());
    let e = uses_errs("./a/../../b");
    assert!(e.iter().any(|m| m.contains("escapes the repo")), "{e:?}");
}

#[test]
fn expressions_are_found_at_the_start_and_when_empty() {
    // An expression at offset 0 of the script, and an empty one.
    let e = errs(&wf(
        ON,
        "",
        "",
        "      - run: ${{ github.event.pull_request.title }}\n",
    ));
    assert!(
        e.iter().any(|m| m.contains("interpolated into run")),
        "{e:?}"
    );
    let e = errs(&wf(
        ON,
        "",
        "",
        "      - run: echo ${{}} ${{ matrix.os }}\n",
    ));
    assert!(e.is_empty(), "{e:?}");
    // Several expressions: only the tainted one is reported, with its own text.
    let e = errs(&wf(
        ON,
        "",
        "",
        "      - run: echo ${{ runner.os }} and ${{ github.head_ref }} and ${{ matrix.x }}\n",
    ));
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("github.head_ref"), "{e:?}");
    // Text before an expression must not leak into its body.
    let e = errs(&wf(
        ON,
        "",
        "",
        "      - run: github.event.x ${{ matrix.os }}\n",
    ));
    assert!(e.is_empty(), "{e:?}");
}

#[test]
fn quoted_retention_days_count_as_numbers() {
    let up = |days: &str| {
        errs(&wf(
            ON,
            "",
            "",
            &format!(
                "      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9\n        with:\n          name: x\n          path: x\n          retention-days: {days}\n"
            ),
        ))
    };
    assert!(up("2").is_empty());
    assert!(up("\"2\"").is_empty(), "{:?}", up("\"2\""));
    assert!(up("'3'").is_empty());
    for bad in ["\"0\"", "\"4\"", "\"x\"", "4", "0", "true"] {
        let e = up(bad);
        assert!(
            e.iter().any(|m| m.contains("retention-days")),
            "{bad}: {e:?}"
        );
    }
}

#[test]
fn run_name_literals_are_not_inspected() {
    // Words inside a string literal are fine; only fields outside are checked.
    let ok = "run-name: \"${{ github.event_name == 'secrets matrix steps' && github.sha }}\"\n";
    let e = errs(&wf(ON, ok, "", STEP_ECHO));
    assert!(e.is_empty(), "{e:?}");
    // The same words outside a literal are refused.
    let bad = "run-name: \"${{ secrets.X }}\"\n";
    let e = errs(&wf(ON, bad, "", STEP_ECHO));
    assert!(e.iter().any(|m| m.contains("run-name")), "{e:?}");
    // A literal that closes early exposes what follows it.
    let bad = "run-name: \"${{ 'a' && matrix.x }}\"\n";
    let e = errs(&wf(ON, bad, "", STEP_ECHO));
    assert!(e.iter().any(|m| m.contains("run-name")), "{e:?}");
}

#[test]
fn string_container_images_must_be_pinned() {
    let e = errs(&wf(ON, "", "    container: ubuntu:latest\n", STEP_ECHO));
    assert!(
        e.iter().any(|m| m.contains("container image not pinned")),
        "{e:?}"
    );
    // Pinned string form: only the shell rule is left.
    let pinned = format!("    container: img@sha256:{}\n", "a".repeat(64));
    let e = errs(&wf(ON, "", &pinned, STEP_ECHO));
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("container jobs must set"), "{e:?}");
}

#[test]
fn pull_request_target_is_found_in_a_mapping_trigger() {
    for on in [
        "on:\n  pull_request_target:\n    types: [opened]",
        "on:\n  push:\n  pull_request_target:",
    ] {
        let e = errs(&wf(on, "", "", STEP_ECHO));
        assert!(
            e.iter().any(|m| m.contains("pull_request_target trigger")),
            "{on}: {e:?}"
        );
    }
    // The bare string and list forms too, and a harmless mapping.
    for on in ["on: pull_request_target", "on: [push, pull_request_target]"] {
        let e = errs(&wf(on, "", "", STEP_ECHO));
        assert!(
            e.iter().any(|m| m.contains("pull_request_target trigger")),
            "{on}: {e:?}"
        );
    }
    let e = errs(&wf("on:\n  push:\n  workflow_dispatch:", "", "", STEP_ECHO));
    assert!(e.is_empty(), "{e:?}");
}

#[test]
fn a_boolean_true_key_is_read_as_the_on_trigger() {
    // YAML 1.1 parsers read a bare `on` key as boolean true; `true:` has the
    // same shape here and must still expose the trigger.
    let e = errs(&wf("true:\n  pull_request_target:", "", "", STEP_ECHO));
    assert!(
        e.iter().any(|m| m.contains("pull_request_target trigger")),
        "{e:?}"
    );
    let e = errs(&wf("true:\n  push:", "", "", STEP_ECHO));
    assert!(e.is_empty(), "{e:?}");
}
