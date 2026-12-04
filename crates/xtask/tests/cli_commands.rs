//! End-to-end checks of every `xtask` subcommand through the real binary:
//! each command must be routed, print what the gate workflows grep for, and
//! exit 0 / 1 / 2 exactly as documented. Fixtures are synthetic (RFC 5737
//! style documentation values, example.com identities, made-up ids).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn xtask(args: &[&str]) -> Out {
    let o = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        // D-056: the judge runs these tests with GRID_TEST_SEED set; the CLI must
        // not see it unless a test sets it on purpose.
        .env_remove("GRID_TEST_SEED")
        .output()
        .unwrap();
    Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn temp(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "xtask-cli-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn put(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_string()
}

fn p(path: &Path, rel: &str) -> String {
    path.join(rel).to_str().unwrap().to_string()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const SHA2: &str = "fedcba9876543210fedcba9876543210fedcba98";
const ACTION_SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";

fn assert_error(o: &Out, cmd: &str, needle: &str) {
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    let title = format!("::error title=xtask {cmd}::");
    assert!(o.stdout.contains(&title), "{}", o.stdout);
    assert!(
        o.stdout.contains(needle),
        "wanted {needle:?} in {}",
        o.stdout
    );
}

// ---- lint-workflows -------------------------------------------------------

const GOOD_WF: &str = "name: ok\non:\n  pull_request:\npermissions: {}\ndefaults:\n  run:\n    shell: bash\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions:\n      contents: read\n    steps:\n      - run: echo hi\n";
const GOOD_ACTION: &str = "name: x\ndescription: d\nruns:\n  using: composite\n  steps:\n    - run: echo hi\n      shell: bash\n";

#[test]
fn lint_workflows_counts_workflows_and_composite_actions() {
    let root = temp("lint-ok");
    put(&root, ".github/workflows/ok.yml", GOOD_WF);
    put(&root, ".github/workflows/two.yaml", GOOD_WF);
    put(&root, ".github/workflows/notes.txt", "not a workflow");
    put(&root, ".github/actions/one/action.yml", GOOD_ACTION);
    put(&root, ".github/actions/two/action.yml", GOOD_ACTION);
    let o = xtask(&["lint-workflows", "--dir", &p(&root, ".github/workflows")]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim(),
        "lint-workflows: 2 workflow(s), 2 composite action(s) ok"
    );
}

#[test]
fn lint_workflows_fails_on_a_violation_a_bad_action_dir_and_an_empty_dir() {
    let root = temp("lint-bad");
    put(
        &root,
        ".github/workflows/bad.yml",
        &GOOD_WF.replace("permissions: {}\n", ""),
    );
    let o = xtask(&["lint-workflows", "--dir", &p(&root, ".github/workflows")]);
    assert_error(
        &o,
        "lint-workflows",
        "bad.yml: top-level `permissions: {}` is required",
    );
    assert!(
        !o.stdout.contains("lint-workflows: 1 workflow"),
        "{}",
        o.stdout
    );

    let root = temp("lint-actiondir");
    put(&root, ".github/workflows/ok.yml", GOOD_WF);
    put(
        &root,
        ".github/actions/empty/README.md",
        "no action.yml here",
    );
    let o = xtask(&["lint-workflows", "--dir", &p(&root, ".github/workflows")]);
    assert_error(
        &o,
        "lint-workflows",
        "actions/empty/action.yml: missing (only action.yml composite actions are allowed)",
    );

    let root = temp("lint-empty");
    std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
    let o = xtask(&["lint-workflows", "--dir", &p(&root, ".github/workflows")]);
    assert_error(&o, "lint-workflows", "no workflow files");
}

#[test]
fn lint_workflows_requires_a_selftest_next_to_judge_yml() {
    let root = temp("lint-judge");
    put(&root, ".github/workflows/judge.yml", GOOD_WF);
    let o = xtask(&["lint-workflows", "--dir", &p(&root, ".github/workflows")]);
    assert_error(
        &o,
        "lint-workflows",
        "judge-selftest.yml is missing (judge.yml must have a branch self-test)",
    );
}

/// D-115: the judge's shape rule reads the tests-check action and the
/// nightly from the tree being linted.
#[test]
fn lint_workflows_reads_the_tests_check_action_and_the_nightly() {
    let root = temp("lint-shape");
    put(&root, ".github/workflows/judge.yml", GOOD_WF);
    put(&root, ".github/workflows/judge-selftest.yml", GOOD_WF);
    let wf = p(&root, ".github/workflows");
    let o = xtask(&["lint-workflows", "--dir", &wf]);
    assert_error(
        &o,
        "lint-workflows",
        "actions/judge-tests-check/action.yml: missing (judge.yml's tests-check uses it)",
    );
    assert_error(
        &o,
        "lint-workflows",
        "mutants-nightly.yml: missing (without job mutants-run the guard reads its mutants-nightly-marker)",
    );
    put(
        &root,
        ".github/actions/judge-tests-check/action.yml",
        GOOD_ACTION,
    );
    put(&root, ".github/workflows/mutants-nightly.yml", GOOD_WF);
    let o = xtask(&["lint-workflows", "--dir", &wf]);
    assert_error(
        &o,
        "lint-workflows",
        "actions/judge-tests-check/action.yml: without job mutants-run it must take no input mutants-shards and call check-tests --no-mutants",
    );
    assert_error(
        &o,
        "lint-workflows",
        "mutants-nightly.yml: must run on schedule and workflow_dispatch only",
    );
    assert!(!o.stdout.contains(": missing ("), "{}", o.stdout);
}

#[test]
fn lint_workflows_checks_the_locks_it_is_given() {
    let root = temp("lint-locks");
    put(
        &root,
        ".github/workflows/w.yml",
        &GOOD_WF.replace(
            "      - run: echo hi\n",
            &format!("      - uses: o/r@{ACTION_SHA}\n"),
        ),
    );
    let wf = p(&root, ".github/workflows");
    let empty = put(&root, "empty.lock", "# nothing\n");
    let o = xtask(&["lint-workflows", "--dir", &wf, "--actions-lock", &empty]);
    assert_error(
        &o,
        "lint-workflows",
        &format!("o/r@{ACTION_SHA} is not listed in locks/actions.lock"),
    );
    let full = put(&root, "full.lock", &format!("o/r@{ACTION_SHA} v1\n"));
    let o = xtask(&["lint-workflows", "--dir", &wf, "--actions-lock", &full]);
    assert_eq!(o.code, Some(0), "{}", o.stdout);
    let bad = put(&root, "bad.lock", "not a lock line\n");
    let o = xtask(&["lint-workflows", "--dir", &wf, "--actions-lock", &bad]);
    assert_error(&o, "lint-workflows", "actions.lock line 1");
    let tb = put(&root, "tb.lock", "nope\n");
    let o = xtask(&["lint-workflows", "--dir", &wf, "--toolbox-lock", &tb]);
    assert_error(&o, "lint-workflows", "toolbox.lock");
}

// ---- GitHub JSON decisions ------------------------------------------------

#[test]
fn resolve_pr_prints_the_matching_pr_number() {
    let d = temp("resolve");
    let pulls = put(
        &d,
        "pulls.json",
        &format!(
            r#"[{{"number":7,"state":"open","head":{{"sha":"{SHA}","repo":{{"full_name":"o/r"}}}},"base":{{"ref":"main"}}}},
{{"number":8,"state":"open","head":{{"sha":"{SHA2}","repo":{{"full_name":"o/r"}}}},"base":{{"ref":"main"}}}}]"#
        ),
    );
    let o = xtask(&["resolve-pr", "--pulls", &pulls, "--sha", SHA]);
    assert_eq!((o.code, o.stdout.as_str()), (Some(0), "7\n"));
    let o = xtask(&[
        "resolve-pr",
        "--pulls",
        &pulls,
        "--sha",
        SHA2,
        "--head-repo",
        "o/r",
    ]);
    assert_eq!((o.code, o.stdout.as_str()), (Some(0), "8\n"));
    let o = xtask(&[
        "resolve-pr",
        "--pulls",
        &pulls,
        "--sha",
        SHA2,
        "--head-repo",
        "x/y",
    ]);
    assert_error(&o, "resolve-pr", "from x/y to main, found 0");
    let o = xtask(&[
        "resolve-pr",
        "--pulls",
        &pulls,
        "--sha",
        SHA,
        "--base",
        "dev",
    ]);
    assert_error(&o, "resolve-pr", "to dev, found 0");
}

#[test]
fn check_pr_accepts_an_open_ready_pr_on_the_right_head() {
    let d = temp("check-pr");
    let pr = |draft: bool, sha: &str| {
        format!(
            r#"{{"number":7,"state":"open","draft":{draft},"base":{{"ref":"main"}},"head":{{"sha":"{sha}"}}}}"#
        )
    };
    let ok = put(&d, "ok.json", &pr(false, SHA));
    let o = xtask(&["check-pr", "--pr", &ok, "--number", "7", "--sha", SHA]);
    assert_eq!((o.code, o.stdout.as_str()), (Some(0), "check-pr: ok\n"));
    let draft = put(&d, "draft.json", &pr(true, SHA));
    let o = xtask(&["check-pr", "--pr", &draft, "--number", "7", "--sha", SHA]);
    assert_error(&o, "check-pr", "is a draft");
    let o = xtask(&["check-pr", "--pr", &ok, "--number", "7", "--sha", SHA2]);
    assert_error(&o, "check-pr", "head moved");
    let o = xtask(&["check-pr", "--pr", &ok, "--number", "x", "--sha", SHA]);
    assert_error(&o, "check-pr", "--number: not a number");
}

#[test]
fn check_ci_ok_and_pushed_at_read_the_api_json() {
    let d = temp("ci");
    let runs = put(
        &d,
        "runs.json",
        &format!(
            r#"{{"check_runs":[{{"id":1,"name":"ci-ok","head_sha":"{SHA}","status":"completed","conclusion":"success","app":{{"id":99}}}}]}}"#
        ),
    );
    let o = xtask(&[
        "check-ci-ok",
        "--check-runs",
        &runs,
        "--sha",
        SHA,
        "--app-id",
        "99",
    ]);
    assert_eq!((o.code, o.stdout.as_str()), (Some(0), "check-ci-ok: ok\n"));
    let o = xtask(&[
        "check-ci-ok",
        "--check-runs",
        &runs,
        "--sha",
        SHA,
        "--app-id",
        "15368",
    ]);
    assert_error(&o, "check-ci-ok", "not allowed");
    let o = xtask(&[
        "check-ci-ok",
        "--check-runs",
        &runs,
        "--sha",
        SHA2,
        "--app-id",
        "99",
    ]);
    assert_error(&o, "check-ci-ok", "not on the current head sha");

    let wr = put(
        &d,
        "workflow-runs.json",
        &format!(
            r#"{{"workflow_runs":[
{{"head_sha":"{SHA}","event":"pull_request","path":".github/workflows/evidence.yml","created_at":"2026-12-01T10:00:05Z"}},
{{"head_sha":"{SHA}","event":"pull_request","path":".github/workflows/evidence.yml@refs/pull/7/merge","created_at":"2026-12-01T10:00:00Z"}}]}}"#
        ),
    );
    let o = xtask(&["pushed-at", "--runs", &wr, "--sha", SHA]);
    assert_eq!((o.code, o.stdout.as_str()), (Some(0), "1796119200\n"));
}

#[test]
fn check_merge_request_prints_the_accepted_comment_id() {
    let d = temp("merge-request");
    let comments = put(
        &d,
        "comments.json",
        &format!(
            r#"[{{"id":31,"user":{{"id":5,"type":"User","login":"bot"}},"body":"merge-request: {SHA}","created_at":"2026-12-01T10:00:05Z","updated_at":"2026-12-01T10:00:05Z"}}]"#
        ),
    );
    let args = |pushed: &'static str| {
        vec![
            "check-merge-request",
            "--comments",
            comments.as_str(),
            "--bot",
            "bot",
            "--bot-id",
            "5",
            "--sha",
            SHA,
            "--pushed-at",
            pushed,
        ]
    };
    let o = xtask(&args("1796119200"));
    assert_eq!((o.code, o.stdout.as_str()), (Some(0), "31\n"));
    let o = xtask(&args("1796119205"));
    assert_error(&o, "check-merge-request", "predates the latest push");
}

#[test]
fn check_env_approval_names_the_approver() {
    let d = temp("env-approval");
    let env = put(
        &d,
        "env.json",
        r#"{"name":"guard-approve","can_admins_bypass":false,"protection_rules":[{"type":"required_reviewers","reviewers":[{"type":"User","reviewer":{"id":11}}]}]}"#,
    );
    let approvals = put(
        &d,
        "approvals.json",
        r#"[{"state":"approved","user":{"id":11},"environments":[{"name":"guard-approve"}]}]"#,
    );
    let base = [
        "check-env-approval",
        "--env",
        env.as_str(),
        "--approvals",
        approvals.as_str(),
        "--name",
        "guard-approve",
        "--approver-id",
        "11",
        "--bot-id",
        "99",
    ];
    let mut a = base.to_vec();
    a.extend(["--run-attempt", "1"]);
    let o = xtask(&a);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim(),
        "check-env-approval: run attempt 1 approved by the pinned approver 11"
    );
    let mut a = base.to_vec();
    a.extend(["--run-attempt", "2"]);
    assert_error(
        &xtask(&a),
        "check-env-approval",
        "no approval of environment guard-approve",
    );
    let mut a = base.to_vec();
    a.extend(["--run-attempt", "x"]);
    assert_error(&xtask(&a), "check-env-approval", "bad --run-attempt");
}

#[test]
fn derezz_plan_deletes_old_closed_branches_and_lists_stale_ones() {
    let d = temp("derezz");
    let node = |name: &str, committed: &str, prs: &str| {
        format!(
            r#"{{"name":"{name}","target":{{"committedDate":"{committed}"}},"associatedPullRequests":{{"pageInfo":{{"hasNextPage":false}},"nodes":[{prs}]}}}}"#
        )
    };
    let g = format!(
        r#"{{"data":{{"repository":{{"refs":{{"pageInfo":{{"hasNextPage":false}},"nodes":[{},{},{}]}}}}}}}}"#,
        // closed 3 days before `now`: deleted when max age is 2 days
        node(
            "old",
            "2026-01-01T00:00:00Z",
            r#"{"state":"MERGED","closedAt":"2026-12-07T00:00:00Z"}"#
        ),
        // closed 1.5 days before `now`: kept (inside 2 days), and its head is old: stale
        node(
            "recent",
            "2026-01-01T00:00:00Z",
            r#"{"state":"CLOSED","closedAt":"2026-12-08T12:00:00Z"}"#
        ),
        // no PR, head committed 1.5 days before `now`: neither
        node("fresh", "2026-12-08T12:00:00Z", ""),
    );
    let graphql = put(&d, "refs.json", &g);
    let (del, stale) = (p(&d, "delete.txt"), p(&d, "stale.txt"));
    let o = xtask(&[
        "derezz-plan",
        "--graphql",
        &graphql,
        "--now",
        "2026-12-10T00:00:00Z",
        "--max-age-days",
        "2",
        "--delete-out",
        &del,
        "--stale-out",
        &stale,
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim(),
        "derezz-plan: 1 to delete, 1 stale remaining"
    );
    assert_eq!(std::fs::read_to_string(&del).unwrap(), "wip/old\n");
    assert_eq!(std::fs::read_to_string(&stale).unwrap(), "wip/recent\n");
    let o = xtask(&[
        "derezz-plan",
        "--graphql",
        &graphql,
        "--now",
        "2026-12-10",
        "--max-age-days",
        "2",
        "--delete-out",
        &del,
        "--stale-out",
        &stale,
    ]);
    assert_error(&o, "derezz-plan", "bad timestamp");
}

// ---- protected paths and the FLYNN KEY guard -------------------------------

#[test]
fn check_protected_lists_hits_and_counts_clean_changes() {
    let d = temp("protected");
    let prot = put(&d, "protected.txt", "# list\n.github/\nlocks/\n");
    let clean = put(&d, "clean.txt", "src/lib.rs\ndocs/a.md\n\n");
    let o = xtask(&["check-protected", "--changed", &clean, "--protected", &prot]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(o.stdout.trim(), "check-protected: ok (2 changed paths)");
    let hit = put(&d, "hit.txt", "src/lib.rs\nlocks/actions.lock\n");
    let o = xtask(&["check-protected", "--changed", &hit, "--protected", &prot]);
    assert_error(
        &o,
        "check-protected",
        "need a human (FLYNN KEY) review path",
    );
    assert!(o.stdout.contains("  locks/actions.lock"), "{}", o.stdout);
    assert!(!o.stdout.contains("  src/lib.rs"), "{}", o.stdout);
    let none = put(&d, "none.txt", "# nothing\n");
    let o = xtask(&["check-protected", "--changed", &clean, "--protected", &none]);
    assert_error(&o, "check-protected", "protected-paths list is empty");
}

#[test]
fn guard_check_passes_unprotected_changes_and_blocks_protected_ones() {
    let d = temp("guard");
    let prot = put(&d, "protected.txt", "# list\n.github/\nlocks/\n");
    let signers = put(&d, "allowed_signers", "# none\n");
    let empty = put(&d, "empty.json", "[]");
    let out = p(&d, "guard.json");
    // A real repository: guard-check lists the PR tree to refuse gitlinks.
    git(&d, &["init", "-q", "-b", "main", "repo"]);
    let repo = d.join("repo");
    put(&d, "repo/README.md", "base\n");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "base"]);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    put(&d, "repo/src/lib.rs", "pub fn f() {}\n");
    put(&d, "repo/docs/a.md", "docs\n");
    put(&d, "repo/locks/actions.lock", "# lock\n");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "head"]);
    let head = git(&repo, &["rev-parse", "HEAD"]);
    let git_dir = p(&d, "repo/.git");
    let run = |changed: &str| {
        let ch = put(&d, "changed.txt", changed);
        xtask(&[
            "guard-check",
            "--git-dir",
            &git_dir,
            "--base",
            &base,
            "--head",
            &head,
            "--changed",
            &ch,
            "--protected",
            &prot,
            "--pr",
            "7",
            "--comments",
            &empty,
            "--repo-comments",
            &empty,
            "--repo-comments-since",
            "1796000000",
            "--bot-id",
            "5",
            "--allowed-signers",
            &signers,
            "--flynn-key-fp",
            "SHA256:x",
            "--now",
            "1796119200",
            "--out",
            &out,
        ])
    };
    let o = run("src/lib.rs\ndocs/a.md\n");
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim(),
        "guard-check: ok (2 changed paths, none protected)"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(v["guarded"], false);
    let o = run("src/lib.rs\nlocks/actions.lock\n");
    assert_error(&o, "guard-check", "has no valid FLYNN KEY guard card");
}

#[test]
fn rinzler_fresh_and_sealed_run_are_routed_and_fail_closed() {
    let d = temp("routed");
    std::fs::create_dir_all(d.join("api")).unwrap();
    let o = xtask(&[
        "rinzler-fresh",
        "--rinzler-api",
        &p(&d, "api"),
        "--git-dir",
        &p(&d, "no-such.git"),
        "--rev",
        SHA,
        "--now",
        "1796119200",
    ]);
    assert_error(
        &o,
        "rinzler-fresh",
        "rinzler-stale: the RINZLER night shift on main: no run list (runs.json); failing closed",
    );
    let o = xtask(&[
        "sealed-run",
        "--nextest",
        "/bin/false",
        "--image",
        "x",
        "--room",
        "r",
        "--src",
        "rel/src",
        "--target",
        &p(&d, "t"),
        "--meta",
        &p(&d, "m"),
        "--work",
        &p(&d, "w"),
        "--out",
        &p(&d, "o"),
    ]);
    assert_error(&o, "sealed-run", "sealed-room: bad path \"rel/src\"");
}

#[test]
fn zoo_diff_and_verify_miracle_report_check_failures_not_usage_errors() {
    let d = temp("zoo");
    let o = xtask(&["zoo-diff", "--git-dir", &p(&d, "no-such.git"), "--rev", SHA]);
    assert_error(&o, "zoo-diff", "");
    let o = xtask(&[
        "zoo-diff",
        "--git-dir",
        &p(&d, "no-such.git"),
        "--rev",
        SHA,
        "--pr-rev",
        "zz",
    ]);
    assert_error(&o, "zoo-diff", "not a full lowercase 40-hex commit sha");
    let o = xtask(&[
        "verify-miracle",
        "--locks",
        &p(&d, "locks"),
        "--flynn-key-fp",
        "SHA256:x",
        "--git-dir",
        &p(&d, "no-such.git"),
        "--commit",
        SHA,
    ]);
    assert_error(&o, "verify-miracle", "");
}

#[test]
fn zoo_diff_hands_the_rinzler_api_dir_and_now_to_the_behavioural_check() {
    // A zoo with one setup (so it is not "empty"), and a PR that changes a
    // protected path: the behavioural check must run, through the API dir.
    let d = temp("zoo-api");
    let repo = d.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    put(&repo, "locks/protected-paths.txt", "gate/\n");
    put(&repo, "zoo/setup/s.diff", "diff --git a/x b/x\n");
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "main"]);
    let main = git(&repo, &["rev-parse", "HEAD"]);
    put(&repo, "gate/w", "x\n");
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "pr"]);
    let pr = git(&repo, &["rev-parse", "HEAD"]);
    let gd = p(&repo, ".git");
    let api = d.join("api");
    std::fs::create_dir_all(&api).unwrap();
    let base = [
        "zoo-diff",
        "--git-dir",
        &gd,
        "--rev",
        &main,
        "--pr-rev",
        &pr,
    ];
    // With the API dir and the clock: its verdict (this dir has no artifacts).
    let o = xtask(&[&base[..], &["--rinzler-api", &p(&d, "api"), "--now", "1"]].concat());
    assert_error(&o, "zoo-diff", "no artifact list");
    assert!(
        !o.stdout.contains("no RINZLER API data given"),
        "{}",
        o.stdout
    );
    // Without them: the check refuses for want of data.
    let o = xtask(&base);
    assert_error(&o, "zoo-diff", "no RINZLER API data given");
}

/// D-171 #2: `rinzler-fresh --warn-only` (the judge's mode) turns a red or
/// stale night into a warning and exits 0.
#[test]
fn rinzler_fresh_warn_only_never_blocks() {
    let d = temp("warn-only");
    std::fs::create_dir_all(d.join("api")).unwrap();
    let o = xtask(&[
        "rinzler-fresh",
        "--rinzler-api",
        &p(&d, "api"),
        "--git-dir",
        &p(&d, "no-such.git"),
        "--rev",
        SHA,
        "--now",
        "1796119200",
        "--warn-only",
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout,
        "::warning title=xtask rinzler-fresh::D-171: warn-only, not blocking: rinzler-stale: the RINZLER night shift on main: no run list (runs.json); failing closed\nrinzler-fresh: warn-only (D-171), not blocking\n"
    );
}

/// D-171: `zoo-diff --night` (the judge's mode) passes a judge-path PR
/// without RINZLER API data, and takes none.
#[test]
fn zoo_diff_night_needs_no_rinzler_marker_and_takes_no_api_data() {
    let d = temp("zoo-night");
    let repo = d.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    put(&repo, "locks/protected-paths.txt", "gate/\n");
    put(&repo, "zoo/setup/s.diff", "diff --git a/x b/x\n");
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "main"]);
    let main = git(&repo, &["rev-parse", "HEAD"]);
    put(&repo, "gate/w", "x\n");
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "pr"]);
    let pr = git(&repo, &["rev-parse", "HEAD"]);
    let gd = p(&repo, ".git");
    let base = [
        "zoo-diff",
        "--git-dir",
        &gd,
        "--rev",
        &main,
        "--pr-rev",
        &pr,
    ];
    let o = xtask(&[&base[..], &["--night"]].concat());
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.starts_with("zoo-diff: "), "{}", o.stdout);
    assert!(
        o.stdout
            .contains("the PR changes 1 judge path(s): behavioural zoo-diff runs at night (D-171"),
        "{}",
        o.stdout
    );
    for extra in [
        &["--rinzler-api", "x"][..],
        &["--now", "1"][..],
        &["--rinzler-api", "x", "--now", "1"][..],
    ] {
        let o = xtask(&[&base[..], &["--night"], extra].concat());
        assert_eq!(o.code, Some(2), "{extra:?}: {}{}", o.stdout, o.stderr);
        assert!(
            o.stderr
                .contains("--night takes no RINZLER API data (--rinzler-api, --now)"),
            "{}",
            o.stderr
        );
    }
    // Without --night: the per-PR rule, as before.
    let o = xtask(&base);
    assert_error(&o, "zoo-diff", "zoo-diff-not-run");
}

/// `room-exec` runs `docker` from PATH and exits with the child's status
/// (a signal as 128 + its number; no docker is 125). A fake docker stands in
/// (under the target tmp dir when writable, else `temp_dir()`: the sealed
/// test room mounts the target read-only and gives tests an exec /tmp).
#[test]
fn room_exec_exits_with_the_status_of_docker() {
    use std::os::unix::fs::PermissionsExt;
    let t = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let t_ok = std::fs::create_dir_all(&t).is_ok() && {
        let p = t.join(format!(
            ".probe-{}-{:?}-{}",
            std::process::id(),
            std::thread::current().id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&p, b"").is_ok() && std::fs::remove_file(&p).is_ok()
    };
    let root = if t_ok { t } else { std::env::temp_dir() };
    let d = root.join(format!("room-exec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let run = |path: &Path| -> Option<i32> {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["room-exec", "room-1", "/w/target/debug/deps/t-1"])
            .env_clear()
            .env("PATH", path)
            .env("GRID_ROOM_TARGET", "/w/target")
            .status()
            .unwrap()
            .code()
    };
    let fake = |body: &str| {
        let f = d.join("docker");
        std::fs::write(&f, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    fake("exit 7");
    assert_eq!(run(&d), Some(7));
    fake("kill -9 $$");
    assert_eq!(run(&d), Some(128 + 9));
    std::fs::remove_file(d.join("docker")).unwrap();
    assert_eq!(run(&d), Some(125));
    let _ = std::fs::remove_dir_all(&d);
}

// ---- the repo-reading commands ----------------------------------------------

#[test]
fn check_ignored_flags_tracked_files_that_are_gitignored() {
    let d = temp("ignored");
    git(&d, &["init", "-q"]);
    put(&d, ".gitignore", "target/\n");
    put(&d, "keep.rs", "x\n");
    put(&d, "target/out.bin", "y\n");
    git(&d, &["add", ".gitignore", "keep.rs"]);
    let o = xtask(&["check-ignored", "--repo", d.to_str().unwrap()]);
    assert_eq!(
        (o.code, o.stdout.as_str()),
        (Some(0), "check-ignored: ok\n")
    );
    git(&d, &["add", "-f", "target/out.bin"]);
    let o = xtask(&["check-ignored", "--repo", d.to_str().unwrap()]);
    assert_error(&o, "check-ignored", "R7: 1 tracked file(s) are gitignored");
    assert!(o.stdout.contains("  target/out.bin"), "{}", o.stdout);
}

/// The gate self-check builds a small repository with every kind of change;
/// reuse it (and its test reports and mutants evidence) for the commands that
/// read a git repository. A stand-in `privacy-gate` is enough for that.
struct Fx {
    work: PathBuf,
    repo: PathBuf,
    base: String,
    head: String,
    todo_head: String,
}

fn fixture() -> &'static Fx {
    static FX: OnceLock<Fx> = OnceLock::new();
    FX.get_or_init(|| {
        let root = temp("fixture");
        let pdir = root.join("privacy");
        put(
            &pdir,
            "canaries.txt",
            "# synthetic\nchat FIXTURE-MARK-1111\nlog FIXTURE-MARK-2222\n",
        );
        put(
            &pdir,
            "identities.txt",
            "Fixture Bot <fixture@example.com>\n",
        );
        let work = root.join("work");
        let x = env!("CARGO_BIN_EXE_xtask");
        let o = xtask(&[
            "canaries",
            "--xtask",
            x,
            "--privacy-gate",
            "true",
            "--privacy-dir",
            pdir.to_str().unwrap(),
            "--work",
            work.to_str().unwrap(),
        ]);
        assert_eq!(o.code, Some(1), "{}", o.stdout);
        let repo = work.join("repo");
        let head = git(&repo, &["rev-parse", "HEAD"]);
        let base = git(&repo, &["rev-list", "--max-parents=0", "HEAD"]);
        let todo_head = git(&repo, &["log", "-g", "--format=%H %s"])
            .lines()
            .find_map(|l| l.strip_suffix(" stub out add").map(str::to_string))
            .expect("the todo!() canary commit is in the reflog");
        Fx {
            work,
            repo,
            base,
            head,
            todo_head,
        }
    })
}

fn gd(fx: &Fx) -> String {
    fx.repo.join(".git").to_str().unwrap().to_string()
}

#[test]
fn canaries_write_numbered_reports_and_exit_codes_for_the_mutants_evidence() {
    let fx = fixture();
    // One numbered report per check-diff run (1..=5), none numbered 0.
    for n in 1..=5 {
        assert!(
            fx.work.join(format!("check-diff-{n}.json")).is_file(),
            "check-diff-{n}.json"
        );
    }
    assert!(!fx.work.join("check-diff-0.json").exists());
    assert!(!fx.work.join("check-diff-6.json").exists());
    assert!(!fx.work.join("check-diff--1.json").exists());
    let exit_code = |tag: &str, run: &str| {
        std::fs::read_to_string(
            fx.work
                .join(format!("mutants-{tag}/shard-0/mutants-{run}.exit")),
        )
        .unwrap()
    };
    // cargo-mutants exits 2 when a mutant was missed, 0 otherwise.
    assert_eq!(exit_code("weakened", "packages"), "2\n");
    assert_eq!(exit_code("weakened", "diff"), "0\n");
    assert_eq!(exit_code("clean", "diff"), "0\n");
}

#[test]
fn check_tests_judges_a_clean_run_and_a_skipped_test() {
    let fx = fixture();
    let w = |f: &str| fx.work.join(f).to_str().unwrap().to_string();
    let common = |list: &str, junit: &str| {
        xtask(&[
            "check-tests",
            "--list",
            &w(list),
            "--junit",
            &w(junit),
            "--git-dir",
            &gd(fx),
            "--base",
            &fx.base,
            "--head",
            &fx.head,
            "--mutants",
            &w("mutants-clean"),
            // The fixture has a product workspace (D-147): its own report.
            "--product-list",
            &w("product-list-clean.json"),
            "--product-junit",
            &w("product-junit-clean.xml"),
            "--product-inspect",
            &w("product-inspect-clean.json"),
            "--product-metadata",
            &w("product-metadata-clean.json"),
        ])
    };
    let o = common("list-clean.json", "junit-clean.xml");
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.trim_end().ends_with("check-tests: 3 tests passed"),
        "{}",
        o.stdout
    );
    let o = common("list-skipped.json", "junit-skipped.xml");
    assert_error(
        &o,
        "check-tests",
        "test not passed (Skipped): demo tests::later",
    );
    assert!(!o.stdout.contains("tests passed"), "{}", o.stdout);
    // Without the mutants evidence the planned run is missing.
    let o = xtask(&[
        "check-tests",
        "--list",
        &w("list-clean.json"),
        "--junit",
        &w("junit-clean.xml"),
        "--git-dir",
        &gd(fx),
        "--base",
        &fx.base,
        "--head",
        &fx.head,
    ]);
    assert_error(&o, "check-tests", "mutants-missing");
}

#[test]
fn inventory_writes_both_locks() {
    let fx = fixture();
    let d = temp("inventory");
    let (t, e) = (p(&d, "tests.lock"), p(&d, "escapes.lock"));
    let o = xtask(&[
        "inventory",
        "--git-dir",
        &gd(fx),
        "--rev",
        &fx.head,
        "--tests-out",
        &t,
        "--escapes-out",
        &e,
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(o.stdout.trim(), "inventory: 2 test(s), 0 escape hatch(es)");
    assert!(
        std::fs::read_to_string(&t)
            .unwrap()
            .ends_with("demo tests::adds\npdemo tests::holds\n")
    );
    assert!(
        std::fs::read_to_string(&e)
            .unwrap()
            .lines()
            .all(|l| l.starts_with('#'))
    );
}

#[test]
fn mutants_plan_and_mutants_lock_read_the_sandbox_evidence() {
    let fx = fixture();
    let d = temp("mutants");
    let out = p(&d, "plan");
    let o = xtask(&[
        "mutants-plan",
        "--git-dir",
        &gd(fx),
        "--base",
        &fx.base,
        "--head",
        &fx.head,
        "--out-dir",
        &out,
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(o.stdout.trim(), "mutants-plan: runs [diff]");
    assert_eq!(
        std::fs::read_to_string(p(&d, "plan/diff-files.txt")).unwrap(),
        "crates/demo/src/lib.rs\n"
    );
    assert_eq!(
        std::fs::read_to_string(p(&d, "plan/packages.txt")).unwrap(),
        ""
    );

    // A full run as the baseline workflow lays it out: DIR/shard-0/mutants-full*.
    let src = fx.work.join("mutants-weakened/shard-0");
    let full = d.join("full/shard-0");
    std::fs::create_dir_all(&full).unwrap();
    for (from, to) in [
        ("mutants-packages.exit", "mutants-full.exit"),
        ("mutants-packages-list.json", "mutants-full-list.json"),
        ("mutants-packages.json", "mutants-full.json"),
    ] {
        std::fs::copy(src.join(from), full.join(to)).unwrap();
    }
    let lock = p(&d, "missed.lock");
    let unviable = p(&d, "unviable.lock");
    let o = xtask(&[
        "mutants-lock",
        "--git-dir",
        &gd(fx),
        "--rev",
        &fx.head,
        "--mutants",
        &p(&d, "full"),
        "--shards",
        "1",
        "--out",
        &lock,
        "--unviable-out",
        &unviable,
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim(),
        "mutants-lock: 1 missed, 0 unviable of 1 mutants tested"
    );
    let u = std::fs::read_to_string(&unviable).unwrap();
    assert!(u.lines().all(|l| l.starts_with('#')), "{u}");
    let text = std::fs::read_to_string(&lock).unwrap();
    let rows: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(rows.len(), 1, "{text}");
    assert!(rows[0].starts_with("crates/demo/src/lib.rs\t"), "{text}");
    assert!(rows[0].contains("replace add -> u32 with 1"), "{text}");
}

#[test]
fn prepare_scan_and_export_tree_read_the_object_store() {
    let fx = fixture();
    let d = temp("scan");
    let out = p(&d, "scan");
    std::fs::create_dir_all(&out).unwrap();
    let o = xtask(&[
        "prepare-scan",
        "--git-dir",
        &gd(fx),
        "--base-ref",
        &fx.base,
        "--head",
        &fx.head,
        "--out-dir",
        &out,
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim(),
        format!("prepare-scan: base {}, head {}", fx.base, fx.head)
    );
    assert_eq!(
        std::fs::read_to_string(p(&d, "scan/base.txt")).unwrap(),
        format!("{}\n", fx.base)
    );
    assert_eq!(
        std::fs::read_to_string(p(&d, "scan/changed.txt")).unwrap(),
        "README.md\ncrates/demo/src/lib.rs\n"
    );

    let dst = p(&d, "export");
    let o = xtask(&[
        "export-tree",
        "--git-dir",
        &gd(fx),
        "--rev",
        &fx.head,
        "--paths",
        "README.md  privacy",
        "--out",
        &dst,
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim(),
        format!(
            "export-tree: 3 file(s) under README.md, privacy at {}",
            fx.head
        )
    );
    assert!(d.join("export/privacy/canaries.txt").is_file());
    let o = xtask(&[
        "export-tree",
        "--git-dir",
        &gd(fx),
        "--rev",
        &fx.head,
        "--paths",
        " ",
        "--out",
        &dst,
    ]);
    assert_eq!(o.code, Some(2));
    assert!(o.stderr.contains("--paths is empty"), "{}", o.stderr);
}

#[test]
fn check_diff_validates_the_base_and_reports_findings() {
    let fx = fixture();
    let empty_tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    let o = xtask(&[
        "check-diff",
        "--git-dir",
        &gd(fx),
        "--base",
        &fx.base,
        "--head",
        &fx.head,
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim(),
        "check-diff: ok (no secrets, stubs or weakened assertions)"
    );
    let o = xtask(&[
        "check-diff",
        "--git-dir",
        &gd(fx),
        "--base",
        empty_tree,
        "--head",
        &fx.head,
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    // A base that is neither the empty tree nor a full sha is refused up front.
    let o = xtask(&[
        "check-diff",
        "--git-dir",
        &gd(fx),
        "--base",
        "zz",
        "--head",
        &fx.head,
    ]);
    assert_error(&o, "check-diff", "not a full lowercase 40-hex commit sha");
    // A stubbed-out function is a finding, written to --json-out too.
    let d = temp("check-diff");
    let json = p(&d, "findings.json");
    let o = xtask(&[
        "check-diff",
        "--git-dir",
        &gd(fx),
        "--base",
        &fx.base,
        "--head",
        &fx.todo_head,
        "--json-out",
        &json,
    ]);
    assert_error(&o, "check-diff", "todo: crates/demo/src/lib.rs:");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    assert_eq!(
        (v["ok"].as_bool(), v["count"].as_u64()),
        (Some(false), Some(1))
    );
    // And a clean run writes ok: true.
    let json2 = p(&d, "clean.json");
    let o = xtask(&[
        "check-diff",
        "--git-dir",
        &gd(fx),
        "--base",
        &fx.base,
        "--head",
        &fx.head,
        "--json-out",
        &json2,
    ]);
    assert_eq!(o.code, Some(0));
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json2).unwrap()).unwrap();
    assert_eq!(
        (v["ok"].as_bool(), v["count"].as_u64()),
        (Some(true), Some(0))
    );
}

// ---- evidence ----------------------------------------------------------------

#[test]
fn make_and_verify_evidence_round_trip() {
    let fx = fixture();
    let d = temp("evidence");
    let w = |f: &str| fx.work.join(f).to_str().unwrap().to_string();
    let bundle = p(&d, "bundle.json");
    // --privacy-unavailable is a flag: it takes no value, even as the last argument.
    let o = xtask(&[
        "make-evidence",
        "--head-sha",
        SHA,
        "--list",
        &w("list-clean.json"),
        "--junit",
        &w("junit-clean.xml"),
        "--out",
        &bundle,
        "--privacy-unavailable",
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim(),
        "evidence: 2 tests: 2 passed, 0 failed, 0 skipped, 0 not run"
    );

    let report = put(&d, "scan.json", r#"{"findings":[],"ok":true}"#);
    let bundle2 = p(&d, "bundle2.json");
    let o = xtask(&[
        "make-evidence",
        "--head-sha",
        SHA,
        "--list",
        &w("list-clean.json"),
        "--junit",
        &w("junit-clean.xml"),
        "--out",
        &bundle2,
        "--privacy-scan",
        &report,
        "--privacy-scan-exit",
        "0",
        "--privacy-meta",
        &report,
        "--privacy-meta-exit",
        "0",
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    let verify = |bundle: &str, sha: &str, exit: &str| {
        xtask(&[
            "verify-evidence",
            bundle,
            "--sha",
            sha,
            "--privacy-scan",
            &report,
            "--privacy-scan-exit",
            exit,
            "--privacy-meta",
            &report,
            "--privacy-meta-exit",
            "0",
        ])
    };
    let o = verify(&bundle2, SHA, "0");
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(o.stdout.trim(), "verify-evidence: ok (2 tests passed)");
    assert_error(
        &verify(&bundle2, SHA2, "0"),
        "verify-evidence",
        "!= judged head",
    );
    assert_error(
        &verify(&bundle2, SHA, "1"),
        "verify-evidence",
        "judge privacy-gate scan failed",
    );
    assert_error(
        &verify(&bundle, SHA, "0"),
        "verify-evidence",
        "privacy-gate was unavailable",
    );
    // A missing or malformed privacy report is only tolerated when making the bundle.
    let o = xtask(&[
        "make-evidence",
        "--head-sha",
        SHA,
        "--list",
        &w("list-clean.json"),
        "--junit",
        &w("junit-clean.xml"),
        "--out",
        &p(&d, "b3.json"),
        "--privacy-scan",
        &p(&d, "missing.json"),
        "--privacy-scan-exit",
        "2",
        "--privacy-meta",
        &report,
        "--privacy-meta-exit",
        "0",
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    let o = xtask(&[
        "verify-evidence",
        &bundle2,
        "--sha",
        SHA,
        "--privacy-scan",
        &p(&d, "missing.json"),
        "--privacy-scan-exit",
        "0",
        "--privacy-meta",
        &report,
        "--privacy-meta-exit",
        "0",
    ]);
    assert_error(&o, "verify-evidence", "missing.json");
}

fn field(o: &Out, k: &str) -> String {
    o.stdout
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{k}=")))
        .unwrap_or_else(|| panic!("no {k}= in {:?}", o.stdout))
        .to_string()
}

/// D-056: the seed comes from the merge base and the head tree, the judge
/// refuses an injected one, and the evidence records the judge's value.
#[test]
fn derive_seed_is_tied_to_history_and_recorded_in_evidence() {
    let r = temp("seed");
    git(&r, &["init", "-q", "-b", "main"]);
    put(&r, "a.txt", "base\n");
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "base"]);
    let main = git(&r, &["rev-parse", "HEAD"]);
    git(&r, &["checkout", "-q", "-b", "pr"]);
    put(&r, "b.txt", "pr\n");
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "one"]);
    let h1 = git(&r, &["rev-parse", "HEAD"]);
    let gd = r.join(".git");
    let gd = gd.to_str().unwrap();
    let derive = |head: &str, extra: &[&str]| {
        let mut a = vec![
            "derive-seed",
            "--git-dir",
            gd,
            "--base",
            &main,
            "--head",
            head,
        ];
        a.extend_from_slice(extra);
        xtask(&a)
    };
    let s1 = derive(&h1, &["--judge"]);
    assert_eq!(s1.code, Some(0), "{}{}", s1.stdout, s1.stderr);
    let seed1 = field(&s1, "seed");
    assert_eq!(seed1.len(), 64);
    assert_eq!(field(&s1, "merge_base"), main);
    // Re-commit of the same content: same seed.
    git(&r, &["commit", "-q", "--amend", "-m", "one, reworded"]);
    let h2 = git(&r, &["rev-parse", "HEAD"]);
    assert_ne!(h1, h2);
    assert_eq!(field(&derive(&h2, &["--judge"]), "seed"), seed1);
    // Content change: new seed.
    put(&r, "b.txt", "pr two\n");
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "two"]);
    let h3 = git(&r, &["rev-parse", "HEAD"]);
    assert_ne!(field(&derive(&h3, &["--judge"]), "seed"), seed1);
    // Local runs may inject; the judge may not (flag or environment).
    let inj = "a".repeat(64);
    assert_eq!(field(&derive(&h2, &["--inject", &inj]), "seed"), inj);
    assert_error(
        &derive(&h2, &["--judge", "--inject", &inj]),
        "derive-seed",
        "refused",
    );
    let o = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args([
            "derive-seed",
            "--git-dir",
            gd,
            "--base",
            &main,
            "--head",
            &h2,
            "--judge",
        ])
        .env("GRID_TEST_SEED", &inj)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stdout).contains("refused"));
    // Without --judge the environment injects; a malformed value is an error.
    let env_run = |v: &str| {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args([
                "derive-seed",
                "--git-dir",
                gd,
                "--base",
                &main,
                "--head",
                &h2,
            ])
            .env("GRID_TEST_SEED", v)
            .output()
            .unwrap()
    };
    let o = env_run(&inj);
    assert!(String::from_utf8_lossy(&o.stdout).contains(&format!("seed={inj}\n")));
    assert_eq!(env_run("nothex").status.code(), Some(1));

    // Evidence: record the seed, then the judge verifies it against its own.
    let fx = fixture();
    let w = |f: &str| fx.work.join(f).to_str().unwrap().to_string();
    let (list, junit) = (w("list-clean.json"), w("junit-clean.xml"));
    let report = put(&r, "scan.json", r#"{"findings":[],"ok":true}"#);
    let make = |out: &str, seed: &[&str]| {
        let mut a = vec![
            "make-evidence",
            "--head-sha",
            SHA,
            "--list",
            &list,
            "--junit",
            &junit,
            "--out",
            out,
            "--privacy-scan",
            &report,
            "--privacy-scan-exit",
            "0",
            "--privacy-meta",
            &report,
            "--privacy-meta-exit",
            "0",
        ];
        a.extend_from_slice(seed);
        xtask(&a)
    };
    let with = p(&r, "with.json");
    let without = p(&r, "without.json");
    let seed_file = p(&r, "test-seed.txt");
    assert_eq!(
        make(&with, &["--seed", &seed1, "--seed-out", &seed_file]).code,
        Some(0)
    );
    // The bundle keeps schema v1 (main's verifier refuses unknown fields);
    // the seed is in its own file.
    assert!(
        !std::fs::read_to_string(&with)
            .unwrap()
            .contains("test_seed")
    );
    assert_eq!(
        std::fs::read_to_string(&seed_file).unwrap(),
        format!("{seed1}\n")
    );
    assert_eq!(make(&without, &[]).code, Some(0));
    assert_error(
        &make(
            &p(&r, "bad.json"),
            &["--seed", "xyz", "--seed-out", &p(&r, "s2")],
        ),
        "make-evidence",
        "--seed",
    );
    assert_error(
        &make(&p(&r, "bad.json"), &["--seed", &seed1]),
        "make-evidence",
        "--seed-out",
    );
    let verify = |bundle: &str, seed: &[&str]| {
        let mut a = vec![
            "verify-evidence",
            bundle,
            "--sha",
            SHA,
            "--privacy-scan",
            &report,
            "--privacy-scan-exit",
            "0",
            "--privacy-meta",
            &report,
            "--privacy-meta-exit",
            "0",
        ];
        a.extend_from_slice(seed);
        xtask(&a)
    };
    let o = verify(&with, &["--seed", &seed1, "--seed-file", &seed_file]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim(),
        format!("verify-evidence: ok (2 tests passed, test seed {seed1})")
    );
    // No seed on the judge side: schema-v1 behaviour.
    assert_eq!(verify(&without, &[]).code, Some(0));
    assert_eq!(verify(&with, &[]).code, Some(0));
    // The judge's derived value must be on record: a re-rolled seed, or none, fails.
    let other = field(&derive(&h3, &["--judge"]), "seed");
    assert_error(
        &verify(&with, &["--seed", &other, "--seed-file", &seed_file]),
        "verify-evidence",
        "derived seed",
    );
    assert_error(
        &verify(&without, &["--seed", &seed1]),
        "verify-evidence",
        "does not record",
    );
    // A missing, linked or malformed seed file fails closed.
    assert_error(
        &verify(
            &with,
            &["--seed", &seed1, "--seed-file", &p(&r, "none.txt")],
        ),
        "verify-evidence",
        "seed file",
    );
    let bad_file = put(&r, "bad-seed.txt", "not a seed\n");
    assert_error(
        &verify(&with, &["--seed", &seed1, "--seed-file", &bad_file]),
        "verify-evidence",
        "seed file",
    );
    let link = p(&r, "link-seed.txt");
    std::os::unix::fs::symlink(&seed_file, &link).unwrap();
    assert_error(
        &verify(&with, &["--seed", &seed1, "--seed-file", &link]),
        "verify-evidence",
        "seed file",
    );
    // A bundle that still carries a seed (RINZLER's synthesized ones) is
    // checked too, and must agree with the file.
    let carried = put(
        &r,
        "carried.json",
        &std::fs::read_to_string(&with).unwrap().replacen(
            '{',
            &format!("{{\n  \"test_seed\": \"{other}\","),
            1,
        ),
    );
    assert_error(
        &verify(&carried, &["--seed", &seed1, "--seed-file", &seed_file]),
        "verify-evidence",
        "derived seed",
    );
    assert_eq!(verify(&carried, &["--seed", &other]).code, Some(0));
}

/// A tiny repository whose verdict path is one workflow calling one xtask
/// subcommand. Returns its directory.
fn tcb_repo() -> PathBuf {
    let d = temp("tcb");
    for (f, t) in [
        ("Cargo.toml", "[workspace]\n"),
        ("Cargo.lock", ""),
        ("rust-toolchain.toml", ""),
        (
            "locks/protected-paths.txt",
            ".github/\ncrates/\nlocks/\nCargo.toml\nCargo.lock\nrust-toolchain.toml\n",
        ),
        ("crates/xtask/Cargo.toml", "[package]\nname = \"xtask\"\n"),
        (
            "crates/xtask/src/main.rs",
            "fn run(cmd: &str) { match cmd { \"one\" => {} _ => {} } }\nfn main() { run(\"one\") }\n",
        ),
        (
            ".github/workflows/judge.yml",
            "name: J\njobs:\n  ci-ok:\n    steps:\n      - run: '\"$J/xtask\" one'\n",
        ),
        (".github/workflows/other.yml", "name: O\njobs: {}\n"),
    ] {
        put(&d, f, t);
    }
    d
}

#[test]
fn tcb_writes_the_lock_then_the_zoo_then_checks_ok() {
    let d = tcb_repo();
    let r = p(&d, "");
    let o = xtask(&["tcb", "--check", "--repo", &r]);
    assert_eq!(o.code, Some(1), "{}", o.stdout);
    assert!(
        o.stdout.contains("locks/tcb.lock is missing"),
        "{}",
        o.stdout
    );

    let o = xtask(&["tcb", "--repo", &r]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.starts_with("tcb: wrote 8 files to locks/tcb.lock"),
        "{}",
        o.stdout
    );
    let lock = std::fs::read_to_string(d.join("locks/tcb.lock")).unwrap();
    for f in [
        ".github/workflows/judge.yml",
        "crates/xtask/Cargo.toml",
        "crates/xtask/src/main.rs",
        "locks/protected-paths.txt",
        "locks/tcb.lock",
    ] {
        assert!(lock.lines().any(|l| l == f), "{f} in {lock}");
    }
    assert!(!lock.contains("other.yml"));

    // The lock alone is not enough: every file needs a zoo entry.
    let o = xtask(&["tcb", "--check", "--repo", &r]);
    assert_eq!(o.code, Some(1));
    assert!(o.stdout.contains("has no zoo entry"), "{}", o.stdout);

    let o = xtask(&["tcb", "--zoo", "--repo", &r]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(o.stdout.trim(), "tcb: wrote 8 zoo entr(ies)");
    let o = xtask(&["tcb", "--zoo", "--repo", &r]);
    assert_eq!(o.stdout.trim(), "tcb: wrote 0 zoo entr(ies)");
    let o = xtask(&["tcb", "--check", "--repo", &r]);
    assert_eq!(o.code, Some(0), "{}", o.stdout);
    assert_eq!(o.stdout.trim(), "tcb: ok (8 files in locks/tcb.lock)");
}

#[test]
fn tcb_zoo_table_writes_the_one_entry_that_covers_the_whole_lock() {
    let d = tcb_repo();
    let r = p(&d, "");
    let o = xtask(&["tcb", "--table", "--repo", &r]);
    assert_eq!(o.code, Some(2), "{}", o.stderr);
    assert!(o.stderr.contains("--table goes with --zoo"), "{}", o.stderr);
    assert_eq!(xtask(&["tcb", "--repo", &r]).code, Some(0));
    let o = xtask(&["tcb", "--zoo", "--table", "--repo", &r]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(o.stdout.trim(), "tcb: wrote 1 zoo entr(ies)");
    let entries: Vec<String> = std::fs::read_dir(d.join("zoo/entries"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, ["tcb-every-listed-file"]);
    let o = xtask(&["tcb", "--zoo", "--table", "--repo", &r]);
    assert_eq!(o.stdout.trim(), "tcb: wrote 0 zoo entr(ies)");
    // No per-file entry anywhere, and the check passes.
    let o = xtask(&["tcb", "--check", "--repo", &r]);
    assert_eq!(o.code, Some(0), "{}", o.stdout);
    assert!(
        o.stdout.contains(
            "::notice title=xtask tcb::every file in locks/tcb.lock is covered by the table-driven zoo entry tcb-every-listed-file"
        ),
        "{}",
        o.stdout
    );
    assert!(
        o.stdout.ends_with("tcb: ok (8 files in locks/tcb.lock)\n"),
        "{}",
        o.stdout
    );
}

#[test]
fn tcb_check_names_a_new_file_on_the_verdict_path() {
    let d = tcb_repo();
    let r = p(&d, "");
    assert_eq!(xtask(&["tcb", "--repo", &r]).code, Some(0));
    assert_eq!(xtask(&["tcb", "--zoo", "--repo", &r]).code, Some(0));
    // The judge now calls another script nobody locked.
    put(
        &d,
        ".github/workflows/judge.yml",
        "name: J\njobs:\n  ci-ok:\n    steps:\n      - run: '\"$J/xtask\" one'\n      - run: bash tools/new.sh\n",
    );
    put(&d, "tools/new.sh", "echo hi\n");
    let o = xtask(&["tcb", "--check", "--repo", &r]);
    assert_eq!(o.code, Some(1));
    assert_error(&o, "tcb", "tools/new.sh is reachable from the verdict path");
}

#[test]
fn tcb_explain_lists_reasons_and_modes_are_exclusive() {
    let d = tcb_repo();
    let r = p(&d, "");
    let o = xtask(&["tcb", "--explain", "--repo", &r]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert!(
        o.stdout
            .contains(".github/workflows/judge.yml\troot: names the required check `ci-ok`"),
        "{}",
        o.stdout
    );
    assert!(
        o.stdout.contains("subcommands reached: one"),
        "{}",
        o.stdout
    );
    assert!(!d.join("locks/tcb.lock").exists());
    let o = xtask(&["tcb", "--check", "--zoo", "--repo", &r]);
    assert_eq!(o.code, Some(2), "{}", o.stderr);
    assert!(o.stderr.contains("exclusive"));
}

/// `n` extra scripts on the judge's path, a lock that lists only Cargo.toml:
/// 8 + n errors (n + 7 missing files, tcb.lock itself, Cargo.toml's zoo entry).
fn tcb_errors(n: usize) -> Vec<String> {
    let d = tcb_repo();
    let r = p(&d, "");
    let steps: String = (0..n)
        .map(|i| format!("      - run: bash tools/s{i}.sh\n"))
        .collect();
    put(
        &d,
        ".github/workflows/judge.yml",
        &format!("name: J\njobs:\n  ci-ok:\n    steps:\n      - run: '\"$J/xtask\" one'\n{steps}"),
    );
    for i in 0..n {
        put(&d, &format!("tools/s{i}.sh"), "echo hi\n");
    }
    put(&d, "locks/tcb.lock", "Cargo.toml\n");
    let o = xtask(&["tcb", "--check", "--repo", &r]);
    assert_eq!(o.code, Some(1), "{}", o.stdout);
    o.stdout
        .lines()
        .filter(|l| l.starts_with("::error title=xtask tcb::"))
        .map(String::from)
        .collect()
}

#[test]
fn tcb_check_caps_a_long_error_list_and_counts_the_rest() {
    // Exactly 40 errors: all shown. 41: 40 shown and one counted. 53: 13 counted.
    let e = tcb_errors(32);
    assert_eq!(e.len(), 40);
    assert!(!e.iter().any(|l| l.contains("more")), "{e:?}");
    let e = tcb_errors(33);
    assert_eq!(e.len(), 41);
    assert!(e[40].ends_with("... and 1 more"), "{}", e[40]);
    let e = tcb_errors(45);
    assert_eq!(e.len(), 41);
    assert!(e[40].ends_with("... and 13 more"), "{}", e[40]);
}

/// Synthetic cargo-mutants evidence for one run in `<dir>/shard-0/`: one
/// mutant of the canary fixture's `add` (crates/demo/src/lib.rs:2:5) with
/// the given outcome, as the sandbox copies it out.
fn mutants_evidence(dir: &Path, run: &str, summary: &str) -> String {
    let d = dir.join("shard-0");
    let mutant = serde_json::json!({"name": "crates/demo/src/lib.rs:2:5: replace add -> u32 with 1",
        "package": "demo", "file": "crates/demo/src/lib.rs",
        "span": {"start": {"line": 2, "column": 5}, "end": {"line": 2, "column": 20}}});
    let outcomes = serde_json::json!({"end_time": "2026-01-01T00:00:00Z", "outcomes": [
        {"scenario": "Baseline", "summary": "Success"},
        {"scenario": {"Mutant": mutant}, "summary": summary}]});
    put(&d, &format!("mutants-{run}.exit"), "0\n");
    put(
        &d,
        &format!("mutants-{run}-list.json"),
        &serde_json::json!([mutant]).to_string(),
    );
    put(&d, &format!("mutants-{run}.json"), &outcomes.to_string());
    dir.to_str().unwrap().to_string()
}

/// D-115: the nightly's verdict applies the judge's mutants rules to main:
/// the code changed since the anchor, or the full run, against the locks.
#[test]
fn mutants_nightly_judges_the_anchor_diff_and_the_full_run() {
    let fx = fixture();
    let run = |args: &[&str]| {
        let mut a = vec!["mutants-nightly", "--git-dir"];
        let g = gd(fx);
        a.push(&g);
        a.extend(["--rev", &fx.head, "--shards", "1"]);
        a.extend(args);
        xtask(&a)
    };
    // Since the anchor: one changed fn, its mutant caught.
    let d = temp("nightly-caught");
    let ok = mutants_evidence(&d, "diff", "CaughtMutant");
    let stats = p(&d, "stats.json");
    let o = run(&[
        "--anchor",
        &fx.base,
        "--mutants",
        &ok,
        "--stats-out",
        &stats,
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.contains(&format!(
        "mutants-nightly: code changed since the last green night {}",
        fx.base
    )));
    assert!(
        o.stdout
            .contains("mutants-nightly: 1 mutant(s) tested, 1 caught, 0 error(s)")
    );
    assert!(
        o.stdout.trim_end().ends_with("mutants-nightly: ok"),
        "{}",
        o.stdout
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&stats).unwrap()).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"tested": 1, "caught": 1, "errors": 0})
    );
    // A new miss, and a timeout (D-058), make the night red.
    let d = temp("nightly-missed");
    let o = run(&[
        "--anchor",
        &fx.base,
        "--mutants",
        &mutants_evidence(&d, "diff", "MissedMutant"),
    ]);
    assert_error(
        &o,
        "mutants-nightly",
        "mutant-missed: assertion weakened or code untested",
    );
    let d = temp("nightly-timeout");
    let o = run(&[
        "--anchor",
        &fx.base,
        "--mutants",
        &mutants_evidence(&d, "diff", "Timeout"),
    ]);
    assert_error(
        &o,
        "mutants-nightly",
        "mutant-missed: mutant timed out (a hang is not caught, D-058)",
    );
    // An unviable mutant the unviable lock lacks, in a unit with no caught mutant.
    let d = temp("nightly-unviable");
    let o = run(&[
        "--anchor",
        &fx.base,
        "--mutants",
        &mutants_evidence(&d, "diff", "Unviable"),
    ]);
    assert_error(
        &o,
        "mutants-nightly",
        "mutant-unviable: cargo-mutants could not build",
    );
    // No evidence for the planned run: missing (fail closed).
    let o = run(&[
        "--anchor",
        &fx.base,
        "--mutants",
        &p(&temp("nightly-none"), "x"),
    ]);
    assert_error(
        &o,
        "mutants-nightly",
        "mutants-missing: planned mutants run `diff` left no evidence",
    );
    // The full run (no green night): run `full`, every unit; rule 1 for
    // the code changed since the floor (B1).
    let d = temp("nightly-full");
    let o = run(&[
        "--full",
        "--floor",
        &fx.base,
        "--mutants",
        &mutants_evidence(&d, "full", "CaughtMutant"),
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains(&format!(
            "mutants-nightly: full run; rule 1 for the 1 unit(s) changed since the floor {} (locks/mutants-floor.lock)",
            fx.base
        )),
        "{}",
        o.stdout
    );
    assert!(o.stdout.contains("mutants: runs full"), "{}", o.stdout);
    let d = temp("nightly-full-missed");
    let o = run(&[
        "--full",
        "--floor",
        &fx.base,
        "--mutants",
        &mutants_evidence(&d, "full", "MissedMutant"),
    ]);
    assert_error(&o, "mutants-nightly", "mutant-missed:");
    // B1: a full night with no mutant in a unit changed since the floor is
    // red (rule 1); the same evidence with the floor at the head (nothing
    // changed since) is green, so the floor is what judges it.
    let d = temp("nightly-full-rule1");
    let e = d.join("shard-0");
    put(&e, "mutants-full.exit", "0\n");
    put(&e, "mutants-full-list.json", "[]");
    put(
        &e,
        "mutants-full.json",
        r#"{"end_time": "2026-01-01T00:00:00Z", "outcomes": [{"scenario": "Baseline", "summary": "Success"}]}"#,
    );
    let empty = p(&d, "");
    let o = run(&["--full", "--floor", &fx.base, "--mutants", &empty]);
    assert_error(
        &o,
        "mutants-nightly",
        "mutants-missing: changed code with no mutant in the evidence: crates/demo/src/lib.rs:",
    );
    let o = run(&["--full", "--floor", &fx.head, "--mutants", &empty]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout
            .contains("rule 1 for the 0 unit(s) changed since the floor"),
        "{}",
        o.stdout
    );
    // The diff run's evidence is not the full run's.
    let o = run(&["--full", "--floor", &fx.base, "--mutants", &ok]);
    assert_error(
        &o,
        "mutants-nightly",
        "mutants-missing: planned mutants run `full` left no evidence",
    );
    // An anchor, or a floor, that is not an ancestor of main is refused.
    let o = run(&["--anchor", &fx.todo_head, "--mutants", &ok]);
    assert_error(
        &o,
        "mutants-nightly",
        &format!(
            "mutants-nightly: anchor {} is not an ancestor of",
            fx.todo_head
        ),
    );
    let o = run(&["--full", "--floor", &fx.todo_head, "--mutants", &ok]);
    assert_error(
        &o,
        "mutants-nightly",
        &format!(
            "mutants-nightly: floor {} is not an ancestor of",
            fx.todo_head
        ),
    );
    // Exactly one of --anchor and --full --floor.
    for bad in [
        &["--anchor", &fx.base, "--full", "--mutants", &ok][..],
        &["--anchor", &fx.base, "--floor", &fx.base, "--mutants", &ok],
        &["--full", "--mutants", &ok],
        &["--floor", &fx.base, "--mutants", &ok],
        &["--mutants", &ok],
    ] {
        assert_eq!(run(bad).code, Some(2), "{bad:?}");
    }
    // Zero shards is a usage error (not a vacuous verdict).
    let g = gd(fx);
    let o = xtask(&[
        "mutants-nightly",
        "--git-dir",
        &g,
        "--rev",
        &fx.head,
        "--shards",
        "0",
        "--anchor",
        &fx.base,
        "--mutants",
        &ok,
    ]);
    assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stderr.contains("--shards must be at least 1"),
        "{}",
        o.stderr
    );
}

/// The API data of one nightly mutants run, as judge-guard and the nightly
/// download it (synthetic ids).
fn mutants_api(
    dir: &Path,
    head: &str,
    event: &str,
    conclusion: &str,
    created: &str,
    marker: &str,
) -> String {
    let a = dir.join("api");
    put(
        &a,
        "artifacts.json",
        &serde_json::json!({"artifacts": [{"id": 31, "name": "mutants-nightly-marker", "expired": false,
            "created_at": created, "workflow_run": {"id": 41, "repository_id": 5,
            "head_repository_id": 5, "head_branch": "main", "head_sha": head}}]})
        .to_string(),
    );
    let run = serde_json::json!({"id": 41, "path": ".github/workflows/mutants-nightly.yml",
        "event": event, "head_branch": "main", "head_sha": head, "status": "completed",
        "conclusion": conclusion, "run_attempt": 1, "created_at": created, "updated_at": created,
        "repository": {"id": 5}, "head_repository": {"id": 5}});
    put(&a, "run-41.json", &run.to_string());
    // S1: the workflow's completed runs on main.
    put(
        &a,
        "runs.json",
        &serde_json::json!({"workflow_runs": [run]}).to_string(),
    );
    put(
        &a,
        "run-41-artifacts.json",
        r#"{"artifacts": [{"name": "mutants-nightly-marker"}]}"#,
    );
    put(&a, "marker-31.json", marker);
    a.to_str().unwrap().to_string()
}

/// D-115: the marker the nightly writes, the anchor it mutates from, and
/// the judge's freshness check with D-087's card rule, end to end.
#[test]
fn mutants_marker_anchor_and_fresh_round_trip() {
    let fx = fixture();
    let now = "1796119200"; // 2026-12-01T10:00:00Z
    let d = temp("marker");
    let stats = put(
        &d,
        "stats.json",
        r#"{"tested": 3, "caught": 3, "errors": 0}"#,
    );
    let marker = |sha: &str, ok: &str, stats: &str, anchor: &str| {
        let out = p(&d, "last-run.json");
        let o = xtask(&[
            "mutants-marker",
            "--sha",
            sha,
            "--run-id",
            "41",
            "--run-attempt",
            "1",
            "--event",
            "schedule",
            "--ref",
            "refs/heads/main",
            "--now",
            "1796112000",
            "--anchor",
            anchor,
            "--shards",
            "24",
            "--ok",
            ok,
            "--stats",
            stats,
            "--out",
            &out,
        ]);
        assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
        std::fs::read_to_string(&out).unwrap()
    };
    let green = marker(&fx.base, "true", &stats, "");
    let v: serde_json::Value = serde_json::from_str(&green).unwrap();
    assert_eq!(v["format"], "mutants-nightly/2");
    assert_eq!(
        (v["ref"].as_str(), v["run_attempt"].as_u64()),
        (Some("refs/heads/main"), Some(1))
    );
    assert_eq!(
        (
            v["ok"].as_bool(),
            v["anchor"].is_null(),
            v["tested"].as_u64()
        ),
        (Some(true), true, Some(3))
    );
    // A failed verdict step, or no stats file, is never green.
    let v: serde_json::Value =
        serde_json::from_str(&marker(&fx.base, "false", &stats, "")).unwrap();
    assert_eq!(v["ok"], false);
    let none = p(&d, "no-stats.json");
    let v: serde_json::Value =
        serde_json::from_str(&marker(&fx.base, "true", &none, &fx.base)).unwrap();
    assert_eq!(
        (v["ok"].as_bool(), v["anchor"].as_str()),
        (Some(false), Some(fx.base.as_str()))
    );

    // The anchor: the green night at base, an ancestor of head.
    let api = mutants_api(
        &temp("anchor"),
        &fx.base,
        "schedule",
        "success",
        "2026-12-01T08:00:00Z",
        &green,
    );
    // B1: the floor every night judges rule 1 from, at most.
    let floor = put(&d, "floor.lock", &format!("# the floor\n{}\n", fx.base));
    let anchor = |rev: &str, extra: &[&str]| {
        let mut a = vec![
            "mutants-anchor",
            "--mutants-api",
            &api,
            "--now",
            now,
            "--rev",
            rev,
            "--floor-lock",
            &floor,
        ];
        let g = gd(fx);
        a.extend(["--git-dir", g.as_str()]);
        a.extend(extra);
        let o = xtask(&a);
        assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
        o.stdout
    };
    let out = anchor(&fx.head, &[]);
    assert!(
        out.contains("\nmode=diff\n")
            && out.ends_with(&format!("anchor={}\nfloor={}\n", fx.base, fx.base)),
        "{out}"
    );
    let out = anchor(&fx.base, &[]);
    assert!(
        out.contains("main has not moved since") && out.contains("\nmode=none\n"),
        "{out}"
    );
    // full=true is additive (B1): the full run, rule 1 from the floor.
    let out = anchor(&fx.head, &["--full"]);
    assert!(
        out.starts_with("mutants-anchor: a full run was asked for (rule 1 from the floor)\n")
            && out.ends_with(&format!("mode=full\nanchor=\nfloor={}\n", fx.base)),
        "{out}"
    );
    // Nit (part-C review): main moved since the green night, but nothing
    // to mutate changed (a README): mode=none with the old anchor, and the
    // verdict over it is green with nothing to mutate.
    let moved = temp("anchor-moved");
    git(&moved, &["clone", "-q", fx.repo.to_str().unwrap(), "repo"]);
    let mr = moved.join("repo");
    git(&mr, &["checkout", "-q", &fx.head]);
    put(&mr, "README.md", "docs only\n");
    git(&mr, &["add", "-A"]);
    git(&mr, &["commit", "-q", "-m", "docs only"]);
    let rev = git(&mr, &["rev-parse", "HEAD"]);
    let mg = p(&mr, ".git");
    let head_green = marker(&fx.head, "true", &stats, "");
    let head_api = mutants_api(
        &temp("anchor-moved-api"),
        &fx.head,
        "schedule",
        "success",
        "2026-12-01T08:00:00Z",
        &head_green,
    );
    let o = xtask(&[
        "mutants-anchor",
        "--mutants-api",
        &head_api,
        "--now",
        now,
        "--rev",
        &rev,
        "--git-dir",
        &mg,
        "--floor-lock",
        &floor,
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("; runs []\n")
            && o.stdout.contains("\nmode=none\n")
            && o.stdout.contains(&format!("\nanchor={}\n", fx.head)),
        "{}",
        o.stdout
    );
    let o = xtask(&[
        "mutants-nightly",
        "--git-dir",
        &mg,
        "--rev",
        &rev,
        "--anchor",
        &fx.head,
        "--shards",
        "24",
        "--mutants",
        &p(&temp("anchor-moved-ev"), "none"),
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("mutants: nothing to mutate")
            && o.stdout
                .contains("0 mutant(s) tested, 0 caught, 0 error(s)"),
        "{}",
        o.stdout
    );

    // A forged green (a push run) is no anchor: a full run.
    let forged = mutants_api(
        &temp("anchor-forged"),
        &fx.base,
        "push",
        "success",
        "2026-12-01T08:00:00Z",
        &green,
    );
    let g = gd(fx);
    let anchor_of = |api: &str, floor: &str| {
        xtask(&[
            "mutants-anchor",
            "--mutants-api",
            api,
            "--now",
            now,
            "--rev",
            &fx.head,
            "--git-dir",
            &g,
            "--floor-lock",
            floor,
        ])
    };
    let o = anchor_of(&forged, &floor);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("no green night to mutate from")
            && o.stdout.contains("; rule 1 from the floor\n")
            && o.stdout
                .ends_with(&format!("mode=full\nanchor=\nfloor={}\n", fx.base)),
        "{}",
        o.stdout
    );
    // B1: hard errors fail the plan (no mode at all), never a quiet full
    // run: no artifact list, a broken one, a floor off main's history, a
    // floor lock that is not exactly one sha.
    let broken = temp("anchor-broken");
    let o = anchor_of(&p(&broken, ""), &floor);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(!o.stdout.contains("mode="), "{}", o.stdout);
    assert!(o.stdout.contains("no artifact list"), "{}", o.stdout);
    put(&broken, "artifacts.json", "{");
    let o = anchor_of(&p(&broken, ""), &floor);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.contains("bad artifact list"), "{}", o.stdout);
    let off = put(&d, "floor-off.lock", &format!("{}\n", fx.todo_head));
    let o = anchor_of(&api, &off);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains(&format!(
            "mutants-anchor: the floor {} (locks/mutants-floor.lock) is not an ancestor of",
            fx.todo_head
        )),
        "{}",
        o.stdout
    );
    for text in [
        "",
        "# only a comment\n",
        "abc\n",
        &format!("{}\n{}\n", fx.base, fx.head),
    ] {
        let bad = put(&d, "floor-bad.lock", text);
        let o = anchor_of(&api, &bad);
        assert_eq!(o.code, Some(1), "{text:?}: {}{}", o.stdout, o.stderr);
        assert!(
            o.stdout
                .contains("locks/mutants-floor.lock: want exactly one full commit sha"),
            "{}",
            o.stdout
        );
    }

    // The judge's check: green and fresh passes.
    let fresh = |api: &str, extra: &[&str]| {
        let mut a = vec![
            "mutants-fresh",
            "--mutants-api",
            api,
            "--now",
            now,
            "--rev",
            &fx.base,
        ];
        a.extend(["--git-dir", g.as_str()]);
        a.extend(extra);
        xtask(&a)
    };
    let o = fresh(&api, &[]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.trim_end(),
        format!(
            "mutants-fresh: the mutation night shift on main: run 41 at {} (2026-12-01) decides: green (last nightly mutants run 2h old, full run, 3 mutants tested, 3 caught)",
            fx.base
        )
    );
    // D-146: one red night passes with a notice; a stale green passes; no
    // completed run (a forged one is not genuine) blocks (dead-man).
    let red = marker(&fx.base, "false", &stats, "");
    let red_api = mutants_api(
        &temp("fresh-red"),
        &fx.base,
        "schedule",
        "success",
        "2026-12-01T08:00:00Z",
        &red,
    );
    let o = fresh(&red_api, &[]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("decides: red (last nightly mutants run did not pass (0 error(s))); red night 1 of 3 since the last green (2026-12-01), so PRs still pass (R4)\n::notice title=xtask mutants-fresh::"),
        "{}",
        o.stdout
    );
    let stale_api = mutants_api(
        &temp("fresh-stale"),
        &fx.base,
        "schedule",
        "success",
        "2026-11-29T08:00:00Z",
        &green,
    );
    let o = fresh(&stale_api, &[]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout
            .contains("(2026-11-29) decides: green (last nightly mutants run 2h old"),
        "{}",
        o.stdout
    );
    assert_error(
        &fresh(&forged, &[]),
        "mutants-fresh",
        "mutants-stale: the mutation night shift on main: no run of main's .github/workflows/mutants-nightly.yml has completed for 7 days (none found)",
    );
    // D-087 pattern: a valid card for exactly this head passes a blocked
    // night shift, with a warning.
    let card = put(
        &d,
        "guard.json",
        &format!(r#"{{"guarded": true, "comment_id": 7, "head": "{SHA}"}}"#),
    );
    let o = fresh(&forged, &["--guard", &card, "--head", SHA]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.starts_with("::warning title=xtask mutants-fresh::D-115, D-087: the nightly mutants run is red or stale"), "{}", o.stdout);
    assert!(
        o.stdout
            .trim_end()
            .ends_with("mutants-fresh: allowed by the FLYNN card (D-115, D-087), not fresh")
    );
    // A card for another head does not.
    assert_error(
        &fresh(&forged, &["--guard", &card, "--head", SHA2]),
        "mutants-fresh",
        "mutants-stale:",
    );
}

/// D-115: the PR judge's `check-tests --no-mutants` plans and demands no
/// mutation runs; every other rule stays as strict.
#[test]
fn check_tests_no_mutants_leaves_mutation_to_the_nightly() {
    let fx = fixture();
    let w = |f: &str| fx.work.join(f).to_str().unwrap().to_string();
    let g = gd(fx);
    let run = |list: &str, junit: &str, head: &str, extra: &[&str]| {
        let (l, j) = (w(list), w(junit));
        // The fixture has a product workspace (D-147): its own report.
        let (pl, pj, pi, pm) = (
            w("product-list-clean.json"),
            w("product-junit-clean.xml"),
            w("product-inspect-clean.json"),
            w("product-metadata-clean.json"),
        );
        let mut a = vec![
            "check-tests",
            "--list",
            &l,
            "--junit",
            &j,
            "--git-dir",
            &g,
            "--base",
            &fx.base,
            "--head",
            head,
            "--product-list",
            &pl,
            "--product-junit",
            &pj,
            "--product-inspect",
            &pi,
            "--product-metadata",
            &pm,
        ];
        a.extend(extra);
        xtask(&a)
    };
    let o = run(
        "list-clean.json",
        "junit-clean.xml",
        &fx.head,
        &["--no-mutants"],
    );
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("check-tests: mutants: not judged for PRs (D-115); the nightly mutants run on main covers them"),
        "{}",
        o.stdout
    );
    assert!(!o.stdout.contains("mutants-missing"), "{}", o.stdout);
    // Still strict: a skipped test, and an unlisted escape hatch.
    let o = run(
        "list-skipped.json",
        "junit-skipped.xml",
        &fx.head,
        &["--no-mutants"],
    );
    assert_error(
        &o,
        "check-tests",
        "test not passed (Skipped): demo tests::later",
    );
    let o = run(
        "list-clean.json",
        "junit-clean.xml",
        &fx.todo_head,
        &["--no-mutants"],
    );
    assert_error(&o, "check-tests", "escape-hatch:");
    assert!(!o.stdout.contains("mutants-missing"), "{}", o.stdout);
    // --no-mutants with mutants evidence is a usage error.
    let m = w("mutants-clean");
    let o = run(
        "list-clean.json",
        "junit-clean.xml",
        &fx.head,
        &["--no-mutants", "--mutants", &m],
    );
    assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
    // So is --no-mutants with a shard count alone (part-C review).
    let o = run(
        "list-clean.json",
        "junit-clean.xml",
        &fx.head,
        &["--no-mutants", "--mutants-shards", "2"],
    );
    assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stderr
            .contains("--no-mutants excludes --mutants and --mutants-shards"),
        "{}",
        o.stderr
    );
}

/// D-146 review N3: `mutants-marker --mode` records what the run was; any
/// other value is a usage error; without it the marker has no mode.
#[test]
fn mutants_marker_records_the_run_mode() {
    let d = temp("marker-mode");
    let stats = put(
        &d,
        "stats.json",
        r#"{"tested": 1, "caught": 1, "errors": 0}"#,
    );
    let out = p(&d, "last-run.json");
    let run = |mode: Option<&str>| {
        let mut a = vec![
            "mutants-marker",
            "--sha",
            SHA,
            "--run-id",
            "41",
            "--run-attempt",
            "1",
            "--event",
            "schedule",
            "--ref",
            "refs/heads/main",
            "--now",
            "1796112000",
            "--anchor",
            "",
            "--shards",
            "24",
            "--ok",
            "true",
            "--stats",
            &stats,
            "--out",
            &out,
        ];
        if let Some(m) = mode {
            a.extend(["--mode", m]);
        }
        xtask(&a)
    };
    for m in ["full", "diff", "none", "plan-failed"] {
        let o = run(Some(m));
        assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(v["mode"], m);
        // A failed plan is never green, whatever the verdict step said.
        assert_eq!(v["ok"], m != "plan-failed", "{m}");
    }
    let o = run(Some("partial"));
    assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
    assert!(
        format!("{}{}", o.stdout, o.stderr)
            .contains("--mode must be full, diff, none or plan-failed")
    );
    let o = run(None);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert!(v.get("mode").is_none(), "{v}");
}

// ---- the product night (D-150) ---------------------------------------------

#[test]
fn mutants_product_plan_and_verdict_key_product_mutants_under_the_root() {
    let d = temp("mutprod");
    let repo = d.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    put(&repo, "README.md", "gate\n");
    // The scan of product code needs main's test-attribute list.
    put(&repo, "locks/product/test-attributes", "builtin doc\n");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-qm", "gate only"]);
    let gate_only = git(&repo, &["rev-parse", "HEAD"]);
    let lib = "/// Twice `n`.\npub fn doubled(n: u32) -> u32 {\n    n * 2\n}\n";
    put(&repo, "flynnos/crates/weak/src/lib.rs", lib);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-qm", "product source, no manifest"]);
    let no_manifest = git(&repo, &["rev-parse", "HEAD"]);
    put(
        &repo,
        "flynnos/Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n",
    );
    put(
        &repo,
        "flynnos/crates/weak/Cargo.toml",
        "[package]\nname = \"product-weak\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
    );
    put(
        &repo,
        "flynnos/Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"product-weak\"\nversion = \"0.0.0\"\n",
    );
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-qm", "product"]);
    let with_product = git(&repo, &["rev-parse", "HEAD"]);
    let gd = p(&repo, ".git");
    let plan = |rev: &str| xtask(&["mutants-product-plan", "--git-dir", &gd, "--rev", rev]);
    let o = plan(&with_product);
    assert_eq!(
        (o.code, o.stdout.as_str()),
        (
            Some(0),
            "mode=full\nmutants-product-plan: flynnos/Cargo.toml and flynnos/Cargo.lock are in the tree\n"
        )
    );
    let o = plan(&gate_only);
    assert_eq!(
        (o.code, o.stdout.as_str()),
        (
            Some(0),
            "mode=none\nmutants-product-plan: no flynnos/ in the tree\n"
        )
    );
    let o = plan(&no_manifest);
    assert_eq!(
        (o.code, o.stdout.as_str()),
        (
            Some(0),
            "mode=none\nmutants-product-plan: flynnos/ has no Cargo.toml\n"
        )
    );

    // One shard: cargo-mutants' paths are relative to the product workspace.
    let m = r#"{"name":"crates/weak/src/lib.rs:3:7: replace * with + in doubled","file":"crates/weak/src/lib.rs","function":{"function_name":"doubled","span":{"start":{"line":1,"column":1},"end":{"line":4,"column":2}}},"span":{"start":{"line":3,"column":7},"end":{"line":3,"column":8}}}"#;
    let ev = d.join("ev");
    put(&ev, "shard-0/mutants-product.exit", "2\n");
    put(&ev, "shard-0/mutants-product-list.json", &format!("[{m}]"));
    put(
        &ev,
        "shard-0/mutants-product.json",
        &format!(
            r#"{{"end_time":"t","outcomes":[{{"scenario":"Baseline","summary":"Success"}},{{"scenario":{{"Mutant":{m}}},"summary":"MissedMutant"}}]}}"#
        ),
    );
    let stats = p(&d, "stats.json");
    let summary = p(&d, "summary.md");
    let verdict = |rev: &str, mode: &str| {
        xtask(&[
            "mutants-product-verdict",
            "--git-dir",
            &gd,
            "--rev",
            rev,
            "--mode",
            mode,
            "--mutants",
            &p(&ev, ""),
            "--shards",
            "1",
            "--stats-out",
            &stats,
            "--summary",
            &summary,
        ])
    };
    let o = verdict(&with_product, "full");
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.contains("1 mutant(s) tested, 0 caught; 0 missed already in locks/product/mutants-missed.lock; 1 new missed, 0 new unviable, 0 evidence error(s)"), "{}", o.stdout);
    assert!(
        o.stdout.contains(
            "```text\nflynnos/crates/weak/src/lib.rs\tdoubled\treplace * with + in doubled\t"
        ),
        "{}",
        o.stdout
    );
    assert_eq!(std::fs::read_to_string(&summary).unwrap(), o.stdout);
    let s: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&stats).unwrap()).unwrap();
    assert_eq!(
        s,
        serde_json::json!({"tested": 1, "caught": 0, "errors": 1, "missed": 1, "unviable": 0, "known": 0, "product": true})
    );
    // A tree without the product workspace: its evidence is a finding.
    let o = verdict(&gate_only, "none");
    assert_eq!(o.code, Some(0));
    assert!(o.stdout.contains("no product workspace in this tree"));
    assert!(
        o.stdout
            .contains("- error: mutants-product: evidence for a tree without a product workspace")
    );
    let s: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&stats).unwrap()).unwrap();
    assert_eq!(s["errors"], 1);
    assert_eq!(s["product"], false);
    // The plan's mode must be full or none and match the tree.
    let o = verdict(&with_product, "none");
    assert_eq!(o.code, Some(0));
    assert!(
        o.stdout.contains(&format!(
            "- error: mutants-product: the plan said mode=none, but the tree at {with_product} gives mode=full"
        )),
        "{}",
        o.stdout
    );
    for bad in ["", "plan-failed", "diff"] {
        let o = verdict(&with_product, bad);
        assert_eq!(o.code, Some(2), "{bad}: {}{}", o.stdout, o.stderr);
        assert!(format!("{}{}", o.stdout, o.stderr).contains("--mode must be full or none"));
    }

    // mutants-lock --product: both product locks from the same shards,
    // keyed under the product root, with the product header.
    let (out, unv) = (p(&d, "missed.lock"), p(&d, "unviable.lock"));
    let evd = p(&ev, "");
    let lock = |extra: &[&str]| {
        let mut args = vec![
            "mutants-lock",
            "--git-dir",
            &gd,
            "--rev",
            &with_product,
            "--mutants",
            &evd,
            "--shards",
            "1",
            "--out",
            &out,
            "--unviable-out",
            &unv,
        ];
        args.extend_from_slice(extra);
        xtask(&args)
    };
    let o = lock(&["--product"]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout,
        "mutants-lock: 1 missed, 0 unviable of 1 mutants tested\n"
    );
    let missed = std::fs::read_to_string(&out).unwrap();
    assert!(missed.starts_with("# Product mutants already missed on main (D-150"));
    let keys: Vec<&str> = missed.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(keys.len(), 1, "{missed}");
    assert!(
        keys[0]
            .starts_with("flynnos/crates/weak/src/lib.rs\tdoubled\treplace * with + in doubled\t"),
        "{missed}"
    );
    let unviable = std::fs::read_to_string(&unv).unwrap();
    assert!(unviable.starts_with("# Product mutants cargo-mutants cannot build on main"));
    assert!(unviable.lines().all(|l| l.starts_with('#')));
    // Without --product the gate's run (`mutants-full*`) is missing.
    let o = lock(&[]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.contains("mutants-missing"), "{}", o.stdout);
}

#[test]
fn mutants_run_takes_product_only_with_a_full_shard() {
    let o = xtask(&["mutants-run", "--product", "--plan", "/x"]);
    assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
    assert!(
        format!("{}{}", o.stdout, o.stderr)
            .contains("give exactly one of --plan, --full (--product only with --full)")
    );
}


/// The first seed record (docs/ram.md): written by a second, independent
/// writer, so the CLI also checks that both agree on every hash.
const RAM_SEED_0: &str = "v: 1
seq: 0
kind: 1
sv: 1
sver: 1
prev: 0000000000000000000000000000000000000000000000000000000000000000
phash: 389254f4748ca74acb7bd7b175f801a6a64e99a3af8cf0daeb5b160936713ed1

id: IDEA-TOWER-0001
op: propose
rev: 1
source: D-164
text-sha256: 20058be8f2421370fde7e6807ac325344c34c9bb7fa80b879eb0492b4d951a96

Every requirement the gate tracks is a plain record that a check can read,
so nothing the owner asked for can be lost or quietly changed.
";

/// `ram/HEAD` after that record: seq 0 and its chain hash.
const RAM_SEED_HEAD: &str =
    "seq: 0\nhead: 1af7fae6c111263d323ba3e5b10f904c4cd3526e7061aa22cc7344a0e4304b5d\n";

#[test]
fn ram_check_exit_codes() {
    let d = temp("ram");
    let dir = p(&d, "ram");
    put(&d, "ram/000000-IDEA-TOWER-0001.ram", RAM_SEED_0);
    put(&d, "ram/HEAD", RAM_SEED_HEAD);
    // The base tree has no ram/ yet: an empty base.
    let base = p(&d, "base");
    std::fs::create_dir_all(&base).unwrap();
    let today = ["--today", "2026-12-04"];
    let run = |extra: &[&str]| {
        let mut a = vec!["ram-check"];
        a.extend(extra);
        a.extend(today);
        xtask(&a)
    };
    let o = run(&["--dir", &dir, "--base-dir", &base]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("ram-check: ok (1 records, 0 deferred)"),
        "{}",
        o.stdout
    );
    assert!(
        o.stdout.contains(
            "::notice title=ram waiting::IDEA-TOWER-0001 is proposed and waits for a decision"
        ),
        "{}",
        o.stdout
    );
    let o = run(&["--dir", &dir, "--genesis"]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    let o = run(&["--dir", &dir, "--genesis", "--reverify-all"]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    // A base record that the PR removed.
    put(&d, "base/ram/000000-IDEA-TOWER-0001.ram", RAM_SEED_0);
    put(&d, "base/ram/HEAD", RAM_SEED_HEAD);
    let empty = p(&d, "empty");
    std::fs::create_dir_all(&empty).unwrap();
    let o = run(&["--dir", &empty, "--base-dir", &base]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains(
            "::error title=xtask ram-check::ram-append-only: ram/000000-IDEA-TOWER-0001.ram: a base record was removed"
        ),
        "{}",
        o.stdout
    );
    assert!(
        o.stdout
            .contains("ram-p1-req-deleted: ram/IDEA-TOWER-0001:"),
        "{}",
        o.stdout
    );
    // An in-place rewrite: refused against the base, and there is no way to
    // run without naming a base (or --genesis on purpose).
    put(
        &d,
        "ram/000000-IDEA-TOWER-0001.ram",
        &RAM_SEED_0.replace("quietly", "loudly"),
    );
    let o = run(&["--dir", &dir, "--base-dir", &base]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout
            .contains("ram-append-only: ram/000000-IDEA-TOWER-0001.ram: a base record was changed"),
        "{}",
        o.stdout
    );
    assert!(o.stdout.contains("ram-text-rev"), "{}", o.stdout);
    let o = run(&["--dir", &dir]);
    assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stderr
            .contains("give exactly one of --base-dir DIR (the base tree) or --genesis"),
        "{}",
        o.stderr
    );
    let o = run(&["--dir", &dir, "--genesis", "--base-dir", &base]);
    assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
    // Usage errors.
    for args in [
        vec![
            "ram-check",
            "--dir",
            dir.as_str(),
            "--genesis",
            "--today",
            "2026-13-01",
        ],
        vec!["ram-check", "--dir", dir.as_str(), "--genesis"],
        vec!["ram-check", "--genesis", "--today", "2026-12-04"],
        vec![
            "ram-check",
            "--dir",
            dir.as_str(),
            "--genesis",
            "--today",
            "2026-12-04",
            "--bogus",
            "x",
        ],
    ] {
        let o = xtask(&args);
        assert_eq!(o.code, Some(2), "{args:?}: {}{}", o.stdout, o.stderr);
    }
    // A directory or base tree that does not exist fails the check.
    let o = run(&["--dir", &p(&d, "nope"), "--genesis"]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    let o = run(&["--dir", &dir, "--base-dir", &p(&d, "nope")]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("the base tree is not a directory"),
        "{}",
        o.stdout
    );
}

#[test]
fn ram_seal_exit_codes_and_files() {
    let d = temp("ramseal");
    let dir = p(&d, "ram");
    std::fs::create_dir_all(&dir).unwrap();
    let draft1 = put(
        &d,
        "d1.txt",
        "record IDEA-TS-0001 propose\nsource: D-164\n| An idea.\n\
         record REQ-TS-0001 propose\nsource: D-164\nfrom: IDEA-TS-0001\n| A requirement.\n",
    );
    let o = xtask(&[
        "ram-seal",
        "--dir",
        &dir,
        "--draft",
        &draft1,
        "--today",
        "2026-12-04",
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("ram-seal: ok (2 records)"),
        "{}",
        o.stdout
    );
    assert!(d.join("ram/000000-IDEA-TS-0001.ram").is_file());
    assert!(d.join("ram/000001-REQ-TS-0001.ram").is_file());
    let head1 = std::fs::read_to_string(d.join("ram/HEAD")).unwrap();
    assert!(head1.starts_with("seq: 1\nhead: "), "{head1}");
    // What it wrote passes the check.
    let o = xtask(&[
        "ram-check",
        "--dir",
        &dir,
        "--today",
        "2026-12-04",
        "--genesis",
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    // A dry run writes nothing.
    let draft2 = put(
        &d,
        "d2.txt",
        "record REQ-TS-0002 propose\nsource: D-164\n| Another.\n",
    );
    let o = xtask(&[
        "ram-seal",
        "--dir",
        &dir,
        "--draft",
        &draft2,
        "--today",
        "2026-12-04",
        "--dry-run",
        "true",
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(!d.join("ram/000002-REQ-TS-0002.ram").exists());
    assert_eq!(std::fs::read_to_string(d.join("ram/HEAD")).unwrap(), head1);
    // An append adds the file and rewrites HEAD.
    let o = xtask(&[
        "ram-seal",
        "--dir",
        &dir,
        "--draft",
        &draft2,
        "--today",
        "2026-12-04",
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("ram-seal: ok (1 records)"),
        "{}",
        o.stdout
    );
    assert!(d.join("ram/000002-REQ-TS-0002.ram").is_file());
    let head2 = std::fs::read_to_string(d.join("ram/HEAD")).unwrap();
    assert!(head2.starts_with("seq: 2\nhead: "), "{head2}");
    assert_ne!(head1, head2);
    // A refused draft (the ID exists) writes nothing and exits 1.
    let draft3 = put(
        &d,
        "d3.txt",
        "record REQ-TS-0002 propose\nsource: D-164\n| Again.\n",
    );
    let o = xtask(&[
        "ram-seal",
        "--dir",
        &dir,
        "--draft",
        &draft3,
        "--today",
        "2026-12-04",
    ]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("ram-lifecycle") || o.stdout.contains("ram-id-reused"),
        "{}",
        o.stdout
    );
    assert!(!d.join("ram/000003-REQ-TS-0002.ram").exists());
    assert_eq!(std::fs::read_to_string(d.join("ram/HEAD")).unwrap(), head2);
    // Usage errors.
    for args in [
        vec!["ram-seal", "--dir", dir.as_str(), "--today", "2026-12-04"],
        vec![
            "ram-seal",
            "--dir",
            dir.as_str(),
            "--draft",
            draft2.as_str(),
        ],
        vec![
            "ram-seal",
            "--dir",
            dir.as_str(),
            "--draft",
            draft2.as_str(),
            "--today",
            "2026-13-01",
        ],
        vec![
            "ram-seal",
            "--dir",
            dir.as_str(),
            "--draft",
            draft2.as_str(),
            "--today",
            "2026-12-04",
            "--bogus",
            "x",
        ],
    ] {
        let o = xtask(&args);
        assert_eq!(o.code, Some(2), "{args:?}: {}{}", o.stdout, o.stderr);
    }
}

/// The second seed record (the REQ the tracer tags name).
const RAM_SEED_1: &str = "v: 1
seq: 1
kind: 2
sv: 1
sver: 1
prev: 1af7fae6c111263d323ba3e5b10f904c4cd3526e7061aa22cc7344a0e4304b5d
phash: 93966327e214de99cac8d9248ab8270a84b09215893c49e9dd44960f8cff98f1

id: REQ-TOWER-0001
op: propose
rev: 1
source: D-072 D-164
from: IDEA-TOWER-0001
text-sha256: bda3a0214a76c0e70f420f4722aeea83ea2719a0cb8be01ff7e6d215de80b70b

The RAM check refuses a record whose text changed without a revision bump.
";

// ---- ids-lock and ids-check (S2 tracer) ------------------------------------

/// The third seed record and `ram/HEAD`: with the two above, a RAM that
/// `ram-check` accepts.
const RAM_SEED_2: &str = "v: 1
seq: 2
kind: 4
sv: 1
sver: 1
prev: 1dee2d410cbc8627bbdd03acb63087fdb4b9a27658fd18a0624fa878ab186fec
phash: 42b52901b2f078ccaf6e72c765839efb5b4f732abbc865b5965f742bca2ec19d

id: TEST-TOWER-0001
op: propose
rev: 1
covers: REQ-TOWER-0001@1
test: crates/xtask/src/ram.rs::tests::reword_without_rev_bump_fails
text-sha256: afe659f5b4578b9ce776812592c547eca9496044e44dbe91f868edf728e23863

Rewording a requirement in a new record that keeps the old revision fails.
";
const RAM_HEAD: &str = "seq: 2
head: 9a5364d3918b641a864873c7e50de0e68a3dc6b4bb6af81f8c91e2173b8a7e10
";

const IDS_MANIFEST: &str = "[package]\nname = \"demo\"\nversion = \"0.0.0\"\nedition = \"2021\"\n";
const IDS_PRODUCT_MANIFEST: &str =
    "[package]\nname = \"pdemo\"\nversion = \"0.0.0\"\nedition = \"2021\"\n";

const IDS_SRC: &str = "#[cfg(test)]
mod tests {
    /// satisfies: REQ-TOWER-0001 rev 1
    #[test]
    fn holds() {}
}
";
const IDS_PRODUCT_SRC: &str = "/// satisfies: REQ-TOWER-0001 rev 1
#[test]
fn holds() {}
";

/// How the fixture commits `locks/ids.lock`.
enum IdsLock<'a> {
    /// The one `ids-lock` writes for the commit.
    Generated,
    Text(&'a str),
    Missing,
}

/// A repo with a gate crate (and, with `product`, a product crate) whose
/// tests carry tracer tags, the RAM seed records as `ram/`, and the lock.
/// Returns (repo dir, head sha).
fn ids_repo(src: &str, product: bool, ram: bool, lock: IdsLock) -> (PathBuf, String) {
    let d = temp("ids");
    put(&d, "crates/demo/Cargo.toml", IDS_MANIFEST);
    put(&d, "crates/demo/src/lib.rs", src);
    if product {
        put(
            &d,
            "flynnos/Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n",
        );
        put(&d, "flynnos/Cargo.lock", "version = 4\n");
        put(&d, "flynnos/crates/pdemo/Cargo.toml", IDS_PRODUCT_MANIFEST);
        put(&d, "flynnos/crates/pdemo/src/lib.rs", IDS_PRODUCT_SRC);
        put(&d, "locks/product/test-attributes", "builtin doc\n");
    }
    if ram {
        put(&d, "ram/000000-IDEA-TOWER-0001.ram", RAM_SEED_0);
        put(&d, "ram/000001-REQ-TOWER-0001.ram", RAM_SEED_1);
        put(&d, "ram/000002-TEST-TOWER-0001.ram", RAM_SEED_2);
        put(&d, "ram/HEAD", RAM_HEAD);
    }
    git(&d, &["init", "-q"]);
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "source"]);
    match lock {
        IdsLock::Missing => {}
        IdsLock::Text(t) => {
            put(&d, "locks/ids.lock", t);
        }
        IdsLock::Generated => {
            std::fs::create_dir_all(d.join("locks")).unwrap();
            let (gd, head) = (p(&d, ".git"), git(&d, &["rev-parse", "HEAD"]));
            let o = xtask(&[
                "ids-lock",
                "--git-dir",
                &gd,
                "--rev",
                &head,
                "--out",
                &p(&d, "locks/ids.lock"),
            ]);
            assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
        }
    }
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "--allow-empty", "-m", "lock"]);
    let head = git(&d, &["rev-parse", "HEAD"]);
    (d, head)
}

fn ids_list(binary: &str, names: &[&str]) -> String {
    let cases: Vec<String> = names
        .iter()
        .map(|n| {
            format!("\"{n}\":{{\"ignored\":false,\"filter-match\":{{\"status\":\"matches\"}}}}")
        })
        .collect();
    format!(
        "{{\"rust-suites\":{{\"{binary}\":{{\"status\":\"listed\",\"testcases\":{{{}}}}}}}}}",
        cases.join(",")
    )
}

/// `product`: each case carries libtest's own success line (D-157).
fn ids_junit(binary: &str, names: &[&str], product: bool) -> String {
    let out = "<system-out>running 1 test\ntest x ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n</system-out>";
    let cases: String = names
        .iter()
        .map(|n| {
            let body = if product { out } else { "" };
            format!("<testcase classname=\"{binary}\" name=\"{n}\">{body}</testcase>")
        })
        .collect();
    format!("<testsuites><testsuite name=\"{binary}\">{cases}</testsuite></testsuites>")
}

/// `ids-check` at `head` with the gate's evidence for `gate_ran` (listed and
/// passed) and, when given, the product's.
fn ids_check(d: &Path, head: &str, gate_ran: &[&str], product_ran: Option<&[&str]>) -> Out {
    let (l, j) = (
        put(d, "ev/list.json", &ids_list("demo", gate_ran)),
        put(d, "ev/junit.xml", &ids_junit("demo", gate_ran, false)),
    );
    let work = p(d, &format!("work-{}", &head[..8]));
    let _ = std::fs::remove_dir_all(&work);
    let mut args = vec![
        "ids-check",
        "--git-dir",
        d.join(".git").to_str().unwrap(),
        "--rev",
        head,
        "--work",
        &work,
        "--list",
        &l,
        "--junit",
        &j,
    ]
    .into_iter()
    .map(String::from)
    .collect::<Vec<_>>();
    if let Some(names) = product_ran {
        args.extend([
            "--product-list".to_string(),
            put(d, "ev/plist.json", &ids_list("pdemo", names)),
            "--product-junit".to_string(),
            put(d, "ev/pjunit.xml", &ids_junit("pdemo", names, true)),
        ]);
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    xtask(&refs)
}

#[test]
fn ids_lock_writes_the_tags_and_refuses_a_malformed_one() {
    let (d, head) = ids_repo(IDS_SRC, false, true, IdsLock::Missing);
    let gd = p(&d, ".git");
    let (a, b) = (p(&d, "a.lock"), p(&d, "b.lock"));
    for out in [&a, &b] {
        let o = xtask(&["ids-lock", "--git-dir", &gd, "--rev", &head, "--out", out]);
        assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
        assert_eq!(o.stdout.trim(), "ids-lock: 1 tag(s)");
    }
    let text = std::fs::read_to_string(&a).unwrap();
    assert_eq!(text, std::fs::read_to_string(&b).unwrap());
    assert!(
        text.ends_with("REQ-TOWER-0001@1 demo tests::holds\n"),
        "{text}"
    );
    let (d2, head2) = ids_repo(
        &IDS_SRC.replace("rev 1", "rev one"),
        false,
        true,
        IdsLock::Missing,
    );
    let o = xtask(&[
        "ids-lock",
        "--git-dir",
        &p(&d2, ".git"),
        "--rev",
        &head2,
        "--out",
        &p(&d2, "x.lock"),
    ]);
    assert_error(&o, "ids-lock", "tracer-malformed");
    assert!(!d2.join("x.lock").exists());
}

#[test]
fn ids_check_links_only_a_test_that_ran_and_passed() {
    let (d, head) = ids_repo(IDS_SRC, false, true, IdsLock::Generated);
    let o = ids_check(&d, &head, &["tests::holds"], None);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.contains("ids-check: ok (1 tag(s)"), "{}", o.stdout);
    // Listed but not run (no junit case), and not even compiled.
    let gd = p(&d, ".git");
    let (l, j) = (
        put(&d, "ev/list.json", &ids_list("demo", &["tests::holds"])),
        put(&d, "ev/junit.xml", "<testsuites/>"),
    );
    let work = p(&d, "work-skipped");
    let o = xtask(&[
        "ids-check",
        "--git-dir",
        &gd,
        "--rev",
        &head,
        "--work",
        &work,
        "--list",
        &l,
        "--junit",
        &j,
    ]);
    assert_error(&o, "ids-check", "tracer-test-not-run");
    let o = ids_check(&d, &head, &["tests::other"], None);
    assert_error(&o, "ids-check", "tracer-test-not-run");
    // The lock is read from the commit: a stale one, and a missing one.
    let (d2, h2) = ids_repo(IDS_SRC, false, true, IdsLock::Text("# old\n"));
    assert_error(
        &ids_check(&d2, &h2, &["tests::holds"], None),
        "ids-check",
        "tracer-lock-stale",
    );
    let (d3, h3) = ids_repo(IDS_SRC, false, true, IdsLock::Missing);
    assert_error(
        &ids_check(&d3, &h3, &["tests::holds"], None),
        "ids-check",
        "tracer-lock-stale",
    );
    // Edits in the checkout do not count: only the commit does.
    put(&d, "locks/ids.lock", "# edited after the commit\n");
    let o = ids_check(&d, &head, &["tests::holds"], None);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
}

#[test]
fn ids_check_refuses_a_phantom_id_and_an_unclean_ram() {
    // No ram/ at that commit: the ID is a phantom.
    let (d, head) = ids_repo(IDS_SRC, false, false, IdsLock::Generated);
    assert_error(
        &ids_check(&d, &head, &["tests::holds"], None),
        "ids-check",
        "tracer-phantom",
    );
    // A ram/ that ram-check refuses (its HEAD does not match): the tracer
    // refuses first, with its own rule.
    let (d, head) = ids_repo(IDS_SRC, false, true, IdsLock::Generated);
    put(&d, "ram/HEAD", "seq: 0\nhead: 00\n");
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "bad head"]);
    let bad = git(&d, &["rev-parse", "HEAD"]);
    let o = ids_check(&d, &bad, &["tests::holds"], None);
    assert_error(&o, "ids-check", "tracer-ram-unclean: ram-head");
    assert!(!o.stdout.contains("tracer-phantom"), "{}", o.stdout);
    let o = ids_check(&d, &head, &["tests::holds"], None);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
}

#[test]
fn ids_check_takes_product_tags_from_the_product_run_only() {
    let (d, head) = ids_repo(IDS_SRC, true, true, IdsLock::Generated);
    let lock = std::fs::read_to_string(d.join("locks/ids.lock")).unwrap();
    assert!(lock.contains("REQ-TOWER-0001@1 pdemo holds\n"), "{lock}");
    // Both runs report their own tests: both tags link.
    let o = ids_check(&d, &head, &["tests::holds"], Some(&["holds"]));
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.contains("ids-check: ok (2 tag(s)"), "{}", o.stdout);
    // No product report: the product tag did not run.
    let o = ids_check(&d, &head, &["tests::holds"], None);
    assert_error(&o, "ids-check", "tracer-test-not-run");
    // The product report is there but does not hold the test.
    let o = ids_check(&d, &head, &["tests::holds"], Some(&["other"]));
    assert_error(&o, "ids-check", "tracer-test-not-run");
    // The gate's run reports a product test: it counts for nothing.
    let gate_list = ids_list("pdemo", &["holds"]);
    let l = put(&d, "ev/glist.json", &gate_list);
    let j = put(&d, "ev/gjunit.xml", &ids_junit("pdemo", &["holds"], false));
    let work = p(&d, "work-wrong");
    let o = xtask(&[
        "ids-check",
        "--git-dir",
        &p(&d, ".git"),
        "--rev",
        &head,
        "--work",
        &work,
        "--list",
        &l,
        "--junit",
        &j,
    ]);
    assert_error(
        &o,
        "ids-check",
        "evidence-wrong-workspace: the gate run reports a test of product package pdemo",
    );
    assert_error(&o, "ids-check", "tracer-test-not-run");
}

/// S5: the card options come as a group of four. With a pinned
/// `grid-approval` key the envelope verifier is used; without one (today's
/// allowed_signers) no card is trusted, as before.
#[test]
fn ram_check_card_verifier_options() {
    let d = temp("ram-cards");
    let dir = p(&d, "ram");
    put(&d, "ram/000000-IDEA-TOWER-0001.ram", RAM_SEED_0);
    put(&d, "ram/HEAD", RAM_SEED_HEAD);
    let key = flynn_testkit::TestKey::sk(1).pub_line("");
    let pinned = put(
        &d,
        "pinned",
        &format!("joshua namespaces=\"grid-approval\" {key}"),
    );
    let legacy = put(
        &d,
        "legacy",
        &format!("flynn namespaces=\"grid-guard,grid-miracle\" {key}"),
    );
    let fp = flynn::signers::AllowedSigners::parse(&std::fs::read_to_string(&pinned).unwrap())
        .unwrap()
        .signers[0]
        .key
        .fingerprint();
    let store = p(&d, "approvals");
    let run = |signers: &str, extra: &[&str]| {
        let mut a = vec![
            "ram-check",
            "--dir",
            dir.as_str(),
            "--genesis",
            "--today",
            "2026-12-04",
            "--approvals",
            store.as_str(),
            "--allowed-signers",
            signers,
            "--flynn-key-fp",
            fp.as_str(),
        ];
        a.extend(extra);
        xtask(&a)
    };
    let o = run(&pinned, &["--now", "1796119200"]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout
            .contains("ram-check: cards are verified as grid-approval/1 envelopes"),
        "{}",
        o.stdout
    );
    let o = run(&legacy, &["--now", "1796119200"]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout
            .contains("ram-check: no pinned grid-approval key (the pinned keys must hold exactly one joshua key (found 0)); no card is trusted"),
        "{}",
        o.stdout
    );
    // Three of the four: a usage error.
    let o = run(&pinned, &[]);
    assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stderr.contains(
            "give all of --approvals, --allowed-signers, --flynn-key-fp and --now, or none"
        ),
        "{}",
        o.stderr
    );
    // A bad time or an unreadable signers file fails.
    let o = run(&pinned, &["--now", "soon"]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    let o = run(&p(&d, "nope"), &["--now", "1"]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    // approvals/ is append-only against the base tree's approvals/, with or
    // without a pinned key.
    put(&d, "base/approvals/old.approval", "kept\n");
    let base = p(&d, "base");
    for signers in [&pinned, &legacy] {
        let o = xtask(&[
            "ram-check",
            "--dir",
            dir.as_str(),
            "--base-dir",
            base.as_str(),
            "--today",
            "2026-12-04",
            "--approvals",
            store.as_str(),
            "--allowed-signers",
            signers.as_str(),
            "--flynn-key-fp",
            fp.as_str(),
            "--now",
            "1796119200",
        ]);
        assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
        assert!(
            o.stdout.contains(
                "ram-approvals-append-only: approvals/old.approval: a base envelope was removed"
            ),
            "{}",
            o.stdout
        );
    }
    put(&d, "approvals/old.approval", "kept\n");
    let o = xtask(&[
        "ram-check",
        "--dir",
        dir.as_str(),
        "--base-dir",
        base.as_str(),
        "--today",
        "2026-12-04",
        "--approvals",
        store.as_str(),
        "--allowed-signers",
        pinned.as_str(),
        "--flynn-key-fp",
        fp.as_str(),
        "--now",
        "1796119200",
    ]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
}
