//! The binary: exit codes, files and VARS_JSON, with recorded responses only.

use flynn::manifest::NAMESPACE;
use flynn_lives::ledger::{self, Payload};
use flynn_testkit::{TestKey, tempdir};
use std::path::Path;
use std::process::{Command, Output};

fn bin(args: &[&str], vars: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_flynn-lives"));
    c.args(args).env_remove("VARS_JSON");
    if let Some(v) = vars {
        c.env("VARS_JSON", v);
    }
    c.output().unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn usage_errors_exit_2_and_failed_checks_exit_1() {
    assert_eq!(bin(&[], None).status.code(), Some(2));
    assert_eq!(bin(&["nope"], None).status.code(), Some(2));
    assert_eq!(bin(&["ledger-verify"], None).status.code(), Some(2));
    assert_eq!(
        bin(&["ledger-verify", "--ledger", "a", "--ledger", "b"], None)
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        bin(&["ledger-verify", "--bogus", "a"], None).status.code(),
        Some(2)
    );
    assert_eq!(
        bin(&["ledger-verify", "--ledger", "/nonexistent/x"], None)
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn ledger_verify_accepts_growth_and_refuses_rewrites() {
    let d = tempdir("cli-ledger");
    let mk = |ids: &[u64]| {
        let mut v = Vec::new();
        ledger::append_new(
            &mut v,
            ids.iter()
                .map(|i| Payload::Verdict {
                    pr: 1,
                    head: "a".repeat(40),
                    check_run_id: *i,
                    verdict: "success".into(),
                    completed_at: "2026-01-01T00:00:00Z".into(),
                    evidence: ledger::ZERO.into(),
                    waived: vec![],
                    card: 0,
                })
                .collect(),
        );
        ledger::render(&v)
    };
    let (old, grown, other) = (d.join("old"), d.join("grown"), d.join("other"));
    std::fs::write(&old, mk(&[1, 2])).unwrap();
    std::fs::write(&grown, mk(&[1, 2, 3])).unwrap();
    std::fs::write(&other, mk(&[1, 9])).unwrap();
    let ok = bin(
        &[
            "ledger-verify",
            "--ledger",
            s(&grown),
            "--previous",
            s(&old),
        ],
        None,
    );
    assert!(ok.status.success(), "{}", text(&ok));
    for (new, prev) in [(&old, &grown), (&other, &old)] {
        let bad = bin(
            &["ledger-verify", "--ledger", s(new), "--previous", s(prev)],
            None,
        );
        assert_eq!(bad.status.code(), Some(1));
        assert!(text(&bad).contains("not an extension"), "{}", text(&bad));
    }
    // Garbage and a missing --previous file.
    std::fs::write(d.join("junk"), "not a ledger\n").unwrap();
    assert_eq!(
        bin(&["ledger-verify", "--ledger", s(&d.join("junk"))], None)
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        bin(
            &[
                "ledger-verify",
                "--ledger",
                s(&old),
                "--previous",
                "/nonexistent/p"
            ],
            None
        )
        .status
        .code(),
        Some(1)
    );
}

#[test]
fn baseline_then_audit_end_to_end_with_vars_from_the_environment() {
    let d = tempdir("cli-settings");
    let collected = d.join("collected.json");
    std::fs::write(
        &collected,
        r#"{
          "repo": {"status": 200, "body": {"default_branch": "main", "visibility": "public"}},
          "rulesets": {"status": 403, "body": {}},
          "rules_main": {"status": 403, "body": {}},
          "rules_ledger": {"status": 200, "body": [{"type": "deletion", "ruleset_source": "o/r", "ruleset_id": 2}, {"type": "non_fast_forward", "ruleset_source": "o/r", "ruleset_id": 2}]},
          "branch_main": {"status": 200, "body": {"name": "main", "protected": true}},
          "branch_protection": {"status": 404, "body": {"message": "Branch not protected"}},
          "environments": {"status": 200, "body": {"environments": [
            {"name": "guard-approve", "can_admins_bypass": false, "protection_rules": [
              {"type": "required_reviewers", "reviewers": [{"type": "User", "reviewer": {"id": 31}}]}]}]}},
          "env_vars:guard-approve": {"status": 403, "body": {}},
          "env_branches:guard-approve": {"status": 200, "body": {"branch_policies": []}},
          "actions_permissions": {"status": 403, "body": {}},
          "actions_workflow": {"status": 403, "body": {}},
          "installations": {"status": 403, "body": {}}
        }"#,
    )
    .unwrap();
    let vars = r#"{"GUARD_APPROVER_ID":"31","SAILER_APP_ID":"4242"}"#;
    let baseline = d.join("baseline.json");
    // Without accepting the gaps, the baseline is written but says so.
    let o = bin(
        &[
            "baseline",
            "--serial",
            "1",
            "--collected",
            s(&collected),
            "--out",
            s(&baseline),
        ],
        Some(vars),
    );
    assert!(
        o.status.success() && text(&o).contains("NOT accepted"),
        "{}",
        text(&o)
    );
    // W-3: `auto` accepts the GITHUB_TOKEN blind spots only without the App.
    let draft = |extra: &[&str]| {
        let mut args = vec![
            "baseline",
            "--serial",
            "1",
            "--collected",
            s(&collected),
            "--out",
            s(&baseline),
        ];
        args.extend_from_slice(extra);
        bin(&args, Some(vars))
    };
    let t = text(&draft(&["--accept-gaps", "auto"]));
    assert!(
        t.lines()
            .any(|l| l.starts_with("gap installed_apps") && l.ends_with("; accepted")),
        "{t}"
    );
    let t = text(&draft(&["--accept-gaps", "auto", "--with-app", "yes"]));
    assert!(
        t.lines().any(|l| l.starts_with("gap installed_apps")
            && l.ends_with("NOT accepted (the audit will fail on it)")),
        "{t}"
    );
    assert_eq!(draft(&["--with-app", "maybe"]).status.code(), Some(2));
    assert_eq!(
        bin(
            &[
                "baseline",
                "--serial",
                "x",
                "--collected",
                s(&collected),
                "--out",
                s(&baseline)
            ],
            Some(vars)
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        bin(
            &[
                "baseline",
                "--serial",
                "0",
                "--collected",
                s(&collected),
                "--out",
                s(&baseline)
            ],
            Some(vars)
        )
        .status
        .code(),
        Some(1)
    );
    let accept = "rulesets,ruleset_bypass,effective_rules_main,environment_variables,actions_permissions,installed_apps";
    let o = bin(
        &[
            "baseline",
            "--serial",
            "1",
            "--collected",
            s(&collected),
            "--out",
            s(&baseline),
            "--accept-gaps",
            accept,
        ],
        Some(vars),
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        bin(
            &[
                "baseline",
                "--serial",
                "1",
                "--collected",
                s(&collected),
                "--out",
                s(&baseline),
                "--accept-gaps",
                "branch_main"
            ],
            Some(vars)
        )
        .status
        .code(),
        Some(1)
    );

    let key = TestKey::sk(8);
    let line = format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        key.pub_line("")
    );
    let pin = flynn::signers::AllowedSigners::parse(&line)
        .unwrap()
        .signers[0]
        .key
        .fingerprint();
    let (sig, signers) = (d.join("baseline.json.sig"), d.join("allowed_signers"));
    std::fs::write(
        &sig,
        key.sign(&std::fs::read(&baseline).unwrap(), NAMESPACE, 0x21, 1),
    )
    .unwrap();
    std::fs::write(&signers, &line).unwrap();
    let miracle = d.join("miracle.toml");
    std::fs::write(
        &miracle,
        format!("[flynn]\npublic_key = \"{}\"\n", key.pub_line("")),
    )
    .unwrap();
    let ledger = d.join("no-ledger-yet.jsonl");
    let audit = |vars: Option<&str>| {
        bin(
            &[
                "settings-audit",
                "--trust-root",
                s(&miracle),
                "--ledger",
                s(&ledger),
                "--collected",
                s(&collected),
                "--baseline",
                s(&baseline),
                "--sig",
                s(&sig),
                "--allowed-signers",
                s(&signers),
                "--flynn-key-fp",
                &pin,
            ],
            vars,
        )
    };
    let ok = audit(Some(vars));
    assert!(ok.status.success(), "{}", text(&ok));
    // W-6: a pin that is not the trust root's FLYNN KEY is refused.
    let other = d.join("other-miracle.toml");
    std::fs::write(
        &other,
        format!(
            "[flynn]\npublic_key = \"{}\"\n",
            TestKey::sk(9).pub_line("")
        ),
    )
    .unwrap();
    let o = bin(
        &[
            "settings-audit",
            "--trust-root",
            s(&other),
            "--ledger",
            s(&ledger),
            "--collected",
            s(&collected),
            "--baseline",
            s(&baseline),
            "--sig",
            s(&sig),
            "--allowed-signers",
            s(&signers),
            "--flynn-key-fp",
            &pin,
        ],
        Some(vars),
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o).contains("is not the FLYNN KEY in the trust root"),
        "{}",
        text(&o)
    );
    // W-6: once the ledger holds a newer serial, this (serial 1) baseline is a replay.
    let newer = flynn_lives::ledger::render(&[flynn_lives::ledger::seal(
        0,
        flynn_lives::ledger::ZERO,
        flynn_lives::ledger::Payload::Baseline {
            serial: 2,
            digest: format!("sha256:{}", "0".repeat(64)),
            signer: pin.clone(),
        },
    )]);
    let sealed = d.join("sealed.jsonl");
    std::fs::write(&sealed, newer).unwrap();
    let o = bin(
        &[
            "settings-audit",
            "--trust-root",
            s(&miracle),
            "--ledger",
            s(&sealed),
            "--collected",
            s(&collected),
            "--baseline",
            s(&baseline),
            "--sig",
            s(&sig),
            "--allowed-signers",
            s(&signers),
            "--flynn-key-fp",
            &pin,
        ],
        Some(vars),
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("older than serial 2"), "{}", text(&o));
    // A changed variable fails and names it.
    let bad = audit(Some(r#"{"GUARD_APPROVER_ID":"31","SAILER_APP_ID":"4243"}"#));
    assert_eq!(bad.status.code(), Some(1));
    assert!(
        text(&bad).contains("repo_vars.SAILER_APP_ID.value"),
        "{}",
        text(&bad)
    );
    // No VARS_JSON at all fails closed.
    assert_eq!(audit(None).status.code(), Some(1));
    // Malformed VARS_JSON is an error, not "no vars".
    assert_eq!(audit(Some("[1]")).status.code(), Some(1));
}

// ---- commands that read GitHub, with a fake `gh` that answers from files ----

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

/// Like `tempdir`, for tests that write and run a stand-in `gh` (the root must
/// allow exec): Cargo's target tmp dir when writable, else `temp_dir()` (the
/// sealed test room mounts the target read-only and gives tests an exec `/tmp`).
fn exec_tempdir(tag: &str) -> std::path::PathBuf {
    let t = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let root = if writable(&t) {
        t
    } else {
        std::env::temp_dir()
    };
    let d = root.join(format!("flynn-lives-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn fake_gh(dir: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let f = bin.join("gh");
    std::fs::write(
        &f,
        "#!/bin/sh\nfor a; do p=\"$a\"; done\nf=\"$FAKE_GH_DIR/$(printf '%s' \"$p\" | tr -c 'A-Za-z0-9' '_')\"\nif [ -f \"$f\" ]; then printf 'HTTP/2 200 OK\\n\\n'; cat \"$f\"; else printf 'HTTP/2 404 Not Found\\n\\n{}\\n'; fi\n",
    )
    .unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

fn answer(dir: &Path, path: &str, body: &str) {
    let name: String = path
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    std::fs::create_dir_all(dir.join("answers")).unwrap();
    std::fs::write(dir.join("answers").join(name), body).unwrap();
}

fn bin_gh(dir: &Path, args: &[&str]) -> Output {
    let path = format!(
        "{}:{}",
        dir.join("bin").display(),
        std::env::var("PATH").unwrap()
    );
    Command::new(env!("CARGO_BIN_EXE_flynn-lives"))
        .args(args)
        .env("PATH", path)
        .env("FAKE_GH_DIR", dir.join("answers"))
        .env_remove("VARS_JSON")
        .output()
        .unwrap()
}

#[test]
fn seal_then_history_end_to_end_with_a_fake_gh() {
    use flynn_testkit::git;
    let d = exec_tempdir("cli-e2e");
    fake_gh(&d);
    let r = d.join("repo");
    std::fs::create_dir_all(r.join("locks")).unwrap();
    git(&r, &["init", "-q"]);
    std::fs::write(r.join("locks/protected-paths.txt"), ".github/\nlocks/\n").unwrap();
    std::fs::write(r.join("locks/allowed_signers"), "# none\n").unwrap();
    std::fs::write(r.join("a.txt"), "a\n").unwrap();
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "root"]);
    let root = git(&r, &["rev-parse", "HEAD"]);
    git(&r, &["checkout", "-q", "-b", "pr"]);
    std::fs::write(r.join("a.txt"), "b\n").unwrap();
    git(&r, &["commit", "-q", "-am", "work"]);
    let head = git(&r, &["rev-parse", "HEAD"]);
    git(&r, &["checkout", "-q", "main"]);
    git(
        &r,
        &[
            "merge",
            "--no-ff",
            "-q",
            "-m",
            &format!("Merge PR #5 ({head})"),
            &head,
        ],
    );
    let tip = git(&r, &["rev-parse", "HEAD"]);

    let flynn_key = TestKey::sk(11);
    let miracle = d.join("miracle.toml");
    std::fs::write(
        &miracle,
        format!("[flynn]\npublic_key = \"{}\"\n", flynn_key.pub_line("")),
    )
    .unwrap();
    let fp =
        flynn_lives::trust::fp_from_miracle(&std::fs::read_to_string(&miracle).unwrap()).unwrap();
    let run = serde_json::json!({ "id": 11, "name": "ci-ok", "head_sha": head, "status": "completed",
        "conclusion": "success", "completed_at": "2026-12-01T11:00:00Z", "details_url": "https://example.com/r",
        "output": { "title": "All required checks passed", "summary": "ok" },
        "app": { "id": 4242 }, "pull_requests": [{ "number": 5 }] });
    answer(
        &d,
        "repos/o/r/actions/workflows/judge.yml/runs?event=workflow_run&per_page=100&page=1",
        r#"{"workflow_runs":[]}"#,
    );
    answer(
        &d,
        &format!(
            "repos/o/r/commits/{head}/check-runs?check_name=ci-ok&app_id=4242&filter=all&per_page=100&page=1"
        ),
        &serde_json::json!({ "check_runs": [run] }).to_string(),
    );
    answer(&d, "repos/o/r/issues/5/comments?per_page=100&page=1", "[]");
    let commit = |sha: &str, msg: &str, a: &str, c: &str, ver: bool| {
        serde_json::json!({
        "sha": sha, "commit": { "message": msg, "committer": { "date": "2026-12-01T12:00:00Z" },
            "verification": { "verified": ver, "reason": if ver { "valid" } else { "unsigned" } } },
        "author": { "login": a }, "committer": { "login": c } })
    };
    answer(
        &d,
        &format!("repos/o/r/commits?sha={tip}&per_page=100&page=1"),
        &serde_json::json!([
            commit(
                &tip,
                &format!("Merge PR #5 ({head})"),
                "sailer[bot]",
                "web-flow",
                true
            ),
            commit(&root, "root", "dev", "dev", false)
        ])
        .to_string(),
    );

    // W-2: the activity feeds and attest.yml runs (all fine here).
    let act = |id: u64, kind: &str, who: &str, after: &str| {
        serde_json::json!({ "id": id, "activity_type": kind, "ref": "refs/heads/main",
            "actor": { "login": who }, "after": after, "timestamp": "2026-12-01T12:00:00Z" })
    };
    let main_ok = serde_json::json!([
        act(1, "branch_creation", "dev", &root),
        act(2, "pr_merge", "sailer[bot]", &tip)
    ]);
    answer(
        &d,
        "repos/o/r/activity?ref=refs/heads/main&per_page=100",
        &main_ok.to_string(),
    );
    answer(
        &d,
        "repos/o/r/activity?ref=refs/heads/flynn-ledger&per_page=100",
        "[]",
    );
    answer(
        &d,
        "repos/o/r/actions/workflows/attest.yml/runs?branch=main&per_page=100&page=1",
        &serde_json::json!({ "workflow_runs": [{ "id": 3, "head_sha": tip, "event": "push" }] })
            .to_string(),
    );

    let (ledger, out) = (d.join("ledger.jsonl"), d.join("out.jsonl"));
    let (allow, summary, signers) = (
        d.join("allow.toml"),
        d.join("summary.md"),
        r.join("locks/allowed_signers"),
    );
    std::fs::write(&allow, format!("format = \"flynn-lives-allowlist/1\"\n[[window]]\nid = \"w\"\ndecision = \"D\"\nreason = \"r\"\ncommits = [\"{root}\"]\n")).unwrap();
    let seal_with = |ledger: &Path, out: &Path, extra: &[&str]| {
        let mut args = vec![
            "seal",
            "--trust-root",
            s(&miracle),
            "--repo",
            "o/r",
            "--git-dir",
            s(&r),
            "--tip",
            &tip,
            "--sailer-app-id",
            "4242",
            "--allowed-signers",
            s(&signers),
            "--flynn-key-fp",
            &fp,
            "--ledger",
            s(ledger),
            "--out",
            s(out),
        ];
        args.extend_from_slice(extra);
        bin_gh(&d, &args)
    };
    let seal = |ledger: &Path, out: &Path| seal_with(ledger, out, &[]);
    let history = |ledger: &Path| {
        bin_gh(
            &d,
            &[
                "history",
                "--trust-root",
                s(&miracle),
                "--repo",
                "o/r",
                "--git-dir",
                s(&r),
                "--tip",
                &tip,
                "--ledger",
                s(ledger),
                "--allowlist",
                s(&allow),
                "--sailer-login",
                "sailer[bot]",
                "--flynn-key-fp",
                &fp,
                "--summary-out",
                s(&summary),
            ],
        )
    };

    // No ledger file yet: an empty one is assumed; the merge's head and PR come from main's history.
    let o = seal(&ledger, &out);
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("sealed 1 new verdict(s) and 0 new card(s) over 1 head(s)"),
        "{}",
        text(&o)
    );
    // Without the verdict in the ledger the merge is flagged; with it, all is accounted for.
    std::fs::write(&ledger, "").unwrap();
    let bad = history(&ledger);
    assert_eq!(bad.status.code(), Some(1));
    assert!(
        text(&bad).contains(&tip) && text(&bad).contains("no sealed ci-ok verdict"),
        "{}",
        text(&bad)
    );
    let ok = history(&out);
    assert!(ok.status.success(), "{}", text(&ok));
    assert!(
        std::fs::read_to_string(&summary)
            .unwrap()
            .contains("flagged: 0")
    );
    // W-2: a push that main no longer shows, and its attested build, fail the walk.
    let gone = "e".repeat(40);
    let mut transient = main_ok.as_array().unwrap().clone();
    transient.push(act(4, "push", "someone", &gone));
    transient.push(act(5, "force_push", "someone", &tip));
    answer(
        &d,
        "repos/o/r/activity?ref=refs/heads/main&per_page=100",
        &serde_json::Value::Array(transient).to_string(),
    );
    answer(
        &d,
        "repos/o/r/actions/workflows/attest.yml/runs?branch=main&per_page=100&page=1",
        &serde_json::json!({ "workflow_runs": [{ "id": 6, "head_sha": gone, "event": "push" }] })
            .to_string(),
    );
    let flagged = history(&out);
    assert_eq!(flagged.status.code(), Some(1), "{}", text(&flagged));
    let t = text(&flagged);
    assert!(
        t.contains("activity 4 (push")
            && t.contains("main no longer reaches (pushed, then removed)"),
        "{t}"
    );
    assert!(
        t.contains("activity 5 (force_push") && t.contains("rewritten or deleted"),
        "{t}"
    );
    assert!(
        t.contains("attest.yml run 6 (push) built") && t.contains("3 push or build problem(s)"),
        "{t}"
    );
    // W-2: a commit off main's first-parent chain that main still reaches
    // (here the PR's head) is judged like a chain commit: flagged while it is
    // neither a SAILER merge nor reviewed, accepted once allowlisted.
    let mut reached = main_ok.as_array().unwrap().clone();
    reached.push(act(7, "push", "someone", &head));
    answer(
        &d,
        "repos/o/r/activity?ref=refs/heads/main&per_page=100",
        &serde_json::Value::Array(reached).to_string(),
    );
    answer(
        &d,
        "repos/o/r/actions/workflows/attest.yml/runs?branch=main&per_page=100&page=1",
        &serde_json::json!({ "workflow_runs": [{ "id": 8, "head_sha": head, "event": "push" }] })
            .to_string(),
    );
    let o = history(&out);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let t = text(&o);
    assert!(
        t.contains(&format!("after {head}): not a SAILER merge"))
            && t.contains(&format!(
                "attest.yml run 8 (push) built {head} which is on main but did not arrive as a SAILER merge"
            ))
            && t.contains("2 push or build problem(s)"),
        "{t}"
    );
    std::fs::write(&allow, format!("format = \"flynn-lives-allowlist/1\"\n[[window]]\nid = \"w\"\ndecision = \"D\"\nreason = \"r\"\ncommits = [\"{root}\", \"{head}\"]\n")).unwrap();
    let o = history(&out);
    assert!(o.status.success(), "{}", text(&o));
    std::fs::write(&allow, format!("format = \"flynn-lives-allowlist/1\"\n[[window]]\nid = \"w\"\ndecision = \"D\"\nreason = \"r\"\ncommits = [\"{root}\"]\n")).unwrap();
    // An unreadable feed fails too, named.
    std::fs::remove_file(
        d.join("answers")
            .join("repos_o_r_activity_ref_refs_heads_flynn_ledger_per_page_100"),
    )
    .unwrap();
    let t = text(&history(&out));
    assert!(t.contains("the activity check could not run"), "{t}");
    answer(
        &d,
        "repos/o/r/activity?ref=refs/heads/main&per_page=100",
        &main_ok.to_string(),
    );
    answer(
        &d,
        "repos/o/r/activity?ref=refs/heads/flynn-ledger&per_page=100",
        "[]",
    );
    answer(
        &d,
        "repos/o/r/actions/workflows/attest.yml/runs?branch=main&per_page=100&page=1",
        &serde_json::json!({ "workflow_runs": [{ "id": 3, "head_sha": tip, "event": "push" }] })
            .to_string(),
    );
    // Sealing again changes nothing; the ledger path being unreadable is an error, not "empty".
    let again = d.join("again.jsonl");
    assert!(seal(&out, &again).status.success());
    assert_eq!(std::fs::read(&out).unwrap(), std::fs::read(&again).unwrap());
    assert_eq!(seal(&d, &again).status.code(), Some(1));
    // main's settings baseline counts only when both the baseline and its
    // signature are there (the workflow passes empty files when main has
    // none): one empty half is no baseline, not a broken one.
    let (bl, bs, empty) = (d.join("bl.json"), d.join("bl.json.sig"), d.join("empty"));
    std::fs::write(&bl, "{\"not\": \"a signed baseline\"}\n").unwrap();
    std::fs::write(&bs, "not a signature\n").unwrap();
    std::fs::write(&empty, "").unwrap();
    for (b, g, used) in [
        (&empty, &bs, false),
        (&bl, &empty, false),
        (&empty, &empty, false),
        (&bl, &bs, true),
    ] {
        let o = seal_with(&out, &again, &["--baseline", s(b), "--baseline-sig", s(g)]);
        assert!(o.status.success(), "{}", text(&o));
        assert_eq!(
            text(&o).contains("note: main's settings baseline is not sealed"),
            used,
            "{b:?} {g:?}: {}",
            text(&o)
        );
        assert_eq!(std::fs::read(&out).unwrap(), std::fs::read(&again).unwrap());
    }
    // GitHub no longer shows the sealed verdict: refused.
    std::fs::remove_file(d.join("answers").join(
        format!("repos/o/r/commits/{head}/check-runs?check_name=ci-ok&app_id=4242&filter=all&per_page=100&page=1")
            .chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect::<String>(),
    )).unwrap();
    let o = seal(&out, &again);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o).contains("does not show") || text(&o).contains("check-runs"),
        "{}",
        text(&o)
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn commands_report_what_is_missing_and_never_fall_through_to_unknown() {
    for cmd in [
        "collect",
        "baseline",
        "sign-baseline",
        "settings-audit",
        "seal",
        "history",
        "ledger-verify",
    ] {
        let o = bin(&[cmd], None);
        assert_eq!(o.status.code(), Some(2), "{cmd}");
        let t = text(&o);
        assert!(
            t.contains("is required") && !t.contains("unknown command"),
            "{cmd}: {t}"
        );
    }
}

#[test]
fn empty_vars_json_is_no_vars_not_a_parse_error_and_sign_baseline_needs_a_mac() {
    let d = tempdir("cli-misc");
    let collected = d.join("c.json");
    std::fs::write(
        &collected,
        r#"{"repo":{"status":200,"body":{"default_branch":"main","visibility":"public"}}}"#,
    )
    .unwrap();
    let out = d.join("b.json");
    let a = [
        "baseline",
        "--serial",
        "1",
        "--collected",
        s(&collected),
        "--out",
        s(&out),
    ];
    let o = bin(&a, Some("  "));
    assert!(
        o.status.success() && text(&o).contains("repo_vars: VARS_JSON was not provided"),
        "{}",
        text(&o)
    );
    let o = bin(&a, Some("{not json"));
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("VARS_JSON"), "{}", text(&o));
    // sign-baseline: a non-baseline is refused first; a real one then needs the Mac's provider.
    let o = bin(
        &[
            "sign-baseline",
            "--baseline",
            s(&collected),
            "--key",
            "k.pub",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("baseline"), "{}", text(&o));
    let o = bin(
        &["sign-baseline", "--baseline", s(&out), "--key", "k.pub"],
        None,
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("needs macOS"), "{}", text(&o));
}

#[test]
fn ledger_history_refuses_a_step_back_anywhere() {
    // N-3: an older attested ledger committed on top passes every tip check;
    // only the whole history shows it.
    use flynn_testkit::git;
    let d = tempdir("cli-ledger-history");
    let r = d.join("ledger");
    std::fs::create_dir_all(&r).unwrap();
    git(&r, &["init", "-q"]);
    let mut recs = Vec::new();
    let v = |id: u64| Payload::Verdict {
        pr: 1,
        head: "a".repeat(40),
        check_run_id: id,
        verdict: "success".into(),
        completed_at: "2026-12-01T00:00:00Z".into(),
        evidence: flynn::util::sha256_tag(b"x"),
        waived: vec![],
        card: 0,
    };
    ledger::append_new(&mut recs, vec![v(1)]);
    let one = ledger::render(&recs);
    ledger::append_new(&mut recs, vec![v(2)]);
    let two = ledger::render(&recs);
    let commit = |text: &str, msg: &str| {
        std::fs::write(r.join("ledger.jsonl"), text).unwrap();
        git(&r, &["add", "-A"]);
        git(&r, &["commit", "-q", "--allow-empty", "-m", msg]);
    };
    commit(&one, "one");
    commit(&two, "two");
    let run = || {
        bin(
            &["ledger-history", "--git-dir", s(&r), "--ref", "HEAD"],
            None,
        )
    };
    let o = run();
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("2 commit(s), 2 record(s)"),
        "{}",
        text(&o)
    );
    commit(&one, "restore the older ledger");
    let o = run();
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o).contains("rolled back or rewritten"),
        "{}",
        text(&o)
    );
    assert_eq!(bin(&["ledger-history"], None).status.code(), Some(2));
}
