//! Pure decisions over GitHub API JSON, used by DUMONT (judge) and SAILER
//! (merge). The workflows fetch the JSON with `gh api`; these functions only
//! decide. Everything fails closed: missing or odd fields are errors.

use crate::util::{Sha, parse_utc, truncate};
use serde_json::Value;

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p)?;
    }
    cur.as_str()
}

fn u(v: &Value, path: &[&str]) -> Option<u64> {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p)?;
    }
    cur.as_u64()
}

/// Find the one open PR whose head is `sha`, targeting `base` and (when
/// given) from the head repository `head_repo` (`owner/name`). `pulls` is the list from
/// `GET /repos/{o}/{r}/pulls?state=open`. Exactly one match or an error.
pub fn resolve_pr(
    pulls: &[Value],
    sha: &Sha,
    head_repo: Option<&str>,
    base: &str,
) -> Result<u64, String> {
    let matches: Vec<&Value> = pulls
        .iter()
        .filter(|p| s(p, &["head", "sha"]) == Some(sha.as_str()))
        .collect();
    let [pr] = matches.as_slice() else {
        return Err(format!(
            "expected exactly one open PR with head {sha}, found {}",
            matches.len()
        ));
    };
    let number = u(pr, &["number"]).ok_or("PR without number")?;
    if s(pr, &["state"]) != Some("open") {
        return Err(format!("PR #{number} is not open"));
    }
    if head_repo.is_some() && s(pr, &["head", "repo", "full_name"]) != head_repo {
        return Err(format!(
            "PR #{number} head repo does not match the evidence run's head repo"
        ));
    }
    if s(pr, &["base", "ref"]) != Some(base) {
        return Err(format!("PR #{number} does not target {base}"));
    }
    Ok(number)
}

/// Check a single PR object (`GET /pulls/{n}`) is open, targets `base` and
/// has head `sha`.
pub fn check_pr_state(pr: &Value, number: u64, sha: &Sha, base: &str) -> Result<(), String> {
    if u(pr, &["number"]) != Some(number) {
        return Err("PR number mismatch".into());
    }
    if s(pr, &["state"]) != Some("open") {
        return Err(format!("PR #{number} is not open"));
    }
    if pr.get("draft").and_then(Value::as_bool) != Some(false) {
        return Err(format!("PR #{number} is a draft (or draft flag missing)"));
    }
    if s(pr, &["base", "ref"]) != Some(base) {
        return Err(format!("PR #{number} does not target {base}"));
    }
    if s(pr, &["head", "sha"]) != Some(sha.as_str()) {
        return Err(format!(
            "PR #{number} head moved (now {:?})",
            s(pr, &["head", "sha"]).map(|x| truncate(x, 40))
        ));
    }
    Ok(())
}

/// Paths a PR may not touch through the automatic gate (the gate's own code
/// and config). One pattern per line: `dir/` = prefix, otherwise exact path.
pub fn parse_protected(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

pub fn protected_hits(changed: &[&str], protected: &[String]) -> Vec<String> {
    let hit = |path: &str| {
        protected.iter().any(|p| {
            if p.ends_with('/') {
                path.starts_with(p.as_str())
            } else {
                path == p
            }
        })
    };
    changed
        .iter()
        .copied()
        .filter(|path| hit(path))
        .map(str::to_string)
        .collect()
}

/// `GET /commits/{sha}/check-runs?check_name=ci-ok&app_id=..` -> is the newest
/// `ci-ok` run by `app_id` on `sha` a completed success?
pub fn check_ci_ok(check_runs: &Value, sha: &Sha, app_id: u64) -> Result<(), String> {
    let runs = check_runs
        .get("check_runs")
        .and_then(Value::as_array)
        .ok_or("no check_runs array")?;
    let mut ours: Vec<&Value> = runs
        .iter()
        .filter(|r| s(r, &["name"]) == Some("ci-ok") && u(r, &["app", "id"]) == Some(app_id))
        .collect();
    ours.sort_by_key(|r| u(r, &["id"]).unwrap_or(0));
    let newest = ours
        .last()
        .ok_or("no ci-ok check run from the SAILER app")?;
    if s(newest, &["head_sha"]) != Some(sha.as_str()) {
        return Err("ci-ok check run is not on the current head sha".into());
    }
    if s(newest, &["status"]) != Some("completed") || s(newest, &["conclusion"]) != Some("success")
    {
        return Err(format!(
            "newest ci-ok is {}/{}",
            s(newest, &["status"]).unwrap_or("?"),
            s(newest, &["conclusion"]).unwrap_or("?")
        ));
    }
    Ok(())
}

/// A run's `path` is the workflow file, sometimes suffixed with `@<ref>`.
pub fn is_evidence_path(p: &str) -> bool {
    p == EVIDENCE_PATH
        || p.strip_prefix(EVIDENCE_PATH)
            .is_some_and(|rest| rest.starts_with('@'))
}

pub const EVIDENCE_PATH: &str = ".github/workflows/evidence.yml";

/// When the current head was pushed: the earliest `created_at` of the
/// `pull_request` runs of `.github/workflows/evidence.yml` for `sha`
/// (`GET /actions/runs?head_sha=..&event=pull_request`). Server timestamps;
/// commit dates are not used because authors can forge them.
pub fn pushed_at(runs: &Value, sha: &Sha) -> Result<i64, String> {
    let list = runs
        .get("workflow_runs")
        .and_then(Value::as_array)
        .ok_or("no workflow_runs array")?;
    let mut best: Option<i64> = None;
    for r in list {
        if s(r, &["head_sha"]) == Some(sha.as_str())
            && s(r, &["event"]) == Some("pull_request")
            && s(r, &["path"]).is_some_and(is_evidence_path)
        {
            let t = parse_utc(s(r, &["created_at"]).ok_or("run without created_at")?)?;
            best = Some(best.map_or(t, |b| b.min(t)));
        }
    }
    best.ok_or_else(|| format!("no evidence run found for {sha}"))
}

/// Is there a comment from `bot` reading exactly `merge-request: <sha>`,
/// created after `pushed_at` and never edited? `comments` is the list from
/// `GET /issues/{n}/comments`.
pub fn check_merge_request(
    comments: &[Value],
    bot: &str,
    sha: &Sha,
    pushed_at: i64,
) -> Result<(), String> {
    if bot.is_empty() {
        return Err("MCP bot login is not configured".into());
    }
    let want = format!("merge-request: {sha}");
    let mut reasons = Vec::new();
    for c in comments {
        if s(c, &["user", "login"]) != Some(bot)
            || s(c, &["body"]).map(str::trim) != Some(want.as_str())
        {
            continue;
        }
        let created = s(c, &["created_at"])
            .ok_or("comment without created_at")
            .and_then(|t| parse_utc(t).map_err(|_| "bad created_at"));
        let updated = s(c, &["updated_at"])
            .ok_or("comment without updated_at")
            .and_then(|t| parse_utc(t).map_err(|_| "bad updated_at"));
        match (created, updated) {
            (Ok(cr), Ok(up)) if cr > pushed_at && up == cr => return Ok(()),
            (Ok(cr), Ok(_)) if cr <= pushed_at => {
                reasons.push("merge-request predates the latest push")
            }
            (Ok(_), Ok(_)) => reasons.push("merge-request comment was edited"),
            (Err(e), _) | (_, Err(e)) => reasons.push(e),
        }
    }
    if reasons.is_empty() {
        Err(format!("no `{want}` comment from {bot}"))
    } else {
        Err(reasons.join("; "))
    }
}

/// DEREZZ plan. Input: GraphQL `repository.refs` for `refs/heads/wip/`, with
/// each ref's `target.committedDate` and `associatedPullRequests` (state,
/// closedAt). Returns (branches to delete, remaining stale branches).
/// Delete: every associated PR is closed/merged, the newest closed more than
/// `max_age` seconds ago. Stale: any remaining branch whose head commit is
/// older than `max_age` and that has no open PR.
pub fn derezz_plan(
    graphql: &Value,
    now: i64,
    max_age: i64,
) -> Result<(Vec<String>, Vec<String>), String> {
    let refs = graphql
        .pointer("/data/repository/refs")
        .ok_or("no data.repository.refs")?;
    if refs
        .pointer("/pageInfo/hasNextPage")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err("more than one page of wip/ branches; too many branches".into());
    }
    let nodes = refs
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or("no refs.nodes")?;
    let mut delete = Vec::new();
    let mut stale = Vec::new();
    for n in nodes {
        let name = s(n, &["name"]).ok_or("ref without name")?;
        if !valid_branch_suffix(name) {
            return Err(format!("unexpected branch name {:?}", truncate(name, 80)));
        }
        let branch = format!("wip/{name}");
        let prs = n
            .pointer("/associatedPullRequests/nodes")
            .and_then(Value::as_array)
            .ok_or("ref without associatedPullRequests")?;
        let any_open = prs.iter().any(|p| s(p, &["state"]) == Some("OPEN"));
        let mut newest_close: Option<i64> = None;
        for p in prs {
            if s(p, &["state"]) != Some("OPEN") {
                let t = parse_utc(s(p, &["closedAt"]).ok_or("closed PR without closedAt")?)?;
                newest_close = Some(newest_close.map_or(t, |b| b.max(t)));
            }
        }
        if !any_open && newest_close.is_some_and(|t| now - t > max_age) {
            delete.push(branch);
            continue;
        }
        let committed =
            parse_utc(s(n, &["target", "committedDate"]).ok_or("ref without committedDate")?)?;
        if !any_open && now - committed > max_age {
            stale.push(branch);
        }
    }
    Ok((delete, stale))
}

/// Branch name after `wip/`: conservative charset, no `..`, no leading `-`.
pub fn valid_branch_suffix(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('-')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const H: &str = "0123456789abcdef0123456789abcdef01234567";
    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";

    fn sha() -> Sha {
        Sha::parse(H).unwrap()
    }

    fn pr(n: u64, head: &str, repo: &str, base: &str) -> Value {
        json!({"number": n, "state": "open", "draft": false, "head": {"sha": head, "repo": {"full_name": repo}}, "base": {"ref": base}})
    }

    #[test]
    fn resolve_pr_exactly_one() {
        let pulls = vec![
            pr(1, OTHER, "f/software", "main"),
            pr(2, H, "f/software", "main"),
        ];
        assert_eq!(
            resolve_pr(&pulls, &sha(), Some("f/software"), "main"),
            Ok(2)
        );
        assert_eq!(resolve_pr(&pulls, &sha(), None, "main"), Ok(2));
    }

    #[test]
    fn resolve_pr_rejects_none_many_wrong_repo_wrong_base() {
        assert!(resolve_pr(&[], &sha(), Some("f/software"), "main").is_err());
        let two = vec![
            pr(1, H, "f/software", "main"),
            pr(2, H, "f/software", "main"),
        ];
        assert!(resolve_pr(&two, &sha(), Some("f/software"), "main").is_err());
        assert!(
            resolve_pr(
                &[pr(1, H, "evil/software", "main")],
                &sha(),
                Some("f/software"),
                "main"
            )
            .is_err()
        );
        assert!(
            resolve_pr(
                &[pr(1, H, "f/software", "dev")],
                &sha(),
                Some("f/software"),
                "main"
            )
            .is_err()
        );
    }

    #[test]
    fn pr_state_checks() {
        let p = pr(7, H, "f/s", "main");
        assert!(check_pr_state(&p, 7, &sha(), "main").is_ok());
        assert!(check_pr_state(&p, 8, &sha(), "main").is_err());
        assert!(check_pr_state(&pr(7, OTHER, "f/s", "main"), 7, &sha(), "main").is_err());
        let mut d = p.clone();
        d["draft"] = json!(true);
        assert!(check_pr_state(&d, 7, &sha(), "main").is_err());
        let mut c = p.clone();
        c["state"] = json!("closed");
        assert!(check_pr_state(&c, 7, &sha(), "main").is_err());
    }

    #[test]
    fn protected_paths() {
        let prot = parse_protected("# gate\n.github/\ncrates/xtask/\nrust-toolchain.toml\n\n");
        assert_eq!(prot.len(), 3);
        let hits = protected_hits(
            &[
                "src/a.rs",
                ".github/workflows/x.yml",
                "rust-toolchain.toml",
                "crates/xtask2/x",
            ],
            &prot,
        );
        assert_eq!(hits, vec![".github/workflows/x.yml", "rust-toolchain.toml"]);
    }

    fn cr(id: u64, app: u64, head: &str, status: &str, concl: Option<&str>) -> Value {
        json!({"id": id, "name": "ci-ok", "app": {"id": app}, "head_sha": head, "status": status, "conclusion": concl})
    }

    #[test]
    fn ci_ok_newest_success_from_app() {
        let v = json!({"check_runs": [cr(1, 9, H, "completed", Some("failure")), cr(2, 9, H, "completed", Some("success"))]});
        assert!(check_ci_ok(&v, &sha(), 9).is_ok());
    }

    #[test]
    fn ci_ok_rejects_other_app_old_sha_failure_pending() {
        let other_app = json!({"check_runs": [cr(5, 1, H, "completed", Some("success"))]});
        assert!(check_ci_ok(&other_app, &sha(), 9).is_err());
        let newest_failed = json!({"check_runs": [cr(2, 9, H, "completed", Some("success")), cr(3, 9, H, "completed", Some("failure"))]});
        assert!(check_ci_ok(&newest_failed, &sha(), 9).is_err());
        let wrong_sha = json!({"check_runs": [cr(2, 9, OTHER, "completed", Some("success"))]});
        assert!(check_ci_ok(&wrong_sha, &sha(), 9).is_err());
        let pending = json!({"check_runs": [cr(2, 9, H, "in_progress", None)]});
        assert!(check_ci_ok(&pending, &sha(), 9).is_err());
        assert!(check_ci_ok(&json!({}), &sha(), 9).is_err());
    }

    fn run(head: &str, event: &str, path: &str, created: &str) -> Value {
        json!({"head_sha": head, "event": event, "path": path, "created_at": created})
    }

    #[test]
    fn evidence_path_forms() {
        assert!(is_evidence_path(".github/workflows/evidence.yml"));
        assert!(is_evidence_path(
            ".github/workflows/evidence.yml@refs/pull/3/merge"
        ));
        assert!(!is_evidence_path(".github/workflows/evidence.yml.bak"));
        assert!(!is_evidence_path(".github/workflows/evidence.yaml"));
        assert!(!is_evidence_path("x/.github/workflows/evidence.yml"));
    }

    #[test]
    fn pushed_at_takes_earliest_matching_run() {
        let p = ".github/workflows/evidence.yml";
        let v = json!({"workflow_runs": [
            run(H, "pull_request", &format!("{p}@refs/pull/1/merge"), "2026-12-01T10:05:00Z"),
            run(H, "pull_request", p, "2026-12-01T10:00:00Z"),
            run(H, "push", p, "2026-11-01T10:00:00Z"),
            run(H, "pull_request", ".github/workflows/other.yml", "2026-11-01T10:00:00Z"),
            run(OTHER, "pull_request", p, "2026-11-01T10:00:00Z"),
        ]});
        assert_eq!(pushed_at(&v, &sha()), parse_utc("2026-12-01T10:00:00Z"));
        assert!(pushed_at(&json!({"workflow_runs": []}), &sha()).is_err());
    }

    fn comment(login: &str, body: &str, created: &str, updated: &str) -> Value {
        json!({"user": {"login": login}, "body": body, "created_at": created, "updated_at": updated})
    }

    #[test]
    fn merge_request_accepts_exact_fresh_comment() {
        let push = parse_utc("2026-12-01T10:00:00Z").unwrap();
        let body = format!("merge-request: {H}\n");
        let c = vec![comment(
            "mcp-bot",
            &body,
            "2026-12-01T10:01:00Z",
            "2026-12-01T10:01:00Z",
        )];
        assert!(check_merge_request(&c, "mcp-bot", &sha(), push).is_ok());
    }

    #[test]
    fn merge_request_rejects_bad_cases() {
        let push = parse_utc("2026-12-01T10:00:00Z").unwrap();
        let t = "2026-12-01T10:01:00Z";
        let ok_body = format!("merge-request: {H}");
        let cases = vec![
            comment("someone", &ok_body, t, t),
            comment("mcp-bot", &format!("merge-request: {OTHER}"), t, t),
            comment("mcp-bot", "merge-request: 0123456", t, t),
            comment("mcp-bot", &format!("please merge-request: {H}"), t, t),
            comment("mcp-bot", &format!("merge-request: {H} now"), t, t),
            comment(
                "mcp-bot",
                &ok_body,
                "2026-12-01T09:59:00Z",
                "2026-12-01T09:59:00Z",
            ),
            comment(
                "mcp-bot",
                &ok_body,
                "2026-12-01T10:00:00Z",
                "2026-12-01T10:00:00Z",
            ),
            comment("mcp-bot", &ok_body, t, "2026-12-01T10:02:00Z"),
            comment("mcp-bot", &ok_body, "garbage", t),
        ];
        for c in cases {
            assert!(
                check_merge_request(std::slice::from_ref(&c), "mcp-bot", &sha(), push).is_err(),
                "{c}"
            );
        }
        let c = vec![comment("", &ok_body, t, t)];
        assert!(check_merge_request(&c, "", &sha(), push).is_err());
    }

    fn node(name: &str, committed: &str, prs: Value) -> Value {
        json!({"name": name, "target": {"committedDate": committed}, "associatedPullRequests": {"nodes": prs}})
    }

    fn refs(nodes: Vec<Value>, next: bool) -> Value {
        json!({"data": {"repository": {"refs": {"pageInfo": {"hasNextPage": next}, "nodes": nodes}}}})
    }

    #[test]
    fn derezz_deletes_old_closed_and_counts_stale() {
        let now = parse_utc("2026-12-10T00:00:00Z").unwrap();
        let three_days = 3 * 86_400;
        let g = refs(
            vec![
                node(
                    "old-merged",
                    "2026-11-01T00:00:00Z",
                    json!([{"state": "MERGED", "closedAt": "2026-12-01T00:00:00Z"}]),
                ),
                node(
                    "recent-closed",
                    "2026-11-01T00:00:00Z",
                    json!([{"state": "CLOSED", "closedAt": "2026-12-09T00:00:00Z"}]),
                ),
                node(
                    "open-pr",
                    "2026-11-01T00:00:00Z",
                    json!([{"state": "OPEN", "closedAt": null}]),
                ),
                node("no-pr-old", "2026-11-01T00:00:00Z", json!([])),
                node("no-pr-new", "2026-12-09T12:00:00Z", json!([])),
                node(
                    "reopened",
                    "2026-11-01T00:00:00Z",
                    json!([{"state": "CLOSED", "closedAt": "2026-11-02T00:00:00Z"}, {"state": "OPEN", "closedAt": null}]),
                ),
            ],
            false,
        );
        let (del, stale) = derezz_plan(&g, now, three_days).unwrap();
        assert_eq!(del, vec!["wip/old-merged"]);
        assert_eq!(stale, vec!["wip/recent-closed", "wip/no-pr-old"]);
    }

    #[test]
    fn derezz_fails_closed() {
        let now = parse_utc("2026-12-10T00:00:00Z").unwrap();
        assert!(derezz_plan(&refs(vec![], true), now, 1).is_err());
        assert!(derezz_plan(&json!({}), now, 1).is_err());
        let bad_name = refs(
            vec![node("../main", "2026-11-01T00:00:00Z", json!([]))],
            false,
        );
        assert!(derezz_plan(&bad_name, now, 1).is_err());
    }

    #[test]
    fn branch_suffix_validation() {
        assert!(valid_branch_suffix("gate"));
        assert!(valid_branch_suffix("a/b-c_d.e"));
        for bad in ["", "-x", "a..b", "a b", "a;b", "a$b"] {
            assert!(!valid_branch_suffix(bad), "{bad}");
        }
    }
}
