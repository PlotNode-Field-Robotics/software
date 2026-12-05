//! `xtask guard-check`: the FLYNN KEY path through the judge.
//!
//! A PR that touches gate-protected paths is blocked unless the PR carries a
//! valid guard card: a comment, by the MCP bot (numeric `vars.MCP_BOT_ID`) or
//! by the repository owner (`author_association` OWNER), never edited, whose
//! body is exactly a fenced canonical manifest plus a fenced SSHSIG
//! (`crates/flynn/src/comment.rs`). Valid means:
//! - the signature verifies against `locks/allowed_signers` as on main
//!   (namespace `grid-guard`, UP set; UV not required) and was made by the
//!   pinned FLYNN KEY (`vars.FLYNN_KEY_FP`, which a PR cannot change; unset =
//!   fail closed);
//! - base, head, policy, approval type, weakening and every per-file sha256
//!   equal what `flynn::manifest::compute` derives from git for this PR
//!   (base = the judge's merge base with main, head = the judged sha);
//! - main's `locks/protected-paths.txt` is the card's policy version;
//! - not expired, not created in the future;
//! - the nonce appears in no trusted comment on any other issue or PR
//!   (stage-0 replay check over the repo's comments since the card was made;
//!   a card lives at most 7 days, so that window covers every earlier use).
//!
//! Both card formats are accepted until the migration card
//! (`crates/flynn/MIGRATION.md`): `flynn-guard/1` (above) and the
//! `grid-approval/1` envelope (`flynn::approval`, D-067), which is checked by
//! the one verifier `flynn::approval::verify` against the `grid-approval`
//! keys of the same `allowed_signers`, with the same binding to git and the
//! same nonce scan. Either way the outcome carries the D-045 code phrase,
//! which `guard-check` prints into the run summary.
//!
//! Paths that differ from a protected path only by letter case, and
//! non-ASCII paths, are refused outright: no card can approve them. So is
//! a path whose first component is the product root (`flynn::protected::
//! PRODUCT_ROOT`, D-147) in another letter case, under its own rule id
//! `product-root-case`: on a case-folding file system it would land in the
//! product workspace, where code needs no card.
//!
//! The block is lifted for exactly that head sha. A new commit changes the
//! head, so the card no longer matches (void). `weakening` is reported for
//! information only (it delays nothing). SAILER additionally requires an
//! approval in the `guard-approve` environment (a second device) and
//! re-verifies the card inside that job.

use crate::util::{Sha, parse_utc, truncate};
use flynn::git::Git;
use flynn::manifest::Approval;
use flynn::signers::AllowedSigners;
use flynn::{MAX_SKEW, approval, comment, manifest, protected};
use serde::Serialize;
use serde_json::Value;

pub struct Input<'a> {
    pub git: &'a Git,
    /// The judge's scan base (merge base of main and the head).
    pub base: &'a Sha,
    pub head: &'a Sha,
    /// The protected-path list in force (main's).
    pub protected_text: &'a str,
    /// Changed paths, as written by `prepare-scan`.
    pub changed: &'a [&'a str],
    pub pr: u64,
    /// `GET /issues/{pr}/comments`.
    pub comments: &'a [Value],
    /// `GET /issues/comments?since=...` (every issue and PR in the repo).
    pub repo_comments: &'a [Value],
    pub repo_comments_since: i64,
    pub bot_id: u64,
    pub allowed: &'a AllowedSigners,
    /// `vars.FLYNN_KEY_FP`.
    pub pinned_fp: &'a str,
    pub now: i64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Outcome {
    pub guarded: bool,
    pub comment_id: u64,
    pub approval: String,
    pub weakening: bool,
    pub signer: String,
    pub protected_paths: usize,
    /// The head the card was checked for (empty when unguarded).
    pub head: String,
    /// `flynn-guard/1` or `grid-approval/1` ("" if not guarded).
    pub format: String,
    /// D-045 code phrase of the accepted card ("" if not guarded).
    pub code_phrase: String,
}

impl Outcome {
    fn unguarded() -> Outcome {
        Outcome {
            guarded: false,
            comment_id: 0,
            approval: String::new(),
            weakening: false,
            signer: String::new(),
            protected_paths: 0,
            head: String::new(),
            format: String::new(),
            code_phrase: String::new(),
        }
    }
}

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |cur, p| cur.get(*p))?.as_str()
}

fn u(v: &Value, path: &[&str]) -> Option<u64> {
    path.iter().try_fold(v, |cur, p| cur.get(*p))?.as_u64()
}

/// Comments that may carry a card: the MCP bot (by numeric id) or the
/// repository owner, both real user accounts.
pub fn trusted_author(c: &Value, bot_id: u64) -> bool {
    s(c, &["user", "type"]) == Some("User")
        && ((bot_id != 0 && u(c, &["user", "id"]) == Some(bot_id))
            || s(c, &["author_association"]) == Some("OWNER"))
}

/// Tree entries no card can approve, anywhere in the PR tree: symlinks
/// (a link can stand in for a protected directory, e.g. `.cargo ->
/// elsewhere/`, or point outside the checkout), gitlinks (submodules) and
/// `.gitmodules` files (code fetched from elsewhere at checkout).
pub fn tree_refusals(entries: &[flynn::git::Entry]) -> Vec<String> {
    let mut out = vec![];
    for e in entries {
        let name = e.path.rsplit('/').next().unwrap_or(&e.path);
        let shown = truncate(&e.path, 200);
        if e.mode == "120000" {
            out.push(format!("{shown}: symlink (refused anywhere)"));
        } else if e.mode == "160000" {
            out.push(format!("{shown}: gitlink/submodule (refused anywhere)"));
        } else if name.eq_ignore_ascii_case(".gitmodules") {
            out.push(format!(
                "{shown}: .gitmodules (gitlinks/submodules are refused anywhere)"
            ));
        }
    }
    out
}

/// D-087: a PR carrying a valid FLYNN card for its exact head may pass when
/// the nightly RINZLER run is red or stale (`fresh` is rinzler-fresh's own
/// verdict); an unsigned PR stays blocked. `guard` is guard-check's
/// `--out` JSON from the same job. Returns the line to print.
pub fn rinzler_fresh_or_carded(
    fresh: Result<String, String>,
    guard: Option<&Value>,
    head: &str,
) -> Result<String, String> {
    fresh_or_carded(&RINZLER_NIGHT, fresh, guard, head)
}

/// D-171 #2: the RINZLER night is warn-only at first. rinzler-fresh's verdict
/// (after the card rule) never blocks: a block becomes a warning line and a
/// pass; a pass is printed as it is.
pub fn night_warn_only(verdict: Result<String, String>) -> String {
    match verdict {
        Ok(line) => line,
        Err(e) => format!(
            "::warning title=xtask rinzler-fresh::D-171: warn-only, not blocking: {}\nrinzler-fresh: warn-only (D-171), not blocking",
            e.replace(['\n', '\r'], " ")
        ),
    }
}

/// A nightly run on main whose red or stale marker blocks every PR unless
/// a valid FLYNN card covers exactly the PR head.
pub struct Night {
    /// The xtask command (the warning's title and the line's prefix).
    pub check: &'static str,
    /// What is red or stale, as the warning names it.
    pub what: &'static str,
    /// The decisions that allow a card to pass it.
    pub decision: &'static str,
}

pub const RINZLER_NIGHT: Night = Night {
    check: "rinzler-fresh",
    what: "the nightly RINZLER run",
    decision: "D-087",
};

/// D-115: the nightly mutants run blocks like RINZLER's (D-087 pattern).
pub const MUTANTS_NIGHT: Night = Night {
    check: "mutants-fresh",
    what: "the nightly mutants run",
    decision: "D-115, D-087",
};

/// The D-087 rule for any [`Night`]: `fresh` is the nightly check's own
/// verdict; a red or stale one passes only with a valid FLYNN card for
/// exactly `head` (guard-check's `--out` JSON, same job), with a warning.
pub fn fresh_or_carded(
    night: &Night,
    fresh: Result<String, String>,
    guard: Option<&Value>,
    head: &str,
) -> Result<String, String> {
    let e = match fresh {
        Ok(ok) => return Ok(format!("{}: {ok}", night.check)),
        Err(e) => e,
    };
    let carded = guard.is_some_and(|g| {
        g.get("guarded").and_then(Value::as_bool) == Some(true)
            && g.get("comment_id")
                .and_then(Value::as_u64)
                .is_some_and(|c| c > 0)
            && !head.is_empty()
            && g.get("head").and_then(Value::as_str) == Some(head)
    });
    if !carded {
        return Err(e);
    }
    let id = guard
        .and_then(|g| g.get("comment_id"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Ok(format!(
        "::warning title=xtask {}::{}: {} is red or stale ({}); passed only because this PR carries a valid FLYNN KEY card (comment {id}) for head {head}\n{}: allowed by the FLYNN card ({}), not fresh",
        night.check,
        night.decision,
        night.what,
        truncate(&e, 300),
        night.check,
        night.decision
    ))
}

/// Rule id of the "protected change without a valid card" refusal.
pub const NO_GUARD_CARD: &str = "no-guard-card";

/// The error lines for paths no card can approve: the heading, then at most
/// 20 paths. A refusal with a rule id of its own (`product-root-case`,
/// D-147) comes first and flush left, so that its annotation carries that
/// id (`main.rs` reads the id from the start of a line); tree refusals and
/// the older path refusals follow, indented.
fn refusal_errors(tree: Vec<String>, paths: Vec<(protected::Class, String)>) -> Vec<String> {
    let (ruled, plain): (Vec<_>, Vec<_>) = paths
        .into_iter()
        .partition(|(class, _)| *class == protected::Class::ProductRootCase);
    let ruled = ruled.into_iter().map(|(_, reason)| reason);
    let plain = tree
        .into_iter()
        .chain(plain.into_iter().map(|(_, reason)| reason))
        .map(|r| format!("  {r}"));
    let mut errs = vec!["PR adds paths that no guard card can approve:".to_string()];
    errs.extend(ruled.chain(plain).take(20));
    errs
}

pub fn check(i: &Input) -> Result<Outcome, Vec<String>> {
    let prot = protected::parse(i.protected_text);
    if prot.is_empty() {
        return Err(vec!["protected-paths list is empty".into()]);
    }
    let tree_refused = match i.git.tree_entries(i.head.as_str()) {
        Ok(entries) => tree_refusals(&entries),
        // flynn's tree listing refuses non-blob entries (a gitlink).
        Err(e) => vec![format!(
            "cannot list the PR tree as plain files (gitlink/submodule?): {}",
            truncate(&e, 200)
        )],
    };
    let path_refused = protected::refusals(i.changed, &prot);
    if !tree_refused.is_empty() || !path_refused.is_empty() {
        return Err(refusal_errors(tree_refused, path_refused));
    }
    let mut hits = protected::hits(i.changed, &prot);
    // D-061/D-101: new or changed build scripts, manifest `build` keys and
    // proc-macro crates (with what they reach), anywhere. D-147: under the
    // product root only a custom test harness and a build script that names
    // a link argument (D-153) count; see `flynn::buildscript`.
    match flynn::buildscript::hits(i.git, i.base.as_str(), i.head.as_str(), i.changed) {
        Ok(extra) => {
            let seen: std::collections::BTreeSet<String> = hits.iter().cloned().collect();
            hits.extend(extra.into_iter().filter(|p| !seen.contains(p)));
        }
        Err(e) => {
            return Err(vec![format!(
                "cannot check build scripts and proc macros (D-061, D-101): {}",
                truncate(&e, 200)
            )]);
        }
    }
    if hits.is_empty() {
        return Ok(Outcome::unguarded());
    }
    // Stable rule id (review-2 J-12.b): RINZLER entries match `no-guard-card`.
    let mut errs = vec![format!(
        "{NO_GUARD_CARD}: PR changes {} gate-protected path(s) and has no valid FLYNN KEY guard card for head {}:",
        hits.len(),
        i.head
    )];
    errs.extend(
        hits.iter()
            .take(20)
            .map(|h| format!("  {}", truncate(h, 200))),
    );

    let computed = match manifest::compute(i.git, i.base.as_str(), i.head.as_str()) {
        Ok(c) => c,
        Err(e) => {
            errs.push(format!("cannot compute the guard manifest: {e}"));
            return Err(errs);
        }
    };
    let mut paths: Vec<&str> = computed.files.iter().map(|f| f.path.as_str()).collect();
    let mut hit_paths: Vec<&str> = hits.iter().map(String::as_str).collect();
    paths.sort_unstable();
    hit_paths.sort_unstable();
    if paths != hit_paths {
        errs.push("internal: protected paths from git and from changed.txt differ".into());
        return Err(errs);
    }
    if computed.policy != flynn::util::sha256_tag(i.protected_text.as_bytes()) {
        errs.push("main's locks/protected-paths.txt differs from the one at the PR's merge base; update the branch".into());
        return Err(errs);
    }

    let mut best: Option<Outcome> = None;
    let mut reasons: Vec<String> = Vec::new();
    let pr_suffix = format!("/issues/{}", i.pr);
    let reused = |nonce: &str| {
        i.repo_comments.iter().any(|rc| {
            trusted_author(rc, i.bot_id)
                && !s(rc, &["issue_url"]).is_some_and(|url| url.ends_with(&pr_suffix))
                && s(rc, &["body"]).is_some_and(|b| comment::mentions(b, nonce))
        })
    };
    for c in i.comments {
        let body = s(c, &["body"]).unwrap_or("");
        let envelope = approval::card::looks_like_card(body);
        if !envelope && !comment::looks_like_card(body) {
            continue;
        }
        let id = u(c, &["id"]).unwrap_or(0);
        let tag = format!("comment {id}");
        if !trusted_author(c, i.bot_id) {
            reasons.push(format!(
                "{tag}: not from the MCP bot or the repository owner"
            ));
            continue;
        }
        let created = s(c, &["created_at"]).map(parse_utc);
        let updated = s(c, &["updated_at"]).map(parse_utc);
        match (created, updated) {
            (Some(Ok(cr)), Some(Ok(up))) if cr == up => {}
            (Some(Ok(_)), Some(Ok(_))) => {
                reasons.push(format!("{tag}: edited after posting"));
                continue;
            }
            _ => {
                reasons.push(format!("{tag}: missing or bad timestamps"));
                continue;
            }
        };
        let checked = if envelope {
            // The envelope's nonce is checked inside the verifier.
            approval::card::check_envelope_card(
                body,
                i.allowed,
                i.pinned_fp,
                &computed,
                i.now,
                &reused,
            )
        } else {
            approval::card::check_legacy_card(body, i.allowed, i.pinned_fp, &computed, i.now)
        };
        let m = match checked {
            Ok(m) => m,
            Err(es) => {
                reasons.extend(es.into_iter().map(|e| format!("{tag}: {e}")));
                continue;
            }
        };
        if i.repo_comments_since > m.created_unix - MAX_SKEW {
            reasons.push(format!(
                "{tag}: repo comment listing starts after the card was made; cannot check the nonce"
            ));
            continue;
        }
        if !envelope && reused(&m.nonce) {
            reasons.push(format!("{tag}: nonce already used on another issue or PR"));
            continue;
        }
        let cand = Outcome {
            guarded: true,
            comment_id: id,
            approval: match m.approval {
                Approval::Guard => "guard".into(),
                Approval::Miracle => "miracle".into(),
            },
            weakening: m.weakening,
            signer: m.signer,
            protected_paths: m.files,
            format: m.format.into(),
            code_phrase: m.code_phrase,
            head: i.head.to_string(),
        };
        if best.is_none() {
            best = Some(cand);
        }
    }
    match best {
        Some(o) => Ok(o),
        None => {
            if reasons.is_empty() {
                errs.push("no guard card comment on this PR (see docs/gate.md, FLYNN KEY)".into());
            }
            errs.extend(reasons.into_iter().take(30).map(|r| truncate(&r, 300)));
            Err(errs)
        }
    }
}

/// Parse a numeric GitHub user id (no sign, no leading zero). Empty or
/// non-numeric input fails closed.
fn parse_id(what: &str, v: &str) -> Result<u64, String> {
    let ok = !v.is_empty() && !v.starts_with('0') && v.bytes().all(|b| b.is_ascii_digit());
    match v.parse::<u64>() {
        Ok(n) if ok => Ok(n),
        _ => Err(format!(
            "{what} is empty or not a numeric id; failing closed"
        )),
    }
}

/// A: the second device. The SAILER run's `guard-approve` job must have been
/// approved in that environment by the pinned approver.
/// `env` = `GET /repos/{r}/environments/{name}`; `approvals` =
/// `GET /repos/{r}/actions/runs/{id}/approvals`. Fails closed if:
/// - `approver_id` (`vars.GUARD_APPROVER_ID`, admin-only) or `bot_id`
///   (`vars.MCP_BOT_ID`) is empty or non-numeric, or they are equal;
/// - admins may bypass the environment;
/// - the required-reviewer list is not exactly one reviewer, of type User,
///   with id `approver_id`;
/// - no approval by that user exists for the current `run_attempt` (attempt 1
///   has no earlier approvals; for a re-run, only approvals that carry a
///   matching `run_attempt` count, so a stale approval never carries over).
///
/// Returns the approving user id.
pub fn check_env_approval(
    env: &Value,
    approvals: &[Value],
    name: &str,
    approver_id: &str,
    bot_id: &str,
    run_attempt: u64,
) -> Result<u64, String> {
    let approver = parse_id("vars.GUARD_APPROVER_ID", approver_id)?;
    let bot = parse_id("vars.MCP_BOT_ID", bot_id)?;
    if approver == bot {
        return Err("vars.GUARD_APPROVER_ID equals vars.MCP_BOT_ID; failing closed".into());
    }
    if run_attempt == 0 {
        return Err("run_attempt must be a positive number".into());
    }
    if s(env, &["name"]) != Some(name) {
        return Err(format!("environment {name} not found"));
    }
    if env.get("can_admins_bypass").and_then(Value::as_bool) != Some(false) {
        return Err(format!(
            "environment {name} lets admins bypass its reviewers; turn that off"
        ));
    }
    let mut reviewers: Vec<(Option<&str>, Option<u64>)> = Vec::new();
    for r in env
        .get("protection_rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if s(r, &["type"]) != Some("required_reviewers") {
            continue;
        }
        for rv in r
            .get("reviewers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            reviewers.push((s(rv, &["type"]), u(rv, &["reviewer", "id"])));
        }
    }
    if reviewers != [(Some("User"), Some(approver))] {
        return Err(format!(
            "environment {name} required reviewers must be exactly one User with id GUARD_APPROVER_ID ({} found); failing closed",
            reviewers.len()
        ));
    }
    for a in approvals {
        let env_ok = a
            .get("environments")
            .and_then(Value::as_array)
            .is_some_and(|es| es.iter().any(|e| s(e, &["name"]) == Some(name)));
        let attempt_ok = match a.get("run_attempt") {
            Some(v) => v.as_u64() == Some(run_attempt),
            None => run_attempt == 1,
        };
        if s(a, &["state"]) == Some("approved")
            && env_ok
            && attempt_ok
            && u(a, &["user", "id"]) == Some(approver)
        {
            return Ok(approver);
        }
    }
    Err(format!(
        "no approval of environment {name} by the pinned approver for run attempt {run_attempt}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn night_warn_only_turns_a_block_into_a_warning() {
        assert_eq!(
            night_warn_only(Ok("rinzler-fresh: green".into())),
            "rinzler-fresh: green"
        );
        assert_eq!(
            night_warn_only(Err("rinzler-stale: red\nmore".into())),
            "::warning title=xtask rinzler-fresh::D-171: warn-only, not blocking: rinzler-stale: red more\nrinzler-fresh: warn-only (D-171), not blocking"
        );
        assert_eq!(
            night_warn_only(Err("a\rb".into())),
            "::warning title=xtask rinzler-fresh::D-171: warn-only, not blocking: a b\nrinzler-fresh: warn-only (D-171), not blocking"
        );
    }
    use flynn::manifest::Manifest;
    use flynn_testkit::{TestKey, git, tempdir};
    use serde_json::json;
    use std::path::Path;

    const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
    const BOT: u64 = 4242;

    struct Repo {
        dir: std::path::PathBuf,
        base: String,
        head: String,
    }

    fn write(dir: &Path, p: &str, s: &str) {
        let f = dir.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, s).unwrap();
    }

    /// base: protected list + a workflow + a lock; head: append-only lock
    /// addition (not weakening) or also a workflow edit (weakening).
    fn repo(weaken: bool) -> Repo {
        let dir = tempdir("guard");
        git(&dir, &["init", "-q"]);
        write(
            &dir,
            "locks/protected-paths.txt",
            "# list\n.github/\nlocks/\n",
        );
        write(&dir, ".github/workflows/a.yml", "name: a\non: push\n");
        write(&dir, "locks/actions.lock", "x/y@1 v1\n");
        write(&dir, "src/lib.rs", "// code\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "base"]);
        let base = git(&dir, &["rev-parse", "HEAD"]);
        write(&dir, "locks/actions.lock", "x/y@1 v1\nz/w@1 v1\n");
        if weaken {
            write(
                &dir,
                ".github/workflows/a.yml",
                "name: a\non: push\n# more\n",
            );
        }
        write(&dir, "src/lib.rs", "// code 2\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "head"]);
        let head = git(&dir, &["rev-parse", "HEAD"]);
        Repo { dir, base, head }
    }

    fn card(r: &Repo, k: &TestKey, flags: u8, created: i64, nonce: &str) -> String {
        let g = Git::work_tree(r.dir.to_str().unwrap());
        let c = manifest::compute(&g, &r.base, &r.head).unwrap();
        let m = Manifest::new(c, created, 72 * 3600, nonce.into()).unwrap();
        let text = m.to_canonical();
        comment::render(&text, &k.sign(text.as_bytes(), "grid-guard", flags, 1))
    }

    fn cm(id: u64, user: u64, assoc: &str, body: &str, created: i64, pr: u64) -> Value {
        let t = flynn::util::format_utc(created);
        json!({"id": id, "user": {"id": user, "type": "User", "login": "x"},
               "author_association": assoc, "body": body, "created_at": t, "updated_at": t,
               "issue_url": format!("https://api.github.com/repos/o/r/issues/{pr}")})
    }

    fn signers(k: &TestKey) -> AllowedSigners {
        AllowedSigners::parse(&format!(
            "flynn namespaces=\"grid-guard,grid-miracle\" {}",
            k.pub_line("")
        ))
        .unwrap()
    }

    fn run(
        r: &Repo,
        comments: &[Value],
        repo_comments: &[Value],
        allowed: &AllowedSigners,
        now: i64,
    ) -> Result<Outcome, Vec<String>> {
        let g = Git::work_tree(r.dir.to_str().unwrap());
        let changed_raw = git(&r.dir, &["diff", "--name-only", &r.base, &r.head]);
        let changed: Vec<&str> = changed_raw.lines().collect();
        let base = Sha::parse(&r.base).unwrap();
        let head = Sha::parse(&r.head).unwrap();
        let pin = PIN.with(|p| p.borrow().clone()).unwrap_or_else(|| {
            allowed
                .signers
                .first()
                .map(|s| s.key.fingerprint())
                .unwrap_or_default()
        });
        check(&Input {
            git: &g,
            base: &base,
            head: &head,
            protected_text: "# list\n.github/\nlocks/\n",
            changed: &changed,
            pr: 7,
            comments,
            repo_comments,
            repo_comments_since: T0 - 8 * 86_400,
            bot_id: BOT,
            allowed,
            pinned_fp: &pin,
            now,
        })
    }

    const N1: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn env_approval_fails_closed() {
        let env = |bypass: bool, rules: Value| json!({"name": "guard-approve", "can_admins_bypass": bypass, "protection_rules": rules});
        let rr = json!([{"type": "required_reviewers", "reviewers": [{"type": "User", "reviewer": {"id": 11}}]}]);
        let ap = |state: &str, user: u64, envn: &str| json!({"state": state, "user": {"id": user}, "environments": [{"name": envn}]});
        let good = env(false, rr.clone());
        let chk = |e: &Value, a: &[Value], appr: &str, bot: &str, att: u64| {
            check_env_approval(e, a, "guard-approve", appr, bot, att)
        };
        let ok = [ap("approved", 11, "guard-approve")];
        assert_eq!(chk(&good, &ok, "11", "99", 1), Ok(11));
        for approvals in [
            vec![],
            vec![ap("rejected", 11, "guard-approve")],
            vec![ap("approved", 12, "guard-approve")],
            vec![ap("approved", 11, "sailer")],
        ] {
            assert!(chk(&good, &approvals, "11", "99", 1).is_err());
        }
        assert!(
            chk(&env(true, rr.clone()), &ok, "11", "99", 1)
                .unwrap_err()
                .contains("bypass")
        );
        assert!(
            chk(&env(false, json!([])), &ok, "11", "99", 1)
                .unwrap_err()
                .contains("exactly one")
        );
        let team = json!([{"type": "required_reviewers", "reviewers": [{"type": "Team", "reviewer": {"id": 11}}]}]);
        assert!(chk(&env(false, team), &ok, "11", "99", 1).is_err());
        assert!(chk(&json!({"name": "other"}), &ok, "11", "99", 1).is_err());
        assert!(
            chk(
                &json!({"name": "guard-approve", "protection_rules": rr}),
                &ok,
                "11",
                "99",
                1
            )
            .is_err()
        );
    }

    #[test]
    fn env_approval_pins_the_approver() {
        let user = |id: u64| json!({"type": "User", "reviewer": {"id": id}});
        let env = |revs: Vec<Value>| json!({"name": "guard-approve", "can_admins_bypass": false, "protection_rules": [{"type": "required_reviewers", "reviewers": revs}]});
        let ap = |user: u64| json!({"state": "approved", "user": {"id": user}, "environments": [{"name": "guard-approve"}]});
        let chk = |e: &Value, a: &[Value], appr: &str, bot: &str| {
            check_env_approval(e, a, "guard-approve", appr, bot, 1)
        };
        // two reviewers (even with the owner listed) is not pinned
        assert!(chk(&env(vec![user(11), user(12)]), &[ap(11)], "11", "99").is_err());
        // single reviewer that is not the pinned approver
        assert!(chk(&env(vec![user(12)]), &[ap(12)], "11", "99").is_err());
        // the approving user is not the pinned approver
        assert!(chk(&env(vec![user(11)]), &[ap(12)], "11", "99").is_err());
        // approver equals the MCP bot, even if listed and approving
        assert!(chk(&env(vec![user(99)]), &[ap(99)], "99", "99").is_err());
        // empty or non-numeric vars fail closed
        let e = env(vec![user(11)]);
        for bad in [
            "",
            " ",
            "abc",
            "11x",
            "-11",
            "+11",
            "011",
            "0",
            "1 1",
            "18446744073709551616",
        ] {
            assert!(chk(&e, &[ap(11)], bad, "99").is_err(), "approver {bad:?}");
            assert!(chk(&e, &[ap(11)], "11", bad).is_err(), "bot {bad:?}");
        }
        assert_eq!(chk(&e, &[ap(11)], "11", "99"), Ok(11));
    }

    #[test]
    fn env_approval_reads_the_current_attempt_only() {
        let env = json!({"name": "guard-approve", "can_admins_bypass": false, "protection_rules": [{"type": "required_reviewers", "reviewers": [{"type": "User", "reviewer": {"id": 11}}]}]});
        let ap = |attempt: Option<u64>| {
            let mut v = json!({"state": "approved", "user": {"id": 11}, "environments": [{"name": "guard-approve"}]});
            if let Some(n) = attempt {
                v["run_attempt"] = json!(n);
            }
            v
        };
        let chk =
            |a: &[Value], att: u64| check_env_approval(&env, a, "guard-approve", "11", "99", att);
        assert_eq!(chk(&[ap(None)], 1), Ok(11));
        assert_eq!(chk(&[ap(Some(2))], 2), Ok(11));
        // an approval that does not name this attempt never counts on a re-run
        assert!(chk(&[ap(None)], 2).is_err());
        assert!(chk(&[ap(Some(1))], 2).is_err());
        assert!(chk(&[ap(Some(2))], 1).is_err());
        assert!(chk(&[ap(Some(1)), ap(Some(2))], 2).is_ok());
        assert!(chk(&[ap(None)], 0).is_err());
    }

    thread_local! {
        /// Override of the pinned fingerprint (default: the first listed key).
        static PIN: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    }

    #[test]
    fn only_the_pinned_key_counts() {
        let r = repo(false);
        let k = TestKey::sk(3);
        let other = TestKey::sk(4);
        let both = AllowedSigners::parse(&format!(
            "a namespaces=\"grid-guard,grid-miracle\" {}\nb namespaces=\"grid-guard,grid-miracle\" {}\n",
            k.pub_line(""),
            other.pub_line("")
        ))
        .unwrap();
        let body = card(&r, &other, 0x21, T0, N1);
        let c = [cm(1, BOT, "NONE", &body, T0, 7)];
        let fp_k = both.signers[0].key.fingerprint();
        PIN.with(|p| *p.borrow_mut() = Some(fp_k));
        let e = run(&r, &c, &[], &both, T0 + 1).unwrap_err().join("\n");
        assert!(e.contains("pinned FLYNN KEY"), "{e}");
        PIN.with(|p| *p.borrow_mut() = Some(String::new()));
        let e = run(&r, &c, &[], &both, T0 + 1).unwrap_err().join("\n");
        assert!(e.contains("FLYNN_KEY_FP is not set"), "{e}");
        let fp_other = both.signers[1].key.fingerprint();
        PIN.with(|p| *p.borrow_mut() = Some(fp_other));
        run(&r, &c, &[], &both, T0 + 1).unwrap();
        PIN.with(|p| *p.borrow_mut() = None);
    }

    #[test]
    fn case_variant_and_non_ascii_paths_are_refused() {
        let r = repo(false);
        let k = TestKey::sk(3);
        let g = Git::work_tree(r.dir.to_str().unwrap());
        let (b, h) = (Sha::parse(&r.base).unwrap(), Sha::parse(&r.head).unwrap());
        for p in [
            "LOCKS/evil.lock",
            ".GitHub/workflows/x.yml",
            "loc\u{212a}s/x",
        ] {
            let e = check(&Input {
                git: &g,
                base: &b,
                head: &h,
                protected_text: "# list\n.github/\nlocks/\n",
                changed: &[p, "locks/actions.lock"],
                pr: 7,
                comments: &[],
                repo_comments: &[],
                repo_comments_since: 0,
                bot_id: BOT,
                allowed: &signers(&k),
                pinned_fp: "",
                now: T0,
            })
            .unwrap_err()
            .join("\n");
            assert!(e.contains("no guard card can approve"), "{p}: {e}");
        }
    }

    #[test]
    fn valid_bot_card_lifts_the_block() {
        let r = repo(false);
        let k = TestKey::sk(3);
        let body = card(&r, &k, 0x21, T0, N1);
        let o = run(
            &r,
            &[cm(1, BOT, "NONE", &body, T0 + 60, 7)],
            &[],
            &signers(&k),
            T0 + 120,
        )
        .unwrap();
        assert!(o.guarded && !o.weakening);
        assert_eq!((o.comment_id, o.protected_paths), (1, 1));
        assert_eq!(o.approval, "guard");
    }

    #[test]
    fn owner_card_accepted_other_users_not() {
        let r = repo(false);
        let k = TestKey::sk(3);
        let body = card(&r, &k, 0x01, T0, N1);
        let a = signers(&k);
        assert!(run(&r, &[cm(1, 99, "OWNER", &body, T0, 7)], &[], &a, T0 + 1).is_ok());
        let e = run(&r, &[cm(1, 99, "MEMBER", &body, T0, 7)], &[], &a, T0 + 1).unwrap_err();
        assert!(
            e.iter().any(|x| x.contains("not from the MCP bot")),
            "{e:?}"
        );
    }

    #[test]
    fn no_card_fails_closed_and_unprotected_change_passes() {
        let r = repo(false);
        let k = TestKey::sk(3);
        let e = run(&r, &[], &[], &signers(&k), T0).unwrap_err();
        assert!(e[0].contains("gate-protected") && e.iter().any(|x| x.contains("no guard card")));
        // Only an unprotected file changed: no card needed.
        let g = Git::work_tree(r.dir.to_str().unwrap());
        let (b, h) = (Sha::parse(&r.base).unwrap(), Sha::parse(&r.head).unwrap());
        let o = check(&Input {
            git: &g,
            base: &b,
            head: &h,
            protected_text: "locks/\n.github/\n",
            changed: &["src/lib.rs"],
            pr: 7,
            comments: &[],
            repo_comments: &[],
            repo_comments_since: 0,
            bot_id: BOT,
            allowed: &signers(&k),
            pinned_fp: "",
            now: T0,
        })
        .unwrap();
        assert!(!o.guarded);
    }

    /// R7 (D-087): a stale or red nightly is overridden only by a valid
    /// card for this exact head; an unsigned PR, or a card for another head,
    /// stays blocked; a fresh nightly passes either way.
    #[test]
    fn d087_a_card_for_this_head_passes_a_stale_nightly() {
        let head = "a".repeat(40);
        let stale: Result<String, String> = Err("rinzler-stale: last run 40h old".into());
        let carded = serde_json::json!({"guarded": true, "comment_id": 7, "head": head});
        let ok = rinzler_fresh_or_carded(stale.clone(), Some(&carded), &head).unwrap();
        assert!(
            ok.starts_with("::warning title=xtask rinzler-fresh::D-087"),
            "{ok}"
        );
        assert!(
            ok.contains("comment 7") && ok.contains("rinzler-stale: last run 40h old"),
            "{ok}"
        );
        // Unsigned: blocked with the original error.
        let unguarded = serde_json::json!({"guarded": false, "comment_id": 0, "head": ""});
        assert_eq!(
            rinzler_fresh_or_carded(stale.clone(), Some(&unguarded), &head).unwrap_err(),
            "rinzler-stale: last run 40h old"
        );
        assert!(rinzler_fresh_or_carded(stale.clone(), None, &head).is_err());
        // A card for another head, or without a comment id, never counts.
        let other = serde_json::json!({"guarded": true, "comment_id": 7, "head": "b".repeat(40)});
        assert!(rinzler_fresh_or_carded(stale.clone(), Some(&other), &head).is_err());
        let no_id = serde_json::json!({"guarded": true, "comment_id": 0, "head": head});
        assert!(rinzler_fresh_or_carded(stale.clone(), Some(&no_id), &head).is_err());
        assert!(rinzler_fresh_or_carded(stale, Some(&carded), "").is_err());
        // Fresh: passes, card or not.
        assert_eq!(
            rinzler_fresh_or_carded(Ok("green".into()), None, &head).unwrap(),
            "rinzler-fresh: green"
        );
    }

    /// R7 (D-115, D-087 pattern): a red or stale nightly mutants run is
    /// overridden only by a valid card for this exact head, with a warning
    /// that names the mutants night; everything else stays blocked.
    #[test]
    fn d115_a_card_for_this_head_passes_a_red_mutants_night() {
        let head = "c".repeat(40);
        let red: Result<String, String> =
            Err("mutants-stale: last nightly mutants run did not pass (2 error(s))".into());
        let carded = serde_json::json!({"guarded": true, "comment_id": 9, "head": head});
        let ok = fresh_or_carded(&MUTANTS_NIGHT, red.clone(), Some(&carded), &head).unwrap();
        assert_eq!(
            ok,
            format!(
                "::warning title=xtask mutants-fresh::D-115, D-087: the nightly mutants run is red or stale (mutants-stale: last nightly mutants run did not pass (2 error(s))); passed only because this PR carries a valid FLYNN KEY card (comment 9) for head {head}\nmutants-fresh: allowed by the FLYNN card (D-115, D-087), not fresh"
            )
        );
        let unguarded = serde_json::json!({"guarded": false, "comment_id": 9, "head": head});
        assert_eq!(
            fresh_or_carded(&MUTANTS_NIGHT, red.clone(), Some(&unguarded), &head).unwrap_err(),
            "mutants-stale: last nightly mutants run did not pass (2 error(s))"
        );
        let other = serde_json::json!({"guarded": true, "comment_id": 9, "head": "d".repeat(40)});
        assert!(fresh_or_carded(&MUTANTS_NIGHT, red.clone(), Some(&other), &head).is_err());
        assert!(fresh_or_carded(&MUTANTS_NIGHT, red, None, &head).is_err());
        assert_eq!(
            fresh_or_carded(&MUTANTS_NIGHT, Ok("green".into()), None, &head).unwrap(),
            "mutants-fresh: green"
        );
        // RINZLER's wording is unchanged by the generalisation.
        let ok = rinzler_fresh_or_carded(
            Err("x".into()),
            Some(&serde_json::json!({"guarded": true, "comment_id": 1, "head": head})),
            &head,
        )
        .unwrap();
        assert!(
            ok.starts_with("::warning title=xtask rinzler-fresh::D-087: the nightly RINZLER run is red or stale (x)"),
            "{ok}"
        );
        assert!(ok.ends_with("rinzler-fresh: allowed by the FLYNN card (D-087), not fresh"));
    }

    /// D-061: a build script the protected list does not name still needs a
    /// card, and the card covers exactly the build-script paths.
    #[test]
    fn build_script_outside_the_list_needs_a_card() {
        let r = repo(false);
        let k = TestKey::sk(3);
        // Head 2: a new crate whose manifest points `build` at `gen.rs`.
        write(
            &r.dir,
            "crates/c/Cargo.toml",
            "[package]\nname = \"c\"\nbuild = \"gen.rs\"\n",
        );
        write(&r.dir, "crates/c/gen.rs", "fn main() {}\n");
        git(&r.dir, &["add", "-A"]);
        git(&r.dir, &["commit", "-q", "-m", "build script"]);
        let head = git(&r.dir, &["rev-parse", "HEAD"]);
        // Base = the unprotected-only commit `repo` made before the build
        // script: its own head (locks are not in this diff).
        let base = git(&r.dir, &["rev-parse", "HEAD~1"]);
        let r2 = Repo {
            dir: r.dir.clone(),
            base,
            head,
        };
        let changed_raw = git(&r2.dir, &["diff", "--name-only", &r2.base, &r2.head]);
        let changed: Vec<&str> = changed_raw.lines().collect();
        assert_eq!(changed, ["crates/c/Cargo.toml", "crates/c/gen.rs"]);
        let g = Git::work_tree(r2.dir.to_str().unwrap());
        let (b, h) = (Sha::parse(&r2.base).unwrap(), Sha::parse(&r2.head).unwrap());
        let allowed = signers(&k);
        let input = |comments: &'static [Value]| Input {
            git: &g,
            base: &b,
            head: &h,
            protected_text: "# list\n.github/\nlocks/\n",
            changed: &changed,
            pr: 7,
            comments,
            repo_comments: &[],
            repo_comments_since: T0 - 8 * 86_400,
            bot_id: BOT,
            allowed: &allowed,
            pinned_fp: "",
            now: T0 + 700,
        };
        let e = check(&input(&[])).unwrap_err();
        assert!(e[0].contains("2 gate-protected"), "{e:?}");
        assert!(e[0].starts_with("no-guard-card: PR changes"), "{e:?}");
        assert!(e.iter().any(|x| x.contains("crates/c/gen.rs")));
        assert!(e.iter().any(|x| x.contains("crates/c/Cargo.toml")));
        // With a card for that diff, the same input is accepted.
        let body = card(&r2, &k, 0x21, T0, N1);
        let comments: &'static [Value] =
            Box::leak(vec![cm(5, BOT, "NONE", &body, T0 + 600, 7)].into_boxed_slice());
        let pin = allowed.signers.first().unwrap().key.fingerprint();
        let mut inp = input(comments);
        inp.pinned_fp = &pin;
        let o = check(&inp).unwrap();
        assert!(o.guarded);
        assert_eq!(o.protected_paths, 2);
    }

    // ---- D-147: the product workspace -------------------------------

    /// The repository's own protected list.
    const LIST: &str = include_str!("../../../locks/protected-paths.txt");

    /// guard-check with no card over a change that writes `files` on top of
    /// a base that holds [`LIST`]. Returns the verdict and the head sha.
    fn judge(files: &[(&str, &str)]) -> (Result<Outcome, Vec<String>>, String) {
        let dir = tempdir("guard-product");
        git(&dir, &["init", "-q"]);
        write(&dir, "locks/protected-paths.txt", LIST);
        write(&dir, "docs/a.md", "a\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "base"]);
        let base = git(&dir, &["rev-parse", "HEAD"]);
        for (p, t) in files {
            write(&dir, p, t);
        }
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "head"]);
        let head = git(&dir, &["rev-parse", "HEAD"]);
        let changed_raw = git(&dir, &["diff", "--no-renames", "--name-only", &base, &head]);
        let changed: Vec<&str> = changed_raw.lines().collect();
        let g = Git::work_tree(dir.to_str().unwrap());
        let (b, h) = (Sha::parse(&base).unwrap(), Sha::parse(&head).unwrap());
        let k = TestKey::sk(3);
        let out = check(&Input {
            git: &g,
            base: &b,
            head: &h,
            protected_text: LIST,
            changed: &changed,
            pr: 7,
            comments: &[],
            repo_comments: &[],
            repo_comments_since: 0,
            bot_id: BOT,
            allowed: &signers(&k),
            pinned_fp: "",
            now: T0,
        });
        (out, head)
    }

    /// The whole no-card refusal for exactly `paths`, in this order.
    fn no_card(head: &str, paths: &[&str]) -> Vec<String> {
        let mut v = vec![format!(
            "no-guard-card: PR changes {} gate-protected path(s) and has no valid FLYNN KEY guard card for head {head}:",
            paths.len()
        )];
        v.extend(paths.iter().map(|p| format!("  {p}")));
        v.push("no guard card comment on this PR (see docs/gate.md, FLYNN KEY)".into());
        v
    }

    const PKG: &str = "[package]\nname = \"p\"\n";
    const PM: &str = "[package]\nname = \"pm\"\n[lib]\nproc-macro = true\n";

    /// D-147, D-149: product crates with a build script, a build
    /// dependency, proc macros in both spellings, target names and their
    /// Cargo files need no card.
    #[test]
    fn product_workspace_needs_no_card() {
        let (out, _) = judge(&[
            (
                "flynnos/Cargo.toml",
                "[workspace]\nmembers = [\"crates/*\"]\n",
            ),
            ("flynnos/Cargo.lock", "version = 4\n"),
            ("flynnos/supply-chain/exemptions.toml", "\n"),
            (
                "flynnos/crates/p/Cargo.toml",
                "[package]\nname = \"p\"\nbuild = \"build.rs\"\n[build-dependencies]\npm = { path = \"../pm\" }\n",
            ),
            ("flynnos/crates/p/build.rs", "fn main() {}\n"),
            ("flynnos/crates/p/src/lib.rs", "#[test]\nfn t() {}\n"),
            ("flynnos/crates/pm/Cargo.toml", PM),
            ("flynnos/crates/pm/src/lib.rs", "// pm\n"),
            // Design note v4: the other proc-macro spelling, a target name,
            // edition and crate type are free too.
            (
                "flynnos/crates/pm2/Cargo.toml",
                "[package]\nname = \"pm2\"\n[lib]\nname = \"pm_two\"\nedition = \"2021\"\ncrate-type = [\"proc-macro\"]\n",
            ),
            ("flynnos/crates/pm2/src/lib.rs", "// pm2\n"),
            (
                "flynnos/crates/b/Cargo.toml",
                "[package]\nname = \"b\"\nautolib = true\n[[bin]]\nname = \"tool\"\n",
            ),
            ("flynnos/crates/b/src/main.rs", "fn main() {}\n"),
        ]);
        assert_eq!(out, Ok(Outcome::unguarded()));
    }

    /// S2: the same crate anywhere that only looks like the product root
    /// is refused without a card, with the stable rule id.
    #[test]
    fn product_exemption_does_not_leak() {
        // (root, its `build.rs` is on the list: listed paths come first).
        for (root, listed) in [
            ("flynnos-evil", false),
            ("flynnosx", false),
            ("x/flynnos", false),
            ("crates/flynnos", true),
            ("crates/exp-zoo", true),
        ] {
            let f = |p: &str| format!("{root}/{p}");
            let (out, head) = judge(&[
                (&f("p/Cargo.toml"), PKG),
                (&f("p/build.rs"), "fn main() {}\n"),
                (&f("pm/Cargo.toml"), PM),
                (&f("pm/src/lib.rs"), "// pm\n"),
            ]);
            let (manifest, script) = (f("p/Cargo.toml"), f("p/build.rs"));
            let first: [&str; 2] = if listed {
                [&script, &manifest]
            } else {
                [&manifest, &script]
            };
            assert_eq!(
                out,
                Err(no_card(
                    &head,
                    &[first[0], first[1], &f("pm/Cargo.toml"), &f("pm/src/lib.rs")]
                )),
                "{root}"
            );
        }
        // A fixture directory of the same name is inside a protected crate.
        let (out, head) = judge(&[(
            "crates/xtask/tests/fixtures/ws/flynnos/crates/p/build.rs",
            "fn main() {}\n",
        )]);
        assert_eq!(
            out,
            Err(no_card(
                &head,
                &["crates/xtask/tests/fixtures/ws/flynnos/crates/p/build.rs"]
            ))
        );
    }

    /// Section 4: the list still cards what steers the product build from
    /// outside Cargo's own files.
    #[test]
    fn product_cargo_config_gitattributes_and_toolchain_need_a_card() {
        for p in [
            "flynnos/.cargo/config.toml",
            "flynnos/.gitattributes",
            "flynnos/crates/p/.gitattributes",
            "flynnos/rust-toolchain.toml",
            "flynnos/rust-toolchain",
        ] {
            let (out, head) = judge(&[(p, "x\n"), ("flynnos/crates/p/src/lib.rs", "// p\n")]);
            assert_eq!(out, Err(no_card(&head, &[p])), "{p}");
        }
    }

    /// Review B2, S3, D-153: a custom test harness, any other target table
    /// and a link argument in a build script keep their card under the
    /// product root.
    #[test]
    fn product_custom_harness_and_link_arg_need_a_card() {
        let (out, head) = judge(&[
            (
                "flynnos/crates/p/Cargo.toml",
                "[package]\nname = \"p\"\n[lib]\npath = \"../../../crates/xtask/src/main.rs\"\n",
            ),
            ("flynnos/crates/p/src/lib.rs", "// p\n"),
        ]);
        assert_eq!(out, Err(no_card(&head, &["flynnos/crates/p/Cargo.toml"])));
        // Design note v4: `autolib = false` drops the lib target and its
        // unit tests.
        let (out, head) = judge(&[
            (
                "flynnos/crates/p/Cargo.toml",
                "[package]\nname = \"p\"\nautolib = false\n",
            ),
            ("flynnos/crates/p/src/lib.rs", "// p\n"),
        ]);
        assert_eq!(out, Err(no_card(&head, &["flynnos/crates/p/Cargo.toml"])));
        let (out, head) = judge(&[
            (
                "flynnos/crates/p/Cargo.toml",
                "[package]\nname = \"p\"\n[[test]]\nname = \"it\"\nharness = false\n",
            ),
            ("flynnos/crates/p/tests/it.rs", "fn main() {}\n"),
            ("flynnos/crates/q/Cargo.toml", "[package]\nname = \"q\"\n"),
            ("flynnos/crates/q/src/lib.rs", "// q\n"),
        ]);
        assert_eq!(
            out,
            Err(no_card(
                &head,
                &[
                    "flynnos/crates/p/Cargo.toml",
                    "flynnos/crates/p/tests/it.rs"
                ]
            ))
        );
        for directive in ["cargo::rustc-link-arg", "cargo:rustc-link-arg-tests"] {
            let script = format!("fn main() {{ println!(\"{directive}=-nostartfiles\"); }}\n");
            let (out, head) = judge(&[
                ("flynnos/crates/p/Cargo.toml", PKG),
                ("flynnos/crates/p/build.rs", &script),
                ("flynnos/crates/p/src/lib.rs", "// p\n"),
            ]);
            assert_eq!(
                out,
                Err(no_card(
                    &head,
                    &["flynnos/crates/p/Cargo.toml", "flynnos/crates/p/build.rs"]
                )),
                "{directive}"
            );
        }
    }

    /// D-147: a first component that is the product root in another letter
    /// case is refused under rule `product-root-case`; no card can approve
    /// it, and flynn refuses to make one.
    #[test]
    fn product_root_case_variant_is_refused_with_its_rule_id() {
        for p in [
            "Flynnos/Cargo.toml",
            "FLYNNOS/crates/p/src/lib.rs",
            "Flynnos/.cargo/config.toml",
        ] {
            let (out, _) = judge(&[(p, "x\n"), ("docs/b.md", "b\n")]);
            assert_eq!(
                out,
                Err(vec![
                    "PR adds paths that no guard card can approve:".to_string(),
                    format!(
                        "product-root-case: {p}: its first component differs from the product root `flynnos` only by letter case (refused)"
                    ),
                ]),
                "{p}"
            );
        }
        assert_eq!(protected::PRODUCT_ROOT_CASE, "product-root-case");
        // The exact root, and a look-alike in another case, are not this rule.
        let (out, _) = judge(&[
            ("flynnos/crates/p/src/lib.rs", "// p\n"),
            ("Flynnos-evil/a.md", "a\n"),
            ("crates/exp-zoo/Flynnos/a.md", "a\n"),
        ]);
        assert_eq!(out, Ok(Outcome::unguarded()));
        // flynn cannot compute a card for it.
        let dir = tempdir("guard-product-card");
        git(&dir, &["init", "-q"]);
        write(&dir, "locks/protected-paths.txt", LIST);
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "base"]);
        let base = git(&dir, &["rev-parse", "HEAD"]);
        write(&dir, "Flynnos/Cargo.toml", "[workspace]\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "head"]);
        let head = git(&dir, &["rev-parse", "HEAD"]);
        let g = Git::work_tree(dir.to_str().unwrap());
        assert_eq!(
            manifest::compute(&g, &base, &head).unwrap_err(),
            "refused paths: product-root-case: Flynnos/Cargo.toml: its first component differs from the product root `flynnos` only by letter case (refused)"
        );
    }

    /// The rule-id line comes first and flush left; the others keep their
    /// order and indent; 20 path lines at most.
    #[test]
    fn refusal_errors_put_rule_id_lines_first() {
        use protected::Class;
        let tree = vec!["a: symlink (refused anywhere)".to_string()];
        let paths = vec![
            (Class::CaseVariant, "LOCKS/x: case".to_string()),
            (
                Class::ProductRootCase,
                "product-root-case: Flynnos/a: why".to_string(),
            ),
            (Class::NonAscii, "b: non-ASCII".to_string()),
            (
                Class::ProductRootCase,
                "product-root-case: FLYNNOS/b: why".to_string(),
            ),
        ];
        assert_eq!(
            refusal_errors(tree.clone(), paths),
            [
                "PR adds paths that no guard card can approve:",
                "product-root-case: Flynnos/a: why",
                "product-root-case: FLYNNOS/b: why",
                "  a: symlink (refused anywhere)",
                "  LOCKS/x: case",
                "  b: non-ASCII",
            ]
        );
        // Without a rule-id line: exactly the old shape.
        assert_eq!(
            refusal_errors(
                tree,
                vec![(Class::CaseVariant, "LOCKS/x: case".to_string())]
            ),
            [
                "PR adds paths that no guard card can approve:",
                "  a: symlink (refused anywhere)",
                "  LOCKS/x: case",
            ]
        );
        // A tree refusal whose path looks like a rule id stays indented.
        let spoof = vec!["product-root-case: x: symlink (refused anywhere)".to_string()];
        assert_eq!(
            refusal_errors(spoof, vec![])[1],
            "  product-root-case: x: symlink (refused anywhere)"
        );
        let many: Vec<String> = (0..30).map(|n| format!("t{n}: symlink")).collect();
        let e = refusal_errors(
            many,
            vec![(Class::ProductRootCase, "product-root-case: F/a: why".into())],
        );
        assert_eq!(e.len(), 21);
        assert_eq!(e[1], "product-root-case: F/a: why");
        assert_eq!(e[2], "  t0: symlink");
        assert_eq!(e[20], "  t18: symlink");
    }

    #[test]
    fn weakening_is_information_only() {
        let r = repo(true);
        let k = TestKey::sk(3);
        let body = card(&r, &k, 0x21, T0, N1);
        let o = run(
            &r,
            &[cm(5, BOT, "NONE", &body, T0 + 600, 7)],
            &[],
            &signers(&k),
            T0 + 700,
        )
        .unwrap();
        // Weakening is information only: the card is accepted at once.
        assert!(o.guarded && o.weakening);
        assert_eq!(o.protected_paths, 2);
    }

    #[test]
    fn rejects_bad_cards() {
        let r = repo(false);
        let k = TestKey::sk(3);
        let a = signers(&k);
        let good = card(&r, &k, 0x21, T0, N1);
        let reason =
            |comments: &[Value], repo_comments: &[Value], allowed: &AllowedSigners, now: i64| {
                run(&r, comments, repo_comments, allowed, now)
                    .unwrap_err()
                    .join("\n")
            };
        // Unknown key.
        let other = TestKey::sk(9);
        let e = reason(
            &[cm(1, BOT, "NONE", &card(&r, &other, 0x21, T0, N1), T0, 7)],
            &[],
            &a,
            T0 + 1,
        );
        assert!(e.contains("not in allowed_signers"), "{e}");
        // UP not set.
        let e = reason(
            &[cm(1, BOT, "NONE", &card(&r, &k, 0x20, T0, N1), T0, 7)],
            &[],
            &a,
            T0 + 1,
        );
        assert!(e.contains("UP"), "{e}");
        // Plain ecdsa key (no flags) never satisfies UP.
        let plain = TestKey::plain(3);
        let e = reason(
            &[cm(1, BOT, "NONE", &card(&r, &plain, 0, T0, N1), T0, 7)],
            &[],
            &signers(&plain),
            T0 + 1,
        );
        assert!(e.contains("UP"), "{e}");
        // Expired.
        let e = reason(&[cm(1, BOT, "NONE", &good, T0, 7)], &[], &a, T0 + 72 * 3600);
        assert!(e.contains("expired"), "{e}");
        // Created in the future.
        let e = reason(&[cm(1, BOT, "NONE", &good, T0, 7)], &[], &a, T0 - 3600);
        assert!(e.contains("future"), "{e}");
        // Edited comment.
        let mut c = cm(1, BOT, "NONE", &good, T0, 7);
        c["updated_at"] = json!(flynn::util::format_utc(T0 + 5));
        assert!(reason(&[c], &[], &a, T0 + 10).contains("edited"));
        // Extra text in the body.
        let e = reason(
            &[cm(1, BOT, "NONE", &format!("LGTM\n{good}"), T0, 7)],
            &[],
            &a,
            T0 + 1,
        );
        assert!(e.contains("expected a"), "{e}");
        // Nonce reused on another PR by a trusted author.
        let e = reason(
            &[cm(1, BOT, "NONE", &good, T0, 7)],
            &[cm(2, BOT, "NONE", &good, T0, 8)],
            &a,
            T0 + 1,
        );
        assert!(e.contains("nonce already used"), "{e}");
        // ...but the same comment listed for this PR is fine, and untrusted copies don't count.
        run(
            &r,
            &[cm(1, BOT, "NONE", &good, T0, 7)],
            &[
                cm(1, BOT, "NONE", &good, T0, 7),
                cm(3, 77, "NONE", &good, T0, 9),
            ],
            &a,
            T0 + 1,
        )
        .unwrap();
        // Tampered manifest (signature no longer matches).
        let tampered = good.replacen("\"weakening\": false", "\"weakening\": false ", 1);
        assert!(
            reason(&[cm(1, BOT, "NONE", &tampered, T0, 7)], &[], &a, T0 + 1).contains("canonical")
        );
        // Empty allowed_signers.
        let e = reason(
            &[cm(1, BOT, "NONE", &good, T0, 7)],
            &[],
            &AllowedSigners::default(),
            T0 + 1,
        );
        assert!(e.contains("lists no keys"), "{e}");
    }

    #[test]
    fn packed_card_passes_and_a_packed_copy_elsewhere_is_a_reused_nonce() {
        let r = repo(false);
        let k = TestKey::sk(3);
        let a = signers(&k);
        let (m, sig) = comment::parse(&card(&r, &k, 0x21, T0, N1)).unwrap();
        let packed =
            comment::render_packed_with(comment::MANIFEST_FENCE, comment::SIG_FENCE, &m, &sig);
        assert!(!packed.contains(N1));
        let o = run(&r, &[cm(1, BOT, "NONE", &packed, T0, 7)], &[], &a, T0 + 1).unwrap();
        assert!(o.guarded && o.comment_id == 1, "{o:?}");
        // The same card packed on another PR: its nonce is seen through the packing.
        let e = run(
            &r,
            &[cm(1, BOT, "NONE", &packed, T0, 7)],
            &[cm(2, BOT, "NONE", &packed, T0, 8)],
            &a,
            T0 + 1,
        )
        .unwrap_err()
        .join("\n");
        assert!(e.contains("nonce already used"), "{e}");
        // A broken packed card is reported, not skipped.
        let broken = packed.replacen(
            "```flynn-manifest-packed\n",
            "```flynn-manifest-packed\nAAAA\n",
            1,
        );
        let e = run(&r, &[cm(1, BOT, "NONE", &broken, T0, 7)], &[], &a, T0 + 1)
            .unwrap_err()
            .join("\n");
        assert!(e.contains("comment 1: packed block"), "{e}");
    }

    #[test]
    fn new_commit_voids_the_card() {
        let r = repo(false);
        let k = TestKey::sk(3);
        let body = card(&r, &k, 0x21, T0, N1);
        write(
            &r.dir,
            "locks/actions.lock",
            "x/y@1 v1\nz/w@1 v1\nq/q@1 v1\n",
        );
        git(&r.dir, &["commit", "-qam", "more"]);
        let r2 = Repo {
            head: git(&r.dir, &["rev-parse", "HEAD"]),
            base: r.base.clone(),
            dir: r.dir.clone(),
        };
        let e = run(
            &r2,
            &[cm(1, BOT, "NONE", &body, T0, 7)],
            &[],
            &signers(&k),
            T0 + 1,
        )
        .unwrap_err()
        .join("\n");
        assert!(e.contains("head: card has"), "{e}");
        assert!(
            e.contains("locks/actions.lock: content or mode differs"),
            "{e}"
        );
    }

    #[test]
    fn policy_must_match_main() {
        let r = repo(true);
        let k = TestKey::sk(3);
        let g = Git::work_tree(r.dir.to_str().unwrap());
        let (b, h) = (Sha::parse(&r.base).unwrap(), Sha::parse(&r.head).unwrap());
        let changed = [
            ".github/workflows/a.yml",
            "locks/actions.lock",
            "src/lib.rs",
        ];
        let e = check(&Input {
            git: &g,
            base: &b,
            head: &h,
            protected_text: ".github/\nlocks/\n",
            changed: &changed,
            pr: 7,
            comments: &[],
            repo_comments: &[],
            repo_comments_since: 0,
            bot_id: BOT,
            allowed: &signers(&k),
            pinned_fp: "",
            now: T0,
        })
        .unwrap_err();
        assert!(
            e.join("\n")
                .contains("differs from the one at the PR's merge base"),
            "{e:?}"
        );
    }

    #[test]
    fn symlinks_gitlinks_and_gitmodules_are_refused_anywhere() {
        let e = |mode: &str, path: &str| flynn::git::Entry {
            mode: mode.into(),
            oid: "0".repeat(40),
            path: path.into(),
        };
        let r = tree_refusals(&[
            e("100644", "src/lib.rs"),
            e("100755", "tools/run.sh"),
            e("120000", ".cargo"),
            e("120000", "docs/deep/link"),
            e("160000", "vendor/x"),
            e("100644", "vendor/.gitmodules"),
            e("100644", ".GitModules"),
        ]);
        assert_eq!(r.len(), 5, "{r:?}");
        assert!(r[0].starts_with(".cargo: symlink"));
        assert!(r[2].contains("gitlink"));
        assert!(r[3].contains(".gitmodules") && r[4].contains(".gitmodules"));
    }
}
