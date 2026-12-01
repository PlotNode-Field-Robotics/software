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
//! Paths that differ from a protected path only by letter case, and
//! non-ASCII paths, are refused outright: no card can approve them.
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
use flynn::{MAX_SKEW, comment, manifest, protected};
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

pub fn check(i: &Input) -> Result<Outcome, Vec<String>> {
    let prot = protected::parse(i.protected_text);
    if prot.is_empty() {
        return Err(vec!["protected-paths list is empty".into()]);
    }
    let refused = protected::refused(i.changed, &prot);
    if !refused.is_empty() {
        let mut errs = vec!["PR adds paths that no guard card can approve:".to_string()];
        errs.extend(refused.into_iter().take(20).map(|r| format!("  {r}")));
        return Err(errs);
    }
    let hits = protected::hits(i.changed, &prot);
    if hits.is_empty() {
        return Ok(Outcome::unguarded());
    }
    let mut errs = vec![format!(
        "PR changes {} gate-protected path(s) and has no valid FLYNN KEY guard card for head {}:",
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
    for c in i.comments {
        let body = s(c, &["body"]).unwrap_or("");
        if !comment::looks_like_card(body) {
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
        let (mtext, sig) = match comment::parse(body) {
            Ok(x) => x,
            Err(e) => {
                reasons.push(format!("{tag}: {e}"));
                continue;
            }
        };
        let ok = match flynn::check_card(&mtext, &sig, i.allowed, i.pinned_fp, &computed, i.now) {
            Ok(ok) => ok,
            Err(es) => {
                reasons.extend(es.into_iter().map(|e| format!("{tag}: {e}")));
                continue;
            }
        };
        let m = &ok.manifest;
        if i.repo_comments_since > m.created_unix() - MAX_SKEW {
            reasons.push(format!(
                "{tag}: repo comment listing starts after the card was made; cannot check the nonce"
            ));
            continue;
        }
        let pr_suffix = format!("/issues/{}", i.pr);
        let reused = i.repo_comments.iter().any(|rc| {
            trusted_author(rc, i.bot_id)
                && !s(rc, &["issue_url"]).is_some_and(|url| url.ends_with(&pr_suffix))
                && s(rc, &["body"]).is_some_and(|b| b.contains(&m.nonce))
        });
        if reused {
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
            signer: format!("{} {}", ok.verified.principals, ok.verified.fingerprint),
            protected_paths: m.files.len(),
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

/// A: the second device. The SAILER run's `guard-approve` job must have been
/// approved in that environment by one of its required reviewers (users).
/// `env` = `GET /repos/{r}/environments/{name}`; `approvals` =
/// `GET /repos/{r}/actions/runs/{id}/approvals`. Fails closed if the
/// environment has no required reviewers (e.g. it was auto-created because
/// it did not exist), if admins may bypass it, or if no matching approval
/// exists. Returns the approving user id.
pub fn check_env_approval(env: &Value, approvals: &[Value], name: &str) -> Result<u64, String> {
    if s(env, &["name"]) != Some(name) {
        return Err(format!("environment {name} not found"));
    }
    if env.get("can_admins_bypass").and_then(Value::as_bool) != Some(false) {
        return Err(format!(
            "environment {name} lets admins bypass its reviewers; turn that off"
        ));
    }
    let mut reviewers = Vec::new();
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
            if s(rv, &["type"]) == Some("User")
                && let Some(id) = u(rv, &["reviewer", "id"])
            {
                reviewers.push(id);
            }
        }
    }
    if reviewers.is_empty() {
        return Err(format!(
            "environment {name} has no required user reviewer; failing closed"
        ));
    }
    for a in approvals {
        let env_ok = a
            .get("environments")
            .and_then(Value::as_array)
            .is_some_and(|es| es.iter().any(|e| s(e, &["name"]) == Some(name)));
        if s(a, &["state"]) == Some("approved")
            && env_ok
            && let Some(id) = u(a, &["user", "id"])
            && reviewers.contains(&id)
        {
            return Ok(id);
        }
    }
    Err(format!(
        "no approval of environment {name} by a required reviewer in this run"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert_eq!(
            check_env_approval(
                &good,
                &[ap("approved", 11, "guard-approve")],
                "guard-approve"
            ),
            Ok(11)
        );
        for approvals in [
            vec![],
            vec![ap("rejected", 11, "guard-approve")],
            vec![ap("approved", 12, "guard-approve")],
            vec![ap("approved", 11, "sailer")],
        ] {
            assert!(check_env_approval(&good, &approvals, "guard-approve").is_err());
        }
        let ok = [ap("approved", 11, "guard-approve")];
        assert!(
            check_env_approval(&env(true, rr.clone()), &ok, "guard-approve")
                .unwrap_err()
                .contains("bypass")
        );
        assert!(
            check_env_approval(&env(false, json!([])), &ok, "guard-approve")
                .unwrap_err()
                .contains("no required user reviewer")
        );
        let team = json!([{"type": "required_reviewers", "reviewers": [{"type": "Team", "reviewer": {"id": 11}}]}]);
        assert!(check_env_approval(&env(false, team), &ok, "guard-approve").is_err());
        assert!(check_env_approval(&json!({"name": "other"}), &ok, "guard-approve").is_err());
        assert!(
            check_env_approval(
                &json!({"name": "guard-approve", "protection_rules": rr}),
                &ok,
                "guard-approve"
            )
            .is_err()
        );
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
}
