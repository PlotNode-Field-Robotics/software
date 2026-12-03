//! `xtask check-merge-envelope`: the D-048 merge request as a
//! `grid-approval/1` envelope (kind `merge-request`, role `reviewer`).
//!
//! Today SAILER's merge job takes the MCP bot's exact comment
//! `merge-request: <sha>` (`github::check_merge_request`). The envelope form
//! is posted by the same bot account, but signed by the reviewer's own key
//! (pinned in `locks/allowed_signers` as principal `reviewer`, namespace
//! `grid-approval`) and names the builder (`what.author`, the builder key's
//! fingerprint from the commit trailer). The one verifier refuses it if the
//! reviewer is the author. Accepted only if posted after the latest push and
//! never edited, like the old comment. merge.yml switches to this command in
//! the migration card (`crates/flynn/MIGRATION.md`); until then both exist.

use crate::github::{Bot, is_bot_comment};
use crate::util::parse_utc;
use flynn::approval::card::{looks_like_card, parse_comment};
use flynn::approval::verify::{PinnedKeys, Want, verify};
use flynn::approval::{Kind, What};
use serde_json::Value;
use std::collections::BTreeMap;

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k)?.as_str()
}

/// What SAILER computed for this merge: the repo, PR, judged head, the
/// builder's key fingerprint (trailer) and main's protected-paths hash.
pub fn merge_want(repo: &str, pr: u64, head: &str, author: &str, protected_text: &str) -> Want {
    Want {
        kind: Kind::MergeRequest,
        scope: repo.into(),
        policy: BTreeMap::from([(
            "protected-paths".to_string(),
            flynn::util::sha256_tag(protected_text.as_bytes()),
        )]),
        what: What::merge_request(repo, pr, head, author),
        weakening: None,
        first_seen: None,
    }
}

/// The id of the first valid envelope merge request among `comments`
/// (`GET /issues/{pr}/comments`). `seen(nonce)`: used before.
pub fn check_merge_request_envelope(
    comments: &[Value],
    bot: &Bot,
    keys: &PinnedKeys,
    want: &Want,
    pushed_at: i64,
    now: i64,
    seen: &dyn Fn(&str) -> bool,
) -> Result<u64, String> {
    if bot.login.is_empty() || bot.id == 0 {
        return Err("MCP bot login/id is not configured".into());
    }
    let mut reasons = Vec::new();
    for c in comments {
        let body = s(c, "body").unwrap_or("");
        if !is_bot_comment(c, bot) || !looks_like_card(body) {
            continue;
        }
        let Some(id) = c.get("id").and_then(Value::as_u64) else {
            reasons.push("comment without id".to_string());
            continue;
        };
        let created = s(c, "created_at").map(parse_utc);
        let updated = s(c, "updated_at").map(parse_utc);
        match (created, updated) {
            (Some(Ok(cr)), Some(Ok(up))) if cr > pushed_at && up == cr => {}
            (Some(Ok(cr)), Some(Ok(_))) if cr <= pushed_at => {
                reasons.push(format!(
                    "comment {id}: merge request predates the latest push"
                ));
                continue;
            }
            (Some(Ok(_)), Some(Ok(_))) => {
                reasons.push(format!("comment {id}: merge request was edited"));
                continue;
            }
            _ => {
                reasons.push(format!("comment {id}: missing or bad timestamps"));
                continue;
            }
        }
        let checked = parse_comment(body).and_then(|(text, sig)| {
            verify(text.as_bytes(), &sig, keys, want, now, seen)
                .map_err(|r| format!("[{}] {r}", r.id()))
        });
        match checked {
            Ok(_) => return Ok(id),
            Err(e) => reasons.push(format!("comment {id}: {e}")),
        }
    }
    if reasons.is_empty() {
        Err("no grid-approval merge-request comment from the MCP bot".into())
    } else {
        Err(reasons.join("; "))
    }
}

/// A nonce is used if a bot comment on another issue or PR carries it.
pub fn used_elsewhere(repo_comments: &[Value], bot: &Bot, pr: u64, nonce: &str) -> bool {
    let suffix = format!("/issues/{pr}");
    repo_comments.iter().any(|rc| {
        is_bot_comment(rc, bot)
            && !s(rc, "issue_url").is_some_and(|u| u.ends_with(&suffix))
            && s(rc, "body").is_some_and(|b| flynn::comment::mentions(b, nonce))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flynn::approval::{Draft, Envelope, Role, Weakening, Who};
    use flynn::signers::AllowedSigners;
    use flynn_testkit::TestKey;
    use serde_json::json;

    const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
    const BOT_ID: u64 = 4242;
    const REPO: &str = "PlotNode-Field-Robotics/software";
    const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
    const PROT: &str = "# list\n.github/\n";
    const N1: &str = "00112233445566778899aabbccddeeff";

    fn bot() -> Bot<'static> {
        Bot {
            login: "mcp-bot",
            id: BOT_ID,
        }
    }

    fn keys(j: &TestKey, r: &TestKey) -> PinnedKeys {
        let a = AllowedSigners::parse(&format!(
            "joshua namespaces=\"grid-approval\" {}\nreviewer namespaces=\"grid-approval\" {}\n",
            j.pub_line(""),
            r.pub_line("")
        ))
        .unwrap();
        PinnedKeys::from_allowed_signers(&a, &fp(j)).unwrap()
    }

    fn fp(k: &TestKey) -> String {
        AllowedSigners::parse(&format!(
            "x namespaces=\"grid-approval\" {}",
            k.pub_line("")
        ))
        .unwrap()
        .signers[0]
            .key
            .fingerprint()
    }

    fn body(signer: &TestKey, author: &str, nonce: &str) -> String {
        let w = merge_want(REPO, 9, HEAD, author, PROT);
        let e = Envelope::new(
            Draft {
                kind: Kind::MergeRequest,
                what: w.what,
                scope: REPO.into(),
                who: Who {
                    signer: fp(signer),
                    role: Role::Reviewer,
                },
                policy: w.policy,
                weakening: Weakening::default(),
            },
            T0,
            3600,
            nonce.into(),
        )
        .unwrap();
        let text = e.to_canonical();
        flynn::approval::card::render_comment(
            &text,
            &signer.sign(text.as_bytes(), "grid-approval", 0, 0),
        )
    }

    fn cm(id: u64, user: u64, login: &str, body: &str, created: i64, updated: i64) -> Value {
        json!({"id": id, "user": {"id": user, "type": "User", "login": login}, "body": body,
               "created_at": flynn::util::format_utc(created),
               "updated_at": flynn::util::format_utc(updated),
               "issue_url": format!("https://api.github.com/repos/o/r/issues/9")})
    }

    #[test]
    fn a_reviewer_signed_merge_request_is_accepted() {
        let (j, r, builder) = (TestKey::sk(1), TestKey::plain(2), TestKey::plain(3));
        let keys = keys(&j, &r);
        let want = merge_want(REPO, 9, HEAD, &fp(&builder), PROT);
        let b = body(&r, &fp(&builder), N1);
        let ok = |cs: &[Value]| {
            check_merge_request_envelope(cs, &bot(), &keys, &want, T0 - 10, T0 + 5, &|_| false)
        };
        assert_eq!(ok(&[cm(7, BOT_ID, "mcp-bot", &b, T0, T0)]), Ok(7));
        // Old-format text, other users and other logins are ignored.
        let e = ok(&[
            cm(
                1,
                BOT_ID,
                "mcp-bot",
                &format!("merge-request: {HEAD}"),
                T0,
                T0,
            ),
            cm(2, 99, "mcp-bot", &b, T0, T0),
            cm(3, BOT_ID, "other", &b, T0, T0),
        ])
        .unwrap_err();
        assert_eq!(e, "no grid-approval merge-request comment from the MCP bot");
        // Before the push, at the push, edited, bad time.
        let e = ok(&[cm(4, BOT_ID, "mcp-bot", &b, T0 - 10, T0 - 10)]).unwrap_err();
        assert_eq!(e, "comment 4: merge request predates the latest push");
        let e = ok(&[cm(5, BOT_ID, "mcp-bot", &b, T0, T0 + 1)]).unwrap_err();
        assert_eq!(e, "comment 5: merge request was edited");
        let mut bad = cm(6, BOT_ID, "mcp-bot", &b, T0, T0);
        bad["created_at"] = json!("yesterday");
        assert_eq!(
            ok(&[bad]).unwrap_err(),
            "comment 6: missing or bad timestamps"
        );
        let mut noid = cm(6, BOT_ID, "mcp-bot", &b, T0, T0);
        noid["id"] = json!("6");
        assert_eq!(ok(&[noid]).unwrap_err(), "comment without id");
        // The reasons of every failed comment are reported; a later good one wins.
        let e = ok(&[
            cm(4, BOT_ID, "mcp-bot", &b, T0 - 10, T0 - 10),
            cm(5, BOT_ID, "mcp-bot", &b, T0, T0 + 1),
        ])
        .unwrap_err();
        assert!(e.contains("comment 4") && e.contains("; comment 5"), "{e}");
        assert_eq!(
            ok(&[
                cm(4, BOT_ID, "mcp-bot", &b, T0 - 10, T0 - 10),
                cm(8, BOT_ID, "mcp-bot", &b, T0, T0)
            ]),
            Ok(8)
        );
    }

    #[test]
    fn merge_request_refusals() {
        let (j, r, builder) = (TestKey::sk(1), TestKey::plain(2), TestKey::plain(3));
        let keys = keys(&j, &r);
        let want = merge_want(REPO, 9, HEAD, &fp(&builder), PROT);
        let run = |b: &str, w: &Want, seen: &dyn Fn(&str) -> bool| {
            check_merge_request_envelope(
                &[cm(7, BOT_ID, "mcp-bot", b, T0, T0)],
                &bot(),
                &keys,
                w,
                T0 - 10,
                T0 + 5,
                seen,
            )
            .unwrap_err()
        };
        // D-048: the reviewer cannot request the merge of its own work.
        let own = merge_want(REPO, 9, HEAD, &fp(&r), PROT);
        let e = run(&body(&r, &fp(&r), N1), &own, &|_| false);
        assert!(e.contains("[author-is-signer]"), "{e}");
        // Another head, PR, repo or policy: the what/policy binding refuses it.
        for w in [
            merge_want(REPO, 9, &"f".repeat(40), &fp(&builder), PROT),
            merge_want(REPO, 10, HEAD, &fp(&builder), PROT),
            merge_want(REPO, 9, HEAD, &fp(&j), PROT),
        ] {
            let e = run(&body(&r, &fp(&builder), N1), &w, &|_| false);
            assert!(e.contains("[what-mismatch]"), "{e}");
        }
        let e = run(
            &body(&r, &fp(&builder), N1),
            &merge_want(REPO, 9, HEAD, &fp(&builder), "other\n"),
            &|_| false,
        );
        assert!(e.contains("[policy-mismatch]"), "{e}");
        // A used nonce, and a key that is not pinned as reviewer.
        let e = run(&body(&r, &fp(&builder), N1), &want, &|n| n == N1);
        assert!(e.contains("[nonce-reused]"), "{e}");
        let e = run(&body(&builder, &fp(&builder), N1), &want, &|_| false);
        assert!(e.contains("[unknown-key]"), "{e}");
        // Unparseable comment body.
        let e = run("```grid-approval\n{}\n", &want, &|_| false);
        assert!(e.contains("unterminated"), "{e}");
        // An unconfigured bot fails closed.
        let none = Bot { login: "", id: 0 };
        let e = check_merge_request_envelope(&[], &none, &keys, &want, 0, 0, &|_| false);
        assert_eq!(e.unwrap_err(), "MCP bot login/id is not configured");
        for half in [
            Bot {
                login: "mcp-bot",
                id: 0,
            },
            Bot { login: "", id: 1 },
        ] {
            let e = check_merge_request_envelope(&[], &half, &keys, &want, 0, 0, &|_| false);
            assert_eq!(e.unwrap_err(), "MCP bot login/id is not configured");
        }
    }

    #[test]
    fn nonce_used_elsewhere_only_counts_bot_comments_on_other_issues() {
        let here = cm(1, BOT_ID, "mcp-bot", &format!("x {N1} y"), T0, T0);
        let mut there = here.clone();
        there["issue_url"] = json!("https://api.github.com/repos/o/r/issues/19");
        let mut stranger = there.clone();
        stranger["user"]["id"] = json!(5);
        assert!(!used_elsewhere(std::slice::from_ref(&here), &bot(), 9, N1));
        assert!(!used_elsewhere(
            std::slice::from_ref(&stranger),
            &bot(),
            9,
            N1
        ));
        assert!(used_elsewhere(std::slice::from_ref(&there), &bot(), 9, N1));
        assert!(!used_elsewhere(
            std::slice::from_ref(&there),
            &bot(),
            9,
            &"1".repeat(32)
        ));
        // PR 1 is not a suffix match for PR 19's comments.
        assert!(used_elsewhere(&[there], &bot(), 1, N1));
    }

    #[test]
    fn nonce_used_elsewhere_sees_through_a_packed_card() {
        let text = format!("{{\"nonce\": \"{N1}\"}}\n");
        let packed = flynn::comment::render_packed_with(
            flynn::approval::card::ENVELOPE_FENCE,
            flynn::approval::card::SIG_FENCE,
            &text,
            "SIG\n",
        );
        assert!(!packed.contains(N1));
        let mut there = cm(1, BOT_ID, "mcp-bot", &packed, T0, T0);
        there["issue_url"] = json!("https://api.github.com/repos/o/r/issues/19");
        assert!(used_elsewhere(std::slice::from_ref(&there), &bot(), 9, N1));
        assert!(!used_elsewhere(&[there], &bot(), 19, N1));
    }

    // ---- guard-check with an envelope card (both formats until migration)

    use crate::guard::{Input, check};
    use crate::util::Sha;
    use flynn::git::Git;
    use flynn_testkit::{git, tempdir};

    struct Repo {
        dir: std::path::PathBuf,
        base: String,
        head: String,
    }

    fn repo() -> Repo {
        let dir = tempdir("approval-guard");
        git(&dir, &["init", "-q"]);
        let w = |p: &str, s: &str| {
            let f = dir.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, s).unwrap();
        };
        w("locks/protected-paths.txt", PROT_G);
        w("locks/actions.lock", "x/y@1 v1\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "base"]);
        let base = git(&dir, &["rev-parse", "HEAD"]);
        w("locks/actions.lock", "x/y@1 v1\nz/w@1 v1\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "head"]);
        let head = git(&dir, &["rev-parse", "HEAD"]);
        Repo { dir, base, head }
    }

    const PROT_G: &str = "# list\nlocks/\n";

    fn guard_allowed(j: &TestKey) -> AllowedSigners {
        AllowedSigners::parse(&format!(
            "joshua namespaces=\"grid-approval,grid-guard,grid-miracle\" {}\n",
            j.pub_line("")
        ))
        .unwrap()
    }

    fn envelope_card(r: &Repo, j: &TestKey, nonce: &str) -> (String, String) {
        let g = Git::work_tree(r.dir.to_str().unwrap());
        let c = flynn::manifest::compute(&g, &r.base, &r.head).unwrap();
        let (text, _, ns) =
            flynn::approval::card::approval_text(c, Some(&fp(j)), T0, 3600, nonce.into()).unwrap();
        let sig = j.sign(text.as_bytes(), ns, 0x21, 1);
        let p = flynn::approval::phrase::code_phrase(text.as_bytes());
        (flynn::approval::card::render_comment(&text, &sig), p)
    }

    fn gcm(id: u64, body: &str, pr: u64) -> Value {
        let t = flynn::util::format_utc(T0);
        json!({"id": id, "user": {"id": BOT_ID, "type": "User", "login": "mcp-bot"},
               "author_association": "NONE", "body": body, "created_at": t, "updated_at": t,
               "issue_url": format!("https://api.github.com/repos/o/r/issues/{pr}")})
    }

    fn guard_run(
        r: &Repo,
        comments: &[Value],
        repo_comments: &[Value],
        allowed: &AllowedSigners,
        pin: &str,
        since: i64,
    ) -> Result<crate::guard::Outcome, Vec<String>> {
        let g = Git::work_tree(r.dir.to_str().unwrap());
        let (b, h) = (Sha::parse(&r.base).unwrap(), Sha::parse(&r.head).unwrap());
        check(&Input {
            git: &g,
            base: &b,
            head: &h,
            protected_text: PROT_G,
            changed: &["locks/actions.lock"],
            pr: 7,
            comments,
            repo_comments,
            repo_comments_since: since,
            bot_id: BOT_ID,
            allowed,
            pinned_fp: pin,
            now: T0 + 10,
        })
    }

    #[test]
    fn guard_check_accepts_an_envelope_card_and_reports_its_phrase() {
        let (r, j) = (repo(), TestKey::sk(1));
        let (body, phrase) = envelope_card(&r, &j, N1);
        let pin = fp(&j);
        let o = guard_run(
            &r,
            &[gcm(11, &body, 7)],
            &[],
            &guard_allowed(&j),
            &pin,
            T0 - 600,
        )
        .unwrap();
        assert!(o.guarded);
        assert_eq!(o.comment_id, 11);
        assert_eq!(o.approval, "guard");
        assert_eq!(o.signer, format!("joshua {pin}"));
        assert_eq!(o.format, "grid-approval/1");
        assert_eq!(o.code_phrase, phrase);
        assert_eq!(o.protected_paths, 1);
        assert!(!o.weakening);
        // The same envelope posted on another PR: nonce reused (checked by the verifier).
        let e = guard_run(
            &r,
            &[gcm(11, &body, 7)],
            &[gcm(3, &body, 8)],
            &guard_allowed(&j),
            &pin,
            T0 - 600,
        )
        .unwrap_err()
        .join("\n");
        assert!(
            e.contains("comment 11: grid-approval/1 [nonce-reused]"),
            "{e}"
        );
        // The repo-comment listing must cover the card's lifetime, as for old cards.
        let e = guard_run(&r, &[gcm(11, &body, 7)], &[], &guard_allowed(&j), &pin, T0)
            .unwrap_err()
            .join("\n");
        assert!(
            e.contains("comment 11: repo comment listing starts after"),
            "{e}"
        );
        // A legacy-only allowed_signers has no envelope key: refused, fail closed.
        let legacy = AllowedSigners::parse(&format!(
            "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
            j.pub_line("")
        ))
        .unwrap();
        let e = guard_run(&r, &[gcm(11, &body, 7)], &[], &legacy, &pin, T0 - 600)
            .unwrap_err()
            .join("\n");
        assert!(
            e.contains("comment 11: the pinned keys must hold exactly one joshua key"),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[test]
    fn guard_check_still_accepts_a_legacy_card_with_its_phrase() {
        let (r, j) = (repo(), TestKey::sk(1));
        let g = Git::work_tree(r.dir.to_str().unwrap());
        let c = flynn::manifest::compute(&g, &r.base, &r.head).unwrap();
        let (text, _, ns) =
            flynn::approval::card::approval_text(c, None, T0, 3600, N1.into()).unwrap();
        let body = flynn::comment::render(&text, &j.sign(text.as_bytes(), ns, 0x21, 1));
        let pin = fp(&j);
        let o = guard_run(
            &r,
            &[gcm(12, &body, 7)],
            &[],
            &guard_allowed(&j),
            &pin,
            T0 - 600,
        )
        .unwrap();
        assert_eq!(o.format, "flynn-guard/1");
        assert_eq!(o.signer, format!("joshua {pin}"));
        assert_eq!(
            o.code_phrase,
            flynn::approval::phrase::code_phrase(text.as_bytes())
        );
        // Its nonce on another PR is still caught by the judge's own scan.
        let e = guard_run(
            &r,
            &[gcm(12, &body, 7)],
            &[gcm(4, &body, 8)],
            &guard_allowed(&j),
            &pin,
            T0 - 600,
        )
        .unwrap_err()
        .join("\n");
        assert!(
            e.contains("comment 12: nonce already used on another issue or PR"),
            "{e}"
        );
        // The first valid card wins; a bad envelope before it is reported only on failure.
        let (env_body, _) = envelope_card(&r, &j, N1);
        let bad_env = env_body.replace("\"nonce\"", "\"nonc\"");
        let o = guard_run(
            &r,
            &[gcm(10, &bad_env, 7), gcm(12, &body, 7)],
            &[],
            &guard_allowed(&j),
            &pin,
            T0 - 600,
        )
        .unwrap();
        assert_eq!((o.comment_id, o.format.as_str()), (12, "flynn-guard/1"));
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[test]
    fn the_merge_envelope_command_is_routed() {
        let r = crate::run("check-merge-envelope", &[]);
        assert!(r.is_err(), "no options: must fail");
        let unknown = matches!(r, Err(crate::Fail::Usage(m)) if m.contains("unknown command"));
        assert!(!unknown, "check-merge-envelope is not routed");
    }
}
