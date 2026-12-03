//! Sealing: turn GitHub's records of judge verdicts and PR comments that
//! carry signed FLYNN cards into ledger records.
//!
//! A verdict is a `ci-ok` check run posted by the SAILER App (by App id, so a
//! look-alike check from another App is ignored). Check runs cannot be
//! deleted, so a verdict that was posted is found again on any later night.
//! A card is sealed only if its signature verifies against the signers on
//! main and the pinned FLYNN KEY; the full signed text is kept, so deleting
//! or editing the comment later changes nothing.

use crate::api::{Api, get_all};
use crate::ledger::{self, Payload, Record};
use flynn::manifest::{Manifest, NAMESPACE};
use flynn::signers::AllowedSigners;
use flynn::util::sha256_tag;
use serde_json::Value;
use std::collections::BTreeSet;

pub const CHECK_NAME: &str = "ci-ok";

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// `sha256:` of the fields of a check run that make up the verdict. These are
/// also what GitHub shows on the check, so anyone can recompute it.
pub fn evidence_digest(run: &Value) -> String {
    let text = format!(
        "flynn-lives-verdict/1\nid={}\napp={}\nhead={}\nstatus={}\nconclusion={}\ncompleted={}\nurl={}\ntitle={}\nsummary={}\n",
        run.get("id").and_then(Value::as_u64).unwrap_or(0),
        run["app"].get("id").and_then(Value::as_u64).unwrap_or(0),
        s(run, "head_sha"),
        s(run, "status"),
        s(run, "conclusion"),
        s(run, "completed_at"),
        s(run, "details_url"),
        s(&run["output"], "title"),
        s(&run["output"], "summary"),
    );
    sha256_tag(text.as_bytes())
}

/// Verdict payloads from a list of check runs (any heads); runs that are not
/// a completed `ci-ok` from `sailer_app_id` are ignored.
pub fn verdicts(runs: &[Value], sailer_app_id: u64) -> Vec<Payload> {
    let mut v: Vec<Payload> = runs
        .iter()
        .filter(|r| {
            s(r, "name") == CHECK_NAME
                && r["app"].get("id").and_then(Value::as_u64) == Some(sailer_app_id)
                && s(r, "status") == "completed"
        })
        .filter_map(|r| {
            let head = s(r, "head_sha");
            let id = r.get("id").and_then(Value::as_u64)?;
            if !flynn::util::is_commit(head) {
                return None;
            }
            let (waived, card) = flynn::checks::parse_machine_line(s(&r["output"], "summary"));
            Some(Payload::Verdict {
                pr: r["pull_requests"]
                    .get(0)
                    .and_then(|p| p.get("number"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                head: head.to_string(),
                check_run_id: id,
                verdict: s(r, "conclusion").to_string(),
                completed_at: s(r, "completed_at").to_string(),
                evidence: evidence_digest(r),
                waived,
                card,
            })
        })
        .collect();
    v.sort_by(|a, b| a.order_key().cmp(&b.order_key()));
    v
}

/// Verify one card text (manifest + armored signature) the way the judge does
/// for the signature part: signers on main, namespace, key pin.
pub fn verify_card(
    manifest_text: &str,
    sig: &str,
    allowed: &AllowedSigners,
    pinned_fp: &str,
) -> Result<(Manifest, String), String> {
    let m = Manifest::parse(manifest_text)?;
    let v = allowed.verify(manifest_text.as_bytes(), sig, NAMESPACE)?;
    flynn::check_pin(pinned_fp, &v)?;
    Ok((m, v.fingerprint))
}

/// Card payloads from one PR's comments: every comment that is a card with a
/// valid signature. Anything else (chatter, broken or forged cards) is skipped.
pub fn cards(
    pr: u64,
    comments: &[Value],
    allowed: &AllowedSigners,
    pinned_fp: &str,
) -> Vec<Payload> {
    let mut v: Vec<Payload> = comments
        .iter()
        .filter_map(|c| {
            let id = c.get("id").and_then(Value::as_u64)?;
            let (manifest, sig) = flynn::comment::parse(s(c, "body")).ok()?;
            let (m, fp) = verify_card(&manifest, &sig, allowed, pinned_fp).ok()?;
            Some(Payload::Card {
                pr,
                comment_id: id,
                head: m.head.clone(),
                approval: m.approval.as_str().to_string(),
                signer: fp,
                manifest,
                signature: sig,
            })
        })
        .collect();
    v.sort_by(|a, b| a.order_key().cmp(&b.order_key()));
    v
}

/// W-7: check runs on a fork PR's head carry an empty `pull_requests` (and
/// after D-055 every PR comes from the bot fork). Such a verdict gets its PR
/// from GitHub's commit-to-PR lookup instead: the one PR into `repo` whose
/// head is exactly that commit. None when there is no such PR or several.
pub fn pr_for_head(api: &dyn Api, repo: &str, head: &str) -> Result<Option<u64>, String> {
    let prs = get_all(api, &format!("repos/{repo}/commits/{head}/pulls"), "")?;
    let mut found: Vec<u64> = prs
        .iter()
        .filter(|p| {
            p["head"]["sha"].as_str() == Some(head)
                && p["base"]["repo"]["full_name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(repo))
        })
        .filter_map(|p| p.get("number").and_then(Value::as_u64))
        .collect();
    found.sort_unstable();
    found.dedup();
    Ok(match found.as_slice() {
        [one] => Some(*one),
        _ => None,
    })
}

/// Fill in the PR of every verdict whose check run named none (W-7). One
/// lookup per head.
pub fn resolve_prs(api: &dyn Api, repo: &str, vs: &mut [Payload]) -> Result<(), String> {
    let mut cache: std::collections::BTreeMap<String, Option<u64>> = Default::default();
    for p in vs.iter_mut() {
        if let Payload::Verdict { pr, head, .. } = p
            && *pr == 0
        {
            let n = match cache.get(head.as_str()) {
                Some(n) => *n,
                None => {
                    let n = pr_for_head(api, repo, head)?;
                    cache.insert(head.clone(), n);
                    n
                }
            };
            if let Some(n) = n {
                *pr = n;
            }
        }
    }
    Ok(())
}

/// Every sealed verdict must still be exactly what GitHub shows. Check runs
/// cannot be deleted, so a sealed verdict that GitHub no longer shows (or
/// shows differently) means the ledger was written to from outside this
/// job: an error, never silently repaired.
pub fn cross_check(records: &[Record], live: &[Payload]) -> Result<(), String> {
    let by_id: std::collections::BTreeMap<u64, &Payload> = live
        .iter()
        .filter_map(|p| match p {
            Payload::Verdict { check_run_id, .. } => Some((*check_run_id, p)),
            Payload::Card { .. } | Payload::Baseline { .. } => None,
        })
        .collect();
    for r in records {
        if let Payload::Verdict {
            check_run_id,
            head,
            verdict,
            evidence,
            ..
        } = &r.body.payload
        {
            match by_id.get(check_run_id) {
                None => {
                    return Err(format!(
                        "ledger record {} claims a ci-ok verdict (check run {check_run_id}, head {head}) that GitHub does not show",
                        r.body.seq
                    ));
                }
                Some(Payload::Verdict {
                    evidence: e,
                    verdict: v,
                    head: h,
                    ..
                }) if e == evidence && v == verdict && h == head => {}
                Some(_) => {
                    return Err(format!(
                        "ledger record {} (check run {check_run_id}) differs from what GitHub shows now",
                        r.body.seq
                    ));
                }
            }
        }
    }
    Ok(())
}

pub struct SealConfig<'a> {
    pub repo: &'a str,
    pub sailer_app_id: u64,
    /// `locks/allowed_signers` on main.
    pub allowed_signers: &'a str,
    pub flynn_key_fp: &'a str,
    /// Heads and PR numbers known from main's merge commits.
    pub extra_heads: &'a [String],
    pub extra_prs: &'a [u64],
    /// main's signed settings baseline (text, signature), if it has one.
    pub baseline: Option<(&'a str, &'a str)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SealStats {
    pub heads: usize,
    pub verdicts_added: usize,
    pub cards_added: usize,
    /// A new settings baseline serial was sealed (W-6).
    pub baseline_added: bool,
    /// Why main's baseline was not sealed (the settings audit fails on it).
    pub notes: Vec<String>,
}

/// The baseline record to seal, if main's baseline is validly signed and
/// newer than the ledger's mark (W-6). Ok(None) with a note otherwise:
/// sealing goes on, and the settings audit reports the problem.
pub fn baseline_payload(
    records: &[Record],
    text: &str,
    sig: &str,
    allowed_signers: &str,
    pin: &str,
) -> Result<Option<Payload>, String> {
    let signer = crate::settings::verify_baseline(text, sig, allowed_signers, pin)
        .map_err(|e| format!("main's settings baseline is not sealed: signature: {e}"))?;
    let b = crate::settings::parse_baseline(text)
        .map_err(|e| format!("main's settings baseline is not sealed: {e}"))?;
    crate::settings::check_serial(&b, text, records)
        .map_err(|e| format!("main's settings baseline is not sealed: {e}"))?;
    if ledger::baseline_mark(records).is_some_and(|(m, _)| m == b.serial) {
        return Ok(None);
    }
    Ok(Some(Payload::Baseline {
        serial: b.serial,
        digest: sha256_tag(text.as_bytes()),
        signer,
    }))
}

/// Seal tonight's facts into the ledger text. The result is always an
/// extension of `old_text`; any API failure is an error (nothing is written).
pub fn seal_ledger(
    api: &dyn Api,
    cfg: &SealConfig,
    old_text: &str,
) -> Result<(String, SealStats), String> {
    let mut records: Vec<Record> = ledger::parse(old_text)?;
    let allowed = AllowedSigners::parse(cfg.allowed_signers)?;

    // Every head the judge has run on, plus the heads main merged.
    let runs = get_all(
        api,
        &format!(
            "repos/{}/actions/workflows/judge.yml/runs?event=workflow_run",
            cfg.repo
        ),
        "workflow_runs",
    )?;
    let mut heads: BTreeSet<String> = runs
        .iter()
        .map(|r| s(r, "head_sha").to_string())
        .filter(|h| flynn::util::is_commit(h))
        .collect();
    heads.extend(cfg.extra_heads.iter().cloned());
    // Heads already sealed are fetched again, to cross-check them below.
    heads.extend(records.iter().filter_map(|r| match &r.body.payload {
        Payload::Verdict { head, .. } => Some(head.clone()),
        Payload::Card { .. } | Payload::Baseline { .. } => None,
    }));

    let mut check_runs = Vec::new();
    for h in &heads {
        check_runs.extend(get_all(
            api,
            &format!(
                "repos/{}/commits/{h}/check-runs?check_name={CHECK_NAME}&app_id={}&filter=all",
                cfg.repo, cfg.sailer_app_id
            ),
            "check_runs",
        )?);
    }
    let mut vs = verdicts(&check_runs, cfg.sailer_app_id);
    cross_check(&records, &vs)?;
    resolve_prs(api, cfg.repo, &mut vs)?;
    let mut prs: BTreeSet<u64> = cfg.extra_prs.iter().copied().collect();
    prs.extend(vs.iter().filter_map(|p| match p {
        Payload::Verdict { pr, .. } if *pr != 0 => Some(*pr),
        _ => None,
    }));

    let mut cs = Vec::new();
    for pr in &prs {
        let comments = get_all(api, &format!("repos/{}/issues/{pr}/comments", cfg.repo), "")?;
        cs.extend(cards(*pr, &comments, &allowed, cfg.flynn_key_fp));
    }

    let verdicts_added = ledger::append_new(&mut records, vs);
    let cards_added = ledger::append_new(&mut records, cs);
    let mut notes = Vec::new();
    let mut baseline_added = false;
    if let Some((text, sig)) = cfg.baseline {
        match baseline_payload(&records, text, sig, cfg.allowed_signers, cfg.flynn_key_fp) {
            Ok(Some(p)) => baseline_added = ledger::append_new(&mut records, vec![p]) == 1,
            Ok(None) => {}
            Err(e) => notes.push(e),
        }
    }
    let new_text = ledger::render(&records);
    if !ledger::is_extension(old_text, &new_text) {
        return Err("internal error: the new ledger is not an extension of the old one".into());
    }
    Ok((
        new_text,
        SealStats {
            heads: heads.len(),
            verdicts_added,
            cards_added,
            baseline_added,
            notes,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Recorded;
    use serde_json::json;

    const APP: u64 = 4242;

    fn run(id: u64, head: &str, app: u64, name: &str, concl: &str) -> Value {
        json!({
            "id": id, "name": name, "head_sha": head, "status": "completed",
            "conclusion": concl, "completed_at": format!("2026-01-01T00:00:{:02}Z", id % 60),
            "details_url": "https://example.com/run/1",
            "output": { "title": "All required checks passed", "summary": "- Tests: success" },
            "app": { "id": app }, "pull_requests": [{ "number": 5 }]
        })
    }

    #[test]
    fn only_completed_ci_ok_from_the_sailer_app_counts() {
        let h = "a".repeat(40);
        let mut pending = run(4, &h, APP, "ci-ok", "success");
        pending["status"] = json!("in_progress");
        let runs = vec![
            run(1, &h, APP, "ci-ok", "failure"),
            run(2, &h, 99, "ci-ok", "success"), // look-alike App
            run(3, &h, APP, "other-check", "success"), // other name
            pending,
            run(5, "short", APP, "ci-ok", "success"), // bad sha
            run(6, &h, APP, "ci-ok", "success"),
        ];
        let v = verdicts(&runs, APP);
        let ids: Vec<u64> = v
            .iter()
            .map(|p| match p {
                Payload::Verdict { check_run_id, .. } => *check_run_id,
                _ => 0,
            })
            .collect();
        assert_eq!(ids, vec![1, 6]);
        if let Payload::Verdict {
            pr,
            verdict,
            evidence,
            ..
        } = &v[0]
        {
            assert_eq!((*pr, verdict.as_str()), (5, "failure"));
            assert!(evidence.starts_with("sha256:") && evidence.len() == 71);
        }
    }

    #[test]
    fn evidence_digest_changes_with_every_field() {
        let h = "a".repeat(40);
        let base = run(1, &h, APP, "ci-ok", "success");
        let d0 = evidence_digest(&base);
        for (k, v) in [
            ("conclusion", json!("failure")),
            ("head_sha", json!("b".repeat(40))),
            ("details_url", json!("https://example.com/other")),
            ("completed_at", json!("2026-02-02T00:00:00Z")),
            ("id", json!(2)),
        ] {
            let mut r = base.clone();
            r[k] = v;
            assert_ne!(evidence_digest(&r), d0, "{k}");
        }
        let mut r = base.clone();
        r["output"]["summary"] = json!("- Tests: failure");
        assert_ne!(evidence_digest(&r), d0);
        let mut r = base.clone();
        r["output"]["title"] = json!("x");
        assert_ne!(evidence_digest(&r), d0);
        let mut r = base;
        r["app"]["id"] = json!(1);
        assert_ne!(evidence_digest(&r), d0);
    }

    #[test]
    fn seal_ledger_reads_pages_dedupes_and_only_extends() {
        let h = "c".repeat(40);
        let api = Recorded::default()
            .with(
                "repos/o/r/actions/workflows/judge.yml/runs?event=workflow_run&per_page=100&page=1",
                200,
                json!({ "workflow_runs": [{ "head_sha": h }, { "head_sha": h }, { "head_sha": "bad" }] }),
            )
            .with(
                &format!("repos/o/r/commits/{h}/check-runs?check_name=ci-ok&app_id={APP}&filter=all&per_page=100&page=1"),
                200,
                json!({ "check_runs": [run(1, &h, APP, "ci-ok", "failure"), run(2, &h, APP, "ci-ok", "success")] }),
            )
            .with("repos/o/r/issues/5/comments?per_page=100&page=1", 200, json!([{ "id": 1, "body": "hello" }]));
        let cfg = SealConfig {
            repo: "o/r",
            sailer_app_id: APP,
            allowed_signers: "",
            flynn_key_fp: "",
            extra_heads: &[],
            extra_prs: &[],
            baseline: None,
        };
        let (t1, st) = seal_ledger(&api, &cfg, "").unwrap();
        assert_eq!(
            st,
            SealStats {
                heads: 1,
                verdicts_added: 2,
                cards_added: 0,
                ..Default::default()
            }
        );
        assert_eq!(ledger::parse(&t1).unwrap().len(), 2);
        let (t2, st2) = seal_ledger(&api, &cfg, &t1).unwrap();
        assert_eq!(t2, t1);
        assert_eq!((st2.verdicts_added, st2.cards_added), (0, 0));
        // A sealed verdict GitHub no longer shows, or shows differently, is an error.
        let mut forged = ledger::parse(&t1).unwrap();
        forged.push(ledger::seal(
            forged.len() as u64,
            ledger::head(&forged),
            Payload::Verdict {
                pr: 5,
                head: h.clone(),
                check_run_id: 999,
                verdict: "success".into(),
                completed_at: "2026-01-01T00:00:00Z".into(),
                evidence: ledger::ZERO.into(),
                waived: vec![],
                card: 0,
            },
        ));
        let err = seal_ledger(&api, &cfg, &ledger::render(&forged)).unwrap_err();
        assert!(err.contains("does not show"), "{err}");
        let mut edited = ledger::parse(&t1).unwrap();
        if let Payload::Verdict { evidence, .. } = &mut edited[0].body.payload {
            *evidence = ledger::ZERO.into();
        }
        let first = edited[0].clone();
        let resealed = ledger::seal(0, ledger::ZERO, first.body.payload.clone());
        let err =
            seal_ledger(&api, &cfg, &ledger::render(&[resealed, edited[1].clone()])).unwrap_err();
        assert!(err.contains("differs") || err.contains("line 2"), "{err}");
        // A tampered old ledger is refused, an API failure is an error.
        assert!(seal_ledger(&api, &cfg, &t1.replacen("failure", "success", 1)).is_err());
        assert!(seal_ledger(&Recorded::default(), &cfg, "").is_err());
    }

    #[test]
    fn cross_check_compares_id_head_verdict_and_digest() {
        let h = "d".repeat(40);
        let live = verdicts(&[run(1, &h, APP, "ci-ok", "success")], APP);
        let mut recs = Vec::new();
        ledger::append_new(&mut recs, live.clone());
        assert!(cross_check(&recs, &live).is_ok());
        assert!(cross_check(&[], &[]).is_ok());
        // GitHub now shows a different conclusion, digest or head for that id.
        for (concl, head) in [("failure", h.clone()), ("success", "e".repeat(40))] {
            let mut r = run(1, &head, APP, "ci-ok", concl);
            r["output"]["summary"] = json!("changed");
            let other = verdicts(&[r], APP);
            let err = cross_check(&recs, &other).unwrap_err();
            assert!(err.contains("differs"), "{err}");
        }
        let err = cross_check(&recs, &[]).unwrap_err();
        assert!(err.contains("does not show"), "{err}");
    }

    #[test]
    fn verdicts_and_cards_come_out_in_chronological_order() {
        let h = "a".repeat(40);
        // Input newest first: ids double as seconds in the fixture.
        let v = verdicts(
            &[
                run(30, &h, APP, "ci-ok", "success"),
                run(10, &h, APP, "ci-ok", "failure"),
                run(20, &h, APP, "ci-ok", "success"),
            ],
            APP,
        );
        let ids: Vec<u64> = v.iter().map(|p| p.order_key().1).collect();
        assert_eq!(ids, vec![10, 20, 30]);
        // Same second: the lower check run id first.
        let mut a = run(2, &h, APP, "ci-ok", "success");
        let mut b = run(1, &h, APP, "ci-ok", "success");
        a["completed_at"] = json!("2026-01-01T00:00:00Z");
        b["completed_at"] = json!("2026-01-01T00:00:00Z");
        let ids: Vec<u64> = verdicts(&[a, b], APP)
            .iter()
            .map(|p| p.order_key().1)
            .collect();
        assert_eq!(ids, vec![1, 2]);
    }

    #[test]
    fn a_verdict_without_a_pull_request_does_not_ask_for_pr_zero() {
        let h = "e".repeat(40);
        let mut r = run(1, &h, APP, "ci-ok", "success");
        r["pull_requests"] = json!([]);
        let api = Recorded::default()
            .with(
                "repos/o/r/actions/workflows/judge.yml/runs?event=workflow_run&per_page=100&page=1",
                200,
                json!({ "workflow_runs": [{ "head_sha": h }] }),
            )
            .with(
                &format!("repos/o/r/commits/{h}/check-runs?check_name=ci-ok&app_id={APP}&filter=all&per_page=100&page=1"),
                200,
                json!({ "check_runs": [r] }),
            )
            .with(&format!("repos/o/r/commits/{h}/pulls?per_page=100&page=1"), 200, json!([]));
        let cfg = SealConfig {
            repo: "o/r",
            sailer_app_id: APP,
            allowed_signers: "",
            flynn_key_fp: "",
            extra_heads: &[],
            extra_prs: &[],
            baseline: None,
        };
        let (t, st) = seal_ledger(&api, &cfg, "").unwrap();
        assert_eq!(st.verdicts_added, 1);
        assert_eq!(ledger::parse(&t).unwrap().len(), 1);
    }

    #[test]
    fn fork_pr_verdicts_get_their_pr_from_the_head_and_its_cards_are_sealed() {
        // W-7: the check run on a fork PR's head names no PR.
        let h = "f".repeat(40);
        let mut r = run(1, &h, APP, "ci-ok", "success");
        r["pull_requests"] = json!([]);
        let mut r2 = r.clone();
        r2["id"] = json!(2);
        let pulls = json!([
            { "number": 12, "head": { "sha": h }, "base": { "repo": { "full_name": "O/R" } } },
            { "number": 13, "head": { "sha": "0".repeat(40) }, "base": { "repo": { "full_name": "o/r" } } },
            { "number": 14, "head": { "sha": h }, "base": { "repo": { "full_name": "other/r" } } },
        ]);
        let api = Recorded::default()
            .with(
                "repos/o/r/actions/workflows/judge.yml/runs?event=workflow_run&per_page=100&page=1",
                200,
                json!({ "workflow_runs": [{ "head_sha": h }] }),
            )
            .with(
                &format!("repos/o/r/commits/{h}/check-runs?check_name=ci-ok&app_id={APP}&filter=all&per_page=100&page=1"),
                200,
                json!({ "check_runs": [r, r2] }),
            )
            .with(&format!("repos/o/r/commits/{h}/pulls?per_page=100&page=1"), 200, pulls)
            .with("repos/o/r/issues/12/comments?per_page=100&page=1", 200, json!([]));
        let cfg = SealConfig {
            repo: "o/r",
            sailer_app_id: APP,
            allowed_signers: "",
            flynn_key_fp: "",
            extra_heads: &[],
            extra_prs: &[],
            baseline: None,
        };
        let (t, st) = seal_ledger(&api, &cfg, "").unwrap();
        assert_eq!(st.verdicts_added, 2);
        for rec in ledger::parse(&t).unwrap() {
            let Payload::Verdict { pr, .. } = rec.body.payload else {
                panic!("verdicts only")
            };
            assert_eq!(
                pr, 12,
                "resolved from the head, and the open PR's comments were read"
            );
        }
        // Two PRs with that exact head, or none: unresolved (0), never a guess.
        let two = json!([
            { "number": 12, "head": { "sha": h }, "base": { "repo": { "full_name": "o/r" } } },
            { "number": 15, "head": { "sha": h }, "base": { "repo": { "full_name": "o/r" } } },
        ]);
        let api2 = Recorded::default().with(
            &format!("repos/o/r/commits/{h}/pulls?per_page=100&page=1"),
            200,
            two,
        );
        assert_eq!(pr_for_head(&api2, "o/r", &h).unwrap(), None);
        let dup = json!([
            { "number": 12, "head": { "sha": h }, "base": { "repo": { "full_name": "o/r" } } },
            { "number": 12, "head": { "sha": h }, "base": { "repo": { "full_name": "o/r" } } },
        ]);
        let api3 = Recorded::default().with(
            &format!("repos/o/r/commits/{h}/pulls?per_page=100&page=1"),
            200,
            dup,
        );
        assert_eq!(pr_for_head(&api3, "o/r", &h).unwrap(), Some(12));
        // An API failure is an error, as everywhere in sealing.
        let api4 = Recorded::default().with(
            &format!("repos/o/r/commits/{h}/pulls?per_page=100&page=1"),
            502,
            json!({}),
        );
        assert!(pr_for_head(&api4, "o/r", &h).is_err());
        // A verdict that already names its PR is not looked up.
        let mut named = verdicts(&[run(3, &h, APP, "ci-ok", "success")], APP);
        resolve_prs(&Recorded::default(), "o/r", &mut named).unwrap();
        assert!(matches!(named[0], Payload::Verdict { pr: 5, .. }));
    }

    #[test]
    fn cross_check_rejects_a_record_that_borrows_a_real_digest() {
        let h = "d".repeat(40);
        let live = verdicts(&[run(1, &h, APP, "ci-ok", "failure")], APP);
        let Payload::Verdict { evidence, .. } = &live[0] else {
            unreachable!()
        };
        // Same check run id and digest, but the record claims success.
        for (head, verdict) in [(h.clone(), "success"), ("f".repeat(40), "failure")] {
            let forged = Payload::Verdict {
                pr: 5,
                head,
                check_run_id: 1,
                verdict: verdict.into(),
                completed_at: "2026-01-01T00:00:01Z".into(),
                evidence: evidence.clone(),
                waived: vec![],
                card: 0,
            };
            let mut recs = Vec::new();
            ledger::append_new(&mut recs, vec![forged]);
            assert!(cross_check(&recs, &live).unwrap_err().contains("differs"));
        }
    }

    #[test]
    fn a_signed_baseline_is_sealed_once_and_older_ones_are_refused() {
        use crate::settings::{Baseline, render_baseline};
        let key = flynn_testkit::TestKey::sk(4);
        let line = format!(
            "flynn namespaces=\"grid-guard,grid-miracle\" {}",
            key.pub_line("")
        );
        let pin = AllowedSigners::parse(&line).unwrap().signers[0]
            .key
            .fingerprint();
        let doc = |serial: u64, extra: &str| {
            let mut sections = std::collections::BTreeMap::new();
            sections.insert("repo".to_string(), json!({ "x": extra }));
            let text = render_baseline(&Baseline {
                serial,
                accepted_gaps: Default::default(),
                sections,
            });
            let sig = key.sign(text.as_bytes(), NAMESPACE, 0x21, 1);
            (text, sig)
        };
        let (t2, s2) = doc(2, "a");
        let p = baseline_payload(&[], &t2, &s2, &line, &pin)
            .unwrap()
            .unwrap();
        let mut recs = Vec::new();
        ledger::append_new(&mut recs, vec![p]);
        assert_eq!(ledger::baseline_mark(&recs).unwrap().0, 2);
        // The same baseline again: nothing new.
        assert_eq!(
            baseline_payload(&recs, &t2, &s2, &line, &pin).unwrap(),
            None
        );
        // A newer one is sealed; an older one, or another text under serial 2, is not.
        let (t3, s3) = doc(3, "b");
        assert!(matches!(
            baseline_payload(&recs, &t3, &s3, &line, &pin).unwrap(),
            Some(Payload::Baseline { serial: 3, .. })
        ));
        let (t1, s1) = doc(1, "old");
        assert!(
            baseline_payload(&recs, &t1, &s1, &line, &pin)
                .unwrap_err()
                .contains("older than serial 2")
        );
        let (t2b, s2b) = doc(2, "other");
        assert!(
            baseline_payload(&recs, &t2b, &s2b, &line, &pin)
                .unwrap_err()
                .contains("differs")
        );
        // Unsigned or wrongly signed: not sealed.
        assert!(
            baseline_payload(&recs, &t3, &s2, &line, &pin)
                .unwrap_err()
                .contains("signature")
        );
        assert!(baseline_payload(&recs, "{}", &s2, &line, &pin).is_err());
        let wrong_pin = format!("SHA256:{}", "A".repeat(43));
        assert!(baseline_payload(&recs, &t3, &s3, &line, &wrong_pin).is_err());
        // Through seal_ledger: sealed with a note-free run; a bad one only adds a note.
        let api = Recorded::default().with(
            "repos/o/r/actions/workflows/judge.yml/runs?event=workflow_run&per_page=100&page=1",
            200,
            json!({ "workflow_runs": [] }),
        );
        let mut cfg = SealConfig {
            repo: "o/r",
            sailer_app_id: APP,
            allowed_signers: &line,
            flynn_key_fp: &pin,
            extra_heads: &[],
            extra_prs: &[],
            baseline: Some((&t2, &s2)),
        };
        let (text, st) = seal_ledger(&api, &cfg, "").unwrap();
        assert!(st.baseline_added && st.notes.is_empty());
        cfg.baseline = Some((&t1, &s1));
        let (text2, st) = seal_ledger(&api, &cfg, &text).unwrap();
        assert_eq!(text2, text);
        assert!(!st.baseline_added);
        assert!(
            st.notes[0].contains("older than serial 2"),
            "{:?}",
            st.notes
        );
    }

    #[test]
    fn verdicts_read_the_waiver_machine_line() {
        let h = "a".repeat(40);
        let mut r = run(1, &h, APP, "ci-ok", "success");
        r["output"]["summary"] =
            json!("- Tests: failure\nwaived: tests, zoo-diff; card: 77\nDetails: x\n");
        let v = verdicts(&[r, run(2, &h, APP, "ci-ok", "success")], APP);
        let got: Vec<(Vec<String>, u64)> = v
            .iter()
            .map(|p| match p {
                Payload::Verdict { waived, card, .. } => (waived.clone(), *card),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (vec!["tests".to_string(), "zoo-diff".to_string()], 77),
                (vec![], 0)
            ]
        );
    }
}
