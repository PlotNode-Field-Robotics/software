//! W-2: what the history walk cannot see.
//!
//! The walk reads `main` as it is at walk time. A commit pushed while the
//! ruleset was off and force-pushed away before the night's run leaves no
//! trace there, yet `attest.yml` ran on it and produced an attested build
//! "from refs/heads/main". So every night also reads:
//!
//! 1. GitHub's repository activity for `refs/heads/main` and
//!    `refs/heads/flynn-ledger` (all of it, cursor-paged). On `main`, a
//!    force-push or deletion is flagged, and so is any push whose `after`
//!    commit main no longer reaches, or that is neither a SAILER merge (by
//!    the SAILER App) nor reviewed history (allowlist or a signed override).
//!    On `flynn-ledger`, a force-push or deletion is flagged, and any push
//!    not made by the workflow's `github-actions[bot]`.
//! 2. Every `attest.yml` run on `main`: main must still reach its head
//!    commit, and that commit must be a verified SAILER merge (or reviewed
//!    history). Anything else is an attested build of a commit main never
//!    accepted.
//!
//! A commit on main's first-parent chain is judged by the walk. A commit off
//! that chain that main still reaches (a SAILER merge that a later
//! fast-forward put under a second parent) is judged the same way, by
//! [`Known::off_chain`]. A commit main does not reach (pushed, then
//! force-pushed away) is always flagged: no allowlist entry by commit and no
//! override card can accept it.
//!
//! A reviewed exception is listed by activity id in the allowlist
//! (`[[activity]]`), itself a signed `locks/` file.

use crate::allowlist::Allowlist;
use crate::api::{Api, get_all, get_all_cursor};
use serde_json::Value;
use std::collections::BTreeSet;

pub const LEDGER_REF: &str = "refs/heads/flynn-ledger";
pub const MAIN_REF: &str = "refs/heads/main";
/// Who pushes the ledger (the workflow's `GITHUB_TOKEN`).
pub const LEDGER_PUSHER: &str = "github-actions[bot]";
/// Activity types that move a branch to a new commit without rewriting it.
pub const ADVANCES: [&str; 4] = ["push", "pr_merge", "merge_queue_merge", "branch_creation"];

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// How a commit named by the activity feed or an attest run stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Main does not reach it: pushed, then removed (or never on main).
    Gone,
    /// Main reaches it and it is a verified SAILER merge.
    SailerMerge,
    /// Main reaches it and it is reviewed history (allowlist, override card).
    Reviewed,
    /// Main reaches it, but it is neither.
    Unaccepted,
}

/// What main's walk established.
pub struct Known<'a> {
    /// Main's first-parent chain.
    pub chain: &'a BTreeSet<String>,
    /// Chain commits that passed as SAILER merges.
    pub sailer_merges: &'a BTreeSet<String>,
    /// Chain commits accepted as reviewed history (allowlist, override cards).
    pub reviewed: &'a BTreeSet<String>,
    /// How a commit off the chain stands (`history::off_chain`).
    pub off_chain: &'a dyn Fn(&str) -> Result<Standing, String>,
    pub allow: &'a Allowlist,
    pub sailer_login: &'a str,
}

impl Known<'_> {
    /// How `c` stands: from the walk for a chain commit, else `off_chain`.
    pub fn standing(&self, c: &str) -> Result<Standing, String> {
        if !self.chain.contains(c) {
            return (self.off_chain)(c);
        }
        Ok(if self.reviewed.contains(c) {
            Standing::Reviewed
        } else if self.sailer_merges.contains(c) {
            Standing::SailerMerge
        } else {
            Standing::Unaccepted
        })
    }
}

fn line(a: &Value, what: &str) -> String {
    format!(
        "activity {} ({} on {} by {:?} at {}, after {}): {what}",
        a.get("id").and_then(Value::as_u64).unwrap_or(0),
        flynn::util::clean(s(a, "activity_type"), 30),
        flynn::util::clean(s(a, "ref"), 60),
        flynn::util::clean(s(&a["actor"], "login"), 60),
        flynn::util::clean(s(a, "timestamp"), 30),
        flynn::util::clean(s(a, "after"), 64),
    )
}

/// An `[[activity]]` entry may accept this event: a deletion (no commit
/// after it), or an event whose `after` main still reaches. An event that
/// put main on a commit main no longer reaches is W-2's case itself; no
/// entry accepts it (its attested build has no entry either).
fn reviewable(kind: &str, after: &str, k: &Known) -> bool {
    kind == "branch_deletion" || matches!(k.standing(after), Ok(st) if st != Standing::Gone)
}

/// Problems in main's activity (pure).
pub fn check_main(acts: &[Value], k: &Known) -> Vec<String> {
    let mut out = Vec::new();
    for a in acts {
        let id = a.get("id").and_then(Value::as_u64).unwrap_or(0);
        let kind = s(a, "activity_type");
        let after = s(a, "after");
        if k.allow.activities.contains_key(&id) && reviewable(kind, after, k) {
            continue;
        }
        if !ADVANCES.contains(&kind) {
            out.push(line(
                a,
                "main was rewritten or deleted (force-push or deletion)",
            ));
            continue;
        }
        match k.standing(after) {
            Err(e) => out.push(line(a, &format!("cannot judge this commit: {e}"))),
            Ok(Standing::Gone) => out.push(line(
                a,
                "main pointed at a commit that is not on its first-parent chain now (pushed, then removed)",
            )),
            Ok(Standing::Reviewed) => {}
            Ok(Standing::SailerMerge) if s(&a["actor"], "login") == k.sailer_login => {}
            Ok(_) => out.push(line(a, "not a SAILER merge")),
        }
    }
    out
}

/// Problems in the ledger branch's activity (pure).
pub fn check_ledger(acts: &[Value], allow: &Allowlist) -> Vec<String> {
    let mut out = Vec::new();
    for a in acts {
        let id = a.get("id").and_then(Value::as_u64).unwrap_or(0);
        if allow.activities.contains_key(&id) {
            continue;
        }
        let kind = s(a, "activity_type");
        if kind != "push" && kind != "branch_creation" {
            out.push(line(a, "the ledger was rewritten or deleted"));
        } else if s(&a["actor"], "login") != LEDGER_PUSHER {
            out.push(line(
                a,
                "the ledger was pushed by someone other than the workflow",
            ));
        }
    }
    out
}

/// Problems in `attest.yml` runs on main (pure).
pub fn check_attest(runs: &[Value], k: &Known) -> Vec<String> {
    let mut out = Vec::new();
    for r in runs {
        let head = s(r, "head_sha");
        let id = r.get("id").and_then(Value::as_u64).unwrap_or(0);
        let what = match k.standing(head) {
            Err(e) => format!("which cannot be judged: {e}"),
            Ok(Standing::Gone) => "which is not on main's first-parent chain".to_string(),
            Ok(Standing::SailerMerge | Standing::Reviewed) => continue,
            Ok(Standing::Unaccepted) => {
                "which is on main but did not arrive as a SAILER merge".to_string()
            }
        };
        out.push(format!(
            "attest.yml run {id} ({}) built {} {what}",
            flynn::util::clean(s(r, "event"), 30),
            flynn::util::clean(head, 64)
        ));
    }
    out
}

/// Read GitHub and check all three. Any API failure is an error (fail closed).
pub fn audit(api: &dyn Api, repo: &str, k: &Known) -> Result<Vec<String>, String> {
    let main = get_all_cursor(api, &format!("repos/{repo}/activity?ref={MAIN_REF}"))?;
    let ledger = get_all_cursor(api, &format!("repos/{repo}/activity?ref={LEDGER_REF}"))?;
    let runs = get_all(
        api,
        &format!("repos/{repo}/actions/workflows/attest.yml/runs?branch=main"),
        "workflow_runs",
    )?;
    let mut out = check_main(&main, k);
    out.extend(check_ledger(&ledger, k.allow));
    out.extend(check_attest(&runs, k));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Recorded;
    use serde_json::json;

    const SAILER: &str = "plotnode-sailer[bot]";

    fn c(ch: char) -> String {
        ch.to_string().repeat(40)
    }

    fn act(id: u64, kind: &str, actor: &str, after: &str) -> Value {
        json!({ "id": id, "activity_type": kind, "ref": MAIN_REF, "actor": { "login": actor },
                "after": after, "before": c('0'), "timestamp": "2026-12-02T00:00:00Z" })
    }

    struct Sets {
        chain: BTreeSet<String>,
        merges: BTreeSet<String>,
        reviewed: BTreeSet<String>,
        allow: Allowlist,
    }

    fn sets() -> Sets {
        Sets {
            chain: [c('a'), c('b'), c('m')].into(),
            merges: [c('m')].into(),
            reviewed: [c('a'), c('b')].into(),
            allow: Allowlist::default(),
        }
    }

    /// Off the chain: nothing is reached (the behaviour before W-2's reach rule).
    fn gone(_: &str) -> Result<Standing, String> {
        Ok(Standing::Gone)
    }

    /// Off the chain, by the commit's first letter.
    fn judge(c: &str) -> Result<Standing, String> {
        match c.as_bytes().first() {
            Some(b'g') => Ok(Standing::Gone),
            Some(b's') => Ok(Standing::SailerMerge),
            Some(b'r') => Ok(Standing::Reviewed),
            Some(b'u') => Ok(Standing::Unaccepted),
            _ => Err(format!("no answer for {c}")),
        }
    }

    fn known(x: &Sets) -> Known<'_> {
        Known {
            chain: &x.chain,
            sailer_merges: &x.merges,
            reviewed: &x.reviewed,
            off_chain: &gone,
            allow: &x.allow,
            sailer_login: SAILER,
        }
    }

    #[test]
    fn main_activity() {
        let x = sets();
        let k = known(&x);
        // Fine: SAILER merges, reviewed bootstrap pushes by anyone.
        let ok = [
            act(1, "pr_merge", SAILER, &c('m')),
            act(2, "push", SAILER, &c('m')),
            act(3, "push", "someone", &c('b')),
            act(4, "branch_creation", "someone", &c('a')),
        ];
        assert!(check_main(&ok, &k).is_empty());
        // Flagged.
        let bad = [
            act(10, "force_push", SAILER, &c('m')),
            act(11, "branch_deletion", "someone", &c('0')),
            act(12, "push", "someone", &c('x')), // transient: not on the chain
            act(13, "push", "someone", &c('m')), // a SAILER merge commit, pushed by a person
            act(14, "pr_merge", SAILER, &c('z')),
            act(15, "push", SAILER, &c('q')),
        ];
        let f = check_main(&bad, &k);
        assert_eq!(f.len(), 6, "{f:?}");
        assert!(
            f[0].starts_with(
                "activity 10 (force_push on refs/heads/main by \"plotnode-sailer[bot]\""
            )
        );
        assert!(f[0].contains("rewritten or deleted"));
        assert!(f[1].contains("rewritten or deleted"));
        assert!(f[2].contains("not on its first-parent chain"));
        assert!(f[3].contains("not a SAILER merge"));
        assert!(f[4].contains("not on its first-parent chain"));
        // On the chain, by SAILER, but not a verified SAILER merge.
        let mut y = sets();
        y.chain.insert(c('q'));
        let f = check_main(&[act(15, "push", SAILER, &c('q'))], &known(&y));
        assert!(f[0].contains("not a SAILER merge"), "{f:?}");
        // A reviewed activity id is accepted.
        let mut z = sets();
        z.allow.activities.insert(10, "D-1".into());
        assert!(check_main(&[act(10, "force_push", SAILER, &c('m'))], &known(&z)).is_empty());
    }

    #[test]
    fn standing_comes_from_the_walk_on_the_chain_and_from_off_chain_elsewhere() {
        let mut x = sets();
        x.chain.insert(c('q'));
        // A chain commit that is both reviewed and a merge counts as reviewed.
        x.chain.insert(c('d'));
        x.merges.insert(c('d'));
        x.reviewed.insert(c('d'));
        let k = Known {
            off_chain: &judge,
            ..known(&x)
        };
        assert_eq!(k.standing(&c('a')), Ok(Standing::Reviewed));
        assert_eq!(k.standing(&c('d')), Ok(Standing::Reviewed));
        assert_eq!(k.standing(&c('m')), Ok(Standing::SailerMerge));
        assert_eq!(k.standing(&c('q')), Ok(Standing::Unaccepted));
        // Off the chain, only `off_chain` decides.
        assert_eq!(k.standing(&c('g')), Ok(Standing::Gone));
        assert_eq!(k.standing(&c('s')), Ok(Standing::SailerMerge));
        assert_eq!(k.standing(&c('r')), Ok(Standing::Reviewed));
        assert_eq!(k.standing(&c('u')), Ok(Standing::Unaccepted));
        assert_eq!(
            k.standing(&c('e')),
            Err(format!("no answer for {}", c('e')))
        );
    }

    #[test]
    fn off_chain_commits_main_reaches_are_judged_like_chain_commits() {
        let x = sets();
        let k = Known {
            off_chain: &judge,
            ..known(&x)
        };
        let acts = [
            act(20, "pr_merge", SAILER, &c('s')),
            act(21, "push", "someone", &c('r')),
            act(22, "push", "someone", &c('s')),
            act(23, "pr_merge", SAILER, &c('u')),
            act(24, "pr_merge", SAILER, &c('g')),
            act(25, "push", SAILER, &c('e')),
        ];
        assert_eq!(
            check_main(&acts, &k),
            vec![
                line(&acts[2], "not a SAILER merge"),
                line(&acts[3], "not a SAILER merge"),
                line(
                    &acts[4],
                    "main pointed at a commit that is not on its first-parent chain now (pushed, then removed)"
                ),
                line(
                    &acts[5],
                    &format!("cannot judge this commit: no answer for {}", c('e'))
                ),
            ]
        );
        let run = |id: u64, head: &str| json!({ "id": id, "head_sha": head, "event": "push" });
        let runs = [
            run(30, &c('s')),
            run(31, &c('r')),
            run(32, &c('u')),
            run(33, &c('g')),
            run(34, &c('e')),
        ];
        assert_eq!(
            check_attest(&runs, &k),
            vec![
                format!(
                    "attest.yml run 32 (push) built {} which is on main but did not arrive as a SAILER merge",
                    c('u')
                ),
                format!(
                    "attest.yml run 33 (push) built {} which is not on main's first-parent chain",
                    c('g')
                ),
                format!(
                    "attest.yml run 34 (push) built {} which cannot be judged: no answer for {}",
                    c('e'),
                    c('e')
                ),
            ]
        );
    }

    #[test]
    fn an_activity_entry_never_accepts_a_commit_main_no_longer_reaches() {
        let mut x = sets();
        for id in [40, 41, 42, 43, 44, 45] {
            x.allow.activities.insert(id, "D-1".into());
        }
        let k = Known {
            off_chain: &judge,
            ..known(&x)
        };
        let acts = [
            // Accepted: a reached commit (on the chain, or off it), a deletion.
            act(40, "force_push", "someone", &c('a')),
            act(41, "push", "someone", &c('u')),
            act(42, "branch_deletion", "someone", &c('0')),
            // Not accepted: main no longer reaches the commit, or cannot tell.
            act(43, "push", "someone", &c('g')),
            act(44, "force_push", "someone", &c('g')),
            act(45, "push", "someone", &c('e')),
        ];
        assert_eq!(
            check_main(&acts, &k),
            vec![
                line(
                    &acts[3],
                    "main pointed at a commit that is not on its first-parent chain now (pushed, then removed)"
                ),
                line(
                    &acts[4],
                    "main was rewritten or deleted (force-push or deletion)"
                ),
                line(
                    &acts[5],
                    &format!("cannot judge this commit: no answer for {}", c('e'))
                ),
            ]
        );
    }

    #[test]
    fn ledger_activity() {
        let allow = Allowlist::default();
        let l = |id, kind: &str, who: &str| {
            let mut a = act(id, kind, who, &c('l'));
            a["ref"] = json!(LEDGER_REF);
            a
        };
        let ok = [
            l(1, "branch_creation", LEDGER_PUSHER),
            l(2, "push", LEDGER_PUSHER),
        ];
        assert!(check_ledger(&ok, &allow).is_empty());
        let f = check_ledger(
            &[
                l(3, "force_push", LEDGER_PUSHER),
                l(4, "branch_deletion", "x"),
                l(5, "push", "someone"),
            ],
            &allow,
        );
        assert_eq!(f.len(), 3);
        assert!(f[0].contains("rewritten or deleted") && f[0].contains("refs/heads/flynn-ledger"));
        assert!(f[2].contains("someone other than the workflow"));
        let mut ack = Allowlist::default();
        ack.activities.insert(3, "D".into());
        assert!(check_ledger(&[l(3, "force_push", LEDGER_PUSHER)], &ack).is_empty());
    }

    #[test]
    fn attest_runs() {
        let x = sets();
        let k = known(&x);
        let run = |id: u64, head: &str| json!({ "id": id, "head_sha": head, "event": "push" });
        assert!(check_attest(&[run(1, &c('m')), run(2, &c('a'))], &k).is_empty());
        let mut y = sets();
        y.chain.insert(c('q'));
        let f = check_attest(&[run(3, &c('x')), run(4, &c('q'))], &known(&y));
        assert_eq!(
            f,
            vec![
                format!(
                    "attest.yml run 3 (push) built {} which is not on main's first-parent chain",
                    c('x')
                ),
                format!(
                    "attest.yml run 4 (push) built {} which is on main but did not arrive as a SAILER merge",
                    c('q')
                ),
            ]
        );
    }

    #[test]
    fn audit_reads_all_three_and_fails_closed() {
        let x = sets();
        let k = known(&x);
        let api = Recorded::default()
            .with_next(
                "repos/o/r/activity?ref=refs/heads/main&per_page=100",
                json!([act(1, "pr_merge", SAILER, &c('m'))]),
                "repos/o/r/activity?ref=refs/heads/main&after=X",
            )
            .with(
                "repos/o/r/activity?ref=refs/heads/main&after=X",
                200,
                json!([act(2, "force_push", "x", &c('m'))]),
            )
            .with(
                "repos/o/r/activity?ref=refs/heads/flynn-ledger&per_page=100",
                200,
                json!([]),
            )
            .with(
                "repos/o/r/actions/workflows/attest.yml/runs?branch=main&per_page=100&page=1",
                200,
                json!({ "workflow_runs": [{ "id": 9, "head_sha": c('x'), "event": "push" }] }),
            );
        let f = audit(&api, "o/r", &k).unwrap();
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f[0].starts_with("activity 2 "));
        assert!(f[1].starts_with("attest.yml run 9"));
        assert!(audit(&Recorded::default(), "o/r", &k).is_err());
    }
}
