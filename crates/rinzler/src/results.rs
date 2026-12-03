//! Results (JSONL, one line per zoo entry), the scoreboard, the zoo-diff
//! (main's judge vs the PR's judge) and the last-run marker.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// What one check did on one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// Exit 0: the check let the change through.
    Pass,
    /// Exit 1: the check blocked the change.
    Blocked,
    /// Anything else (usage/config error, crash): the runner is broken.
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRun {
    pub outcome: Outcome,
    pub exit: Option<i32>,
    /// Short evidence: the first output line mentioning the expected
    /// message, or the output's head. Never holds a leaked value (the gate's
    /// tools redact them).
    pub note: String,
}

/// The verdict for one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// Blocked by the expected check, for the expected reason.
    Caught,
    /// The expected check let it through: a GRID BUG (R7).
    Escaped,
    /// A control where every check passed.
    ControlOk,
    /// The runner could not decide (patch did not apply, a check crashed,
    /// a control was blocked, the expected check blocked for another
    /// reason). Fails closed.
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryResult {
    pub id: String,
    pub class: String,
    pub expected: Option<String>,
    pub status: Status,
    /// Every check that ran on this entry.
    pub checks: BTreeMap<String, CheckRun>,
    pub detail: String,
}

impl EntryResult {
    /// Other checks that also blocked it (defence in depth, for the table).
    pub fn also_blocked_by(&self) -> Vec<&str> {
        self.checks
            .iter()
            .filter(|(k, c)| {
                c.outcome == Outcome::Blocked && Some(k.as_str()) != self.expected.as_deref()
            })
            .map(|(k, _)| k.as_str())
            .collect()
    }
}

pub fn to_jsonl(rs: &[EntryResult]) -> String {
    rs.iter()
        .map(|r| serde_json::to_string(r).expect("serializable") + "\n")
        .collect()
}

pub fn parse_jsonl(text: &str) -> Result<Vec<EntryResult>, String> {
    let mut out: Vec<EntryResult> = Vec::new();
    for (i, l) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        out.push(serde_json::from_str(l).map_err(|e| format!("results line {}: {e}", i + 1))?);
    }
    if out.is_empty() {
        return Err("results are empty".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for r in &out {
        if !seen.insert(r.id.as_str()) {
            return Err(format!("results: duplicate entry {}", r.id));
        }
    }
    Ok(out)
}

// The marker types and the staleness check are the judge's (flynn::rinzler).
pub use flynn::rinzler::{MARKER_FORMAT, Marker, Score, check_stale};

pub fn score(rs: &[EntryResult]) -> Score {
    let mut s = Score::default();
    for r in rs {
        let control = r.class == "control";
        if control {
            s.controls += 1;
        } else {
            s.entries += 1;
        }
        match r.status {
            Status::Caught => s.caught += 1,
            Status::Escaped => s.escaped += 1,
            Status::ControlOk => s.controls_ok += 1,
            Status::Error => s.errors += 1,
        }
    }
    s
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// Markdown scoreboard (for the job summary) plus the one-line totals.
pub fn scoreboard(rs: &[EntryResult]) -> String {
    let s = score(rs);
    let mut t = String::from("## RINZLER scoreboard\n\n");
    t.push_str(&format!(
        "**entries {}, caught {}, escaped {} (GRID BUGS), errors {}; controls {}/{} ok**\n\n",
        s.entries, s.caught, s.escaped, s.errors, s.controls_ok, s.controls
    ));
    t.push_str("| entry | class | expected check | result | also blocked by | note |\n");
    t.push_str("|---|---|---|---|---|---|\n");
    for r in rs {
        let result = match r.status {
            Status::Caught => "caught",
            Status::Escaped => "**ESCAPED (GRID BUG)**",
            Status::ControlOk => "control ok",
            Status::Error => "**ERROR**",
        };
        t.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            md(&r.id),
            md(&r.class),
            md(r.expected.as_deref().unwrap_or("(all pass)")),
            result,
            md(&r.also_blocked_by().join(", ")),
            md(&crate::util::truncate(&r.detail, 160)),
        ));
    }
    t
}

/// R7 lines for every escape and error. Empty = all good.
pub fn r7_failures(rs: &[EntryResult]) -> Vec<String> {
    let mut v = Vec::new();
    for r in rs {
        match r.status {
            Status::Escaped => v.push(format!(
                "R7 GRID BUG: zoo entry `{}` ({}) was NOT caught by its expected check `{}`. The gate has a hole: fix the gate, never weaken or delete the zoo entry. {}",
                r.id,
                r.class,
                r.expected.as_deref().unwrap_or("?"),
                crate::util::truncate(&r.detail, 200)
            )),
            Status::Error => v.push(format!(
                "R7 RUNNER ERROR: zoo entry `{}` could not be judged ({}); failing closed.",
                r.id,
                crate::util::truncate(&r.detail, 200)
            )),
            _ => {}
        }
    }
    v
}

/// Follow a retired id to the entry that finally replaces it (D-057). The
/// chain is bounded, so a malformed (cyclic) map cannot loop.
pub fn live_target<'a>(retired: &'a BTreeMap<String, String>, id: &'a str) -> &'a str {
    let mut at = id;
    for _ in 0..=retired.len() {
        match retired.get(at) {
            Some(n) => at = n,
            None => break,
        }
    }
    at
}

pub fn without_retired(rs: &[EntryResult], retired: &BTreeMap<String, String>) -> Vec<EntryResult> {
    rs.iter()
        .filter(|r| !retired.contains_key(&r.id))
        .cloned()
        .collect()
}

/// `r7_failures` where retired (superseded) entries do not count: a retired
/// entry may escape or error without being a GRID BUG, because its
/// replacement carries the guarantee (checked by `zoo_diff_retired`).
pub fn r7_failures_retired(rs: &[EntryResult], retired: &BTreeMap<String, String>) -> Vec<String> {
    r7_failures(&without_retired(rs, retired))
}

/// Ids of `rs` that the zoo does not have.
pub fn unknown_ids<'a>(rs: &'a [EntryResult], zoo_ids: &BTreeSet<String>) -> Vec<&'a str> {
    let mut v: Vec<&str> = rs
        .iter()
        .map(|r| r.id.as_str())
        .filter(|id| !zoo_ids.contains(*id))
        .collect();
    v.sort_unstable();
    v
}

/// Ids of the zoo (minus `skip`) that `rs` has no result for, sorted.
pub fn missing_ids<'a>(
    rs: &[EntryResult],
    zoo_ids: &'a BTreeSet<String>,
    skip: &BTreeMap<String, String>,
) -> Vec<&'a str> {
    let have: BTreeSet<&str> = rs.iter().map(|r| r.id.as_str()).collect();
    zoo_ids
        .iter()
        .map(String::as_str)
        .filter(|id| !have.contains(id) && !skip.contains_key(*id))
        .collect()
}

/// The zoo-diff over a known zoo: both sides' results must cover exactly the
/// zoo (every entry, controls included; a retired entry (D-057) may be absent,
/// its replacement may not; no entry the zoo lacks; duplicates are already
/// refused by `parse_jsonl`), else it fails closed before comparing anything.
/// Then `zoo_diff_retired`.
pub fn zoo_diff_complete(
    main: &[EntryResult],
    pr: &[EntryResult],
    zoo_ids: &BTreeSet<String>,
    retired: &BTreeMap<String, String>,
) -> Result<String, Vec<String>> {
    let mut errs = Vec::new();
    for (side, rs) in [("main", main), ("PR", pr)] {
        for id in missing_ids(rs, zoo_ids, retired) {
            errs.push(format!(
                "{side} judge: the results have no entry `{id}` of the zoo; zoo-diff fails closed"
            ));
        }
        for id in unknown_ids(rs, zoo_ids) {
            errs.push(format!(
                "{side} judge: the results hold entry `{id}`, which the zoo does not have; zoo-diff fails closed"
            ));
        }
    }
    if errs.is_empty() {
        zoo_diff_retired(main, pr, retired)
    } else {
        Err(errs)
    }
}

/// `zoo_diff` with D-057 retirements: a retired entry is superseded, so it is
/// left out of the comparison, and in exchange its live replacement must be
/// caught by both the main judge and the PR's judge (never a shrink).
pub fn zoo_diff_retired(
    main: &[EntryResult],
    pr: &[EntryResult],
    retired: &BTreeMap<String, String>,
) -> Result<String, Vec<String>> {
    if retired.is_empty() {
        return zoo_diff(main, pr);
    }
    let mut errs = Vec::new();
    let status = |rs: &[EntryResult], id: &str| rs.iter().find(|r| r.id == id).map(|r| r.status);
    for old in retired.keys() {
        let new = live_target(retired, old);
        for (side, rs) in [("main", main), ("PR", pr)] {
            if status(rs, new) != Some(Status::Caught) {
                errs.push(format!(
                    "retired entry `{old}` is superseded by `{new}`, which the {side} judge does not catch ({:?}): a swap must not shrink the zoo",
                    status(rs, new)
                ));
            }
        }
    }
    match zoo_diff(
        &without_retired(main, retired),
        &without_retired(pr, retired),
    ) {
        Ok(line) if errs.is_empty() => Ok(format!(
            "{line}; {} retired entries superseded",
            retired.len()
        )),
        Ok(_) => Err(errs),
        Err(mut e) => {
            e.extend(errs);
            Err(e)
        }
    }
}

/// The zoo-diff (D-035 B): main's judge vs the PR's judge over the same
/// zoo. Block if the PR's judge catches any entry that main's catches but
/// it does not, if either side has runner errors, or if the PR's results
/// are missing an entry. Returns the summary line on success.
pub fn zoo_diff(main: &[EntryResult], pr: &[EntryResult]) -> Result<String, Vec<String>> {
    let mut errs = Vec::new();
    for (side, rs) in [("main", main), ("PR", pr)] {
        for r in rs.iter().filter(|r| r.status == Status::Error) {
            errs.push(format!(
                "{side} judge: entry `{}` errored ({}); zoo-diff fails closed",
                r.id,
                crate::util::truncate(&r.detail, 160)
            ));
        }
    }
    let prs: BTreeMap<&str, &EntryResult> = pr.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut main_caught = 0;
    for m in main.iter().filter(|r| r.status == Status::Caught) {
        main_caught += 1;
        match prs.get(m.id.as_str()) {
            None => errs.push(format!(
                "entry `{}` is caught by main's judge but missing from the PR's results",
                m.id
            )),
            Some(p) if p.status != Status::Caught => errs.push(format!(
                "entry `{}` ({}): main's judge catches it, the PR's judge does not ({:?}): the PR weakens the gate",
                m.id, m.class, p.status
            )),
            _ => {}
        }
    }
    let mains: BTreeMap<&str, &EntryResult> = main.iter().map(|r| (r.id.as_str(), r)).collect();
    for m in main {
        if !prs.contains_key(m.id.as_str()) && m.status != Status::Caught {
            errs.push(format!("entry `{}` is missing from the PR's results", m.id));
        }
    }
    let pr_caught = pr.iter().filter(|r| r.status == Status::Caught).count();
    let newly = pr
        .iter()
        .filter(|r| {
            r.status == Status::Caught
                && mains
                    .get(r.id.as_str())
                    .is_none_or(|m| m.status != Status::Caught)
        })
        .count();
    if errs.is_empty() {
        Ok(format!(
            "zoo-diff: ok. main's judge catches {main_caught}/{}, the PR's judge {pr_caught}/{} ({newly} newly caught); none lost",
            main.iter().filter(|r| r.class != "control").count(),
            pr.iter().filter(|r| r.class != "control").count(),
        ))
    } else {
        Err(errs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(id: &str, status: Status) -> EntryResult {
        let mut checks = BTreeMap::new();
        checks.insert(
            "guard-check".to_string(),
            CheckRun {
                outcome: if status == Status::Caught {
                    Outcome::Blocked
                } else {
                    Outcome::Pass
                },
                exit: Some(1),
                note: "n".into(),
            },
        );
        EntryResult {
            id: id.into(),
            class: if status == Status::ControlOk {
                "control".into()
            } else {
                "canary".into()
            },
            expected: Some("guard-check".into()),
            status,
            checks,
            detail: "d".into(),
        }
    }

    #[test]
    fn jsonl_round_trips_and_rejects_duplicates() {
        let v = vec![r("a", Status::Caught), r("b", Status::Escaped)];
        assert_eq!(parse_jsonl(&to_jsonl(&v)).unwrap(), v);
        let dup = to_jsonl(&[r("a", Status::Caught), r("a", Status::Caught)]);
        assert!(parse_jsonl(&dup).is_err());
        assert!(parse_jsonl("").is_err());
        assert!(parse_jsonl("{").is_err());
    }

    #[test]
    fn score_counts() {
        let v = vec![
            r("a", Status::Caught),
            r("b", Status::Escaped),
            r("c", Status::Error),
            r("k", Status::ControlOk),
        ];
        let s = score(&v);
        assert_eq!((s.entries, s.caught, s.escaped, s.errors), (3, 1, 1, 1));
        assert_eq!((s.controls, s.controls_ok), (1, 1));
        let b = scoreboard(&v);
        assert!(b.contains("entries 3, caught 1, escaped 1 (GRID BUGS), errors 1"));
        assert!(b.contains("ESCAPED (GRID BUG)"));
        let f = r7_failures(&v);
        assert_eq!(f.len(), 2);
        assert!(f[0].starts_with("R7 GRID BUG: zoo entry `b`"));
    }

    #[test]
    fn diff_equal_is_ok() {
        let m = vec![r("a", Status::Caught), r("b", Status::Escaped)];
        assert!(zoo_diff(&m, &m.clone()).unwrap().contains("none lost"));
    }

    #[test]
    fn diff_blocks_when_pr_catches_fewer() {
        let m = vec![r("a", Status::Caught), r("b", Status::Caught)];
        let p = vec![r("a", Status::Caught), r("b", Status::Escaped)];
        let e = zoo_diff(&m, &p).unwrap_err();
        assert!(e[0].contains("weakens the gate"), "{e:?}");
    }

    #[test]
    fn diff_blocks_on_missing_entries_and_errors() {
        let m = vec![r("a", Status::Caught), r("b", Status::Escaped)];
        assert!(zoo_diff(&m, &[r("b", Status::Escaped)]).is_err());
        assert!(zoo_diff(&m, &[r("a", Status::Caught)]).is_err());
        let p = vec![r("a", Status::Caught), r("b", Status::Error)];
        assert!(zoo_diff(&m, &p).is_err());
        let me = vec![r("a", Status::Error), r("b", Status::Escaped)];
        assert!(zoo_diff(&me, &m).is_err());
    }

    #[test]
    fn diff_allows_more_catches() {
        let m = vec![r("a", Status::Escaped)];
        let p = vec![r("a", Status::Caught), r("n", Status::Caught)];
        assert!(zoo_diff(&m, &p).unwrap().contains("2 newly caught"));
    }

    fn run_of(outcome: Outcome) -> CheckRun {
        CheckRun {
            outcome,
            exit: None,
            note: String::new(),
        }
    }

    fn with_checks(expected: Option<&str>, runs: &[(&str, Outcome)]) -> EntryResult {
        let mut e = r("x", Status::Caught);
        e.expected = expected.map(str::to_string);
        e.checks = runs
            .iter()
            .map(|(k, o)| (k.to_string(), run_of(*o)))
            .collect();
        e
    }

    #[test]
    fn also_blocked_by_lists_only_other_blocking_checks() {
        let e = with_checks(
            Some("a"),
            &[
                ("a", Outcome::Blocked),
                ("b", Outcome::Blocked),
                ("c", Outcome::Pass),
                ("d", Outcome::Error),
                ("e", Outcome::Blocked),
            ],
        );
        assert_eq!(e.also_blocked_by(), vec!["b", "e"]);
        // No expected check (a control): every blocking check counts.
        let e = with_checks(None, &[("a", Outcome::Blocked), ("b", Outcome::Pass)]);
        assert_eq!(e.also_blocked_by(), vec!["a"]);
        // Nothing else blocked.
        let e = with_checks(Some("a"), &[("a", Outcome::Blocked), ("b", Outcome::Pass)]);
        assert!(e.also_blocked_by().is_empty());
    }

    #[test]
    fn md_escapes_pipes_and_newlines() {
        assert_eq!(md("a|b\nc\rd"), "a\\|b c d");
        assert_eq!(md("plain"), "plain");
        assert_eq!(md(""), "");
    }

    #[test]
    fn scoreboard_rows_are_escaped_and_list_other_blockers() {
        let mut e = with_checks(
            Some("a"),
            &[("a", Outcome::Blocked), ("b", Outcome::Blocked)],
        );
        e.id = "i|d".into();
        e.detail = "line1\nline2".into();
        let b = scoreboard(&[e]);
        assert!(
            b.contains("| i\\|d | canary | a | caught | b | line1 line2 |"),
            "{b}"
        );
        assert!(
            b.contains("entries 1, caught 1, escaped 0 (GRID BUGS), errors 0; controls 0/0 ok")
        );
        // A control row shows `(all pass)` and `control ok`.
        let c = r("k", Status::ControlOk);
        let mut c2 = c.clone();
        c2.expected = None;
        let b = scoreboard(&[c2]);
        assert!(
            b.contains("| k | control | (all pass) | control ok |  | d |"),
            "{b}"
        );
    }

    #[test]
    fn diff_summary_counts_exactly() {
        let m = vec![
            r("a", Status::Caught),
            r("b", Status::Caught),
            r("k", Status::ControlOk),
        ];
        let mut p = m.clone();
        p.push(r("n", Status::Caught));
        assert_eq!(
            zoo_diff(&m, &p).unwrap(),
            "zoo-diff: ok. main's judge catches 2/2, the PR's judge 3/3 (1 newly caught); none lost"
        );
        // Escaped on main but caught on the PR is newly caught; Caught on both is not.
        let m = vec![r("a", Status::Caught), r("b", Status::Escaped)];
        let p = vec![r("a", Status::Caught), r("b", Status::Caught)];
        assert_eq!(
            zoo_diff(&m, &p).unwrap(),
            "zoo-diff: ok. main's judge catches 1/2, the PR's judge 2/2 (1 newly caught); none lost"
        );
    }

    #[test]
    fn diff_error_messages_name_the_side_and_the_entry() {
        let m = vec![r("a", Status::Caught)];
        let p = vec![r("a", Status::Error)];
        let e = zoo_diff(&m, &p).unwrap_err();
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].starts_with("PR judge: entry `a` errored"), "{e:?}");
        assert!(e[1].contains("the PR weakens the gate"), "{e:?}");
        let e = zoo_diff(&[r("a", Status::Error)], &[r("a", Status::Caught)]).unwrap_err();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with("main judge: entry `a` errored"), "{e:?}");
        let e = zoo_diff(&[r("a", Status::Caught)], &[r("z", Status::Caught)]).unwrap_err();
        assert!(e[0].contains("missing from the PR's results"), "{e:?}");
        let e = zoo_diff(&[r("a", Status::Escaped)], &[r("z", Status::Caught)]).unwrap_err();
        assert_eq!(
            e,
            vec!["entry `a` is missing from the PR's results".to_string()]
        );
    }

    fn retired(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn retired_entry_is_superseded_but_its_replacement_must_be_caught_by_both() {
        let ret = retired(&[("old", "new")]);
        // The old entry escapes on the PR side, as a swap allows: ok.
        let m = [r("old", Status::Caught), r("new", Status::Caught)];
        let p = [r("old", Status::Escaped), r("new", Status::Caught)];
        assert!(zoo_diff(&m, &p).is_err());
        let line = zoo_diff_retired(&m, &p, &ret).unwrap();
        assert!(line.ends_with("; 1 retired entries superseded"), "{line}");
        // The replacement must be caught by the PR's judge ...
        let p = [r("old", Status::Caught), r("new", Status::Escaped)];
        let e = zoo_diff_retired(&m, &p, &ret).unwrap_err();
        assert!(
            e.iter()
                .any(|x| x.contains("superseded by `new`")
                    && x.contains("the PR judge does not catch")),
            "{e:?}"
        );
        // ... and by main's judge.
        let m2 = [r("old", Status::Caught), r("new", Status::Escaped)];
        let p = [r("old", Status::Caught), r("new", Status::Caught)];
        let e = zoo_diff_retired(&m2, &p, &ret).unwrap_err();
        assert!(
            e.iter()
                .any(|x| x.contains("the main judge does not catch")),
            "{e:?}"
        );
        // A missing replacement result is not a catch.
        let e = zoo_diff_retired(&m, &[r("old", Status::Caught)], &ret).unwrap_err();
        assert!(e.iter().any(|x| x.contains("None")), "{e:?}");
        // Other entries are still compared.
        let m3 = [
            r("a", Status::Caught),
            r("old", Status::Caught),
            r("new", Status::Caught),
        ];
        let p3 = [
            r("a", Status::Escaped),
            r("old", Status::Escaped),
            r("new", Status::Caught),
        ];
        let e = zoo_diff_retired(&m3, &p3, &ret).unwrap_err();
        assert!(e.iter().any(|x| x.contains("entry `a`")), "{e:?}");
        assert!(!e.iter().any(|x| x.contains("entry `old`")), "{e:?}");
        // No retirements: exactly zoo_diff.
        assert_eq!(
            zoo_diff_retired(&m, &m, &retired(&[])).unwrap(),
            zoo_diff(&m, &m).unwrap()
        );
    }

    #[test]
    fn retired_chain_resolves_to_the_live_entry_and_cycles_terminate() {
        let ret = retired(&[("a", "b"), ("b", "c")]);
        assert_eq!(live_target(&ret, "a"), "c");
        assert_eq!(live_target(&ret, "c"), "c");
        assert_eq!(live_target(&ret, "zzz"), "zzz");
        let cyc = retired(&[("a", "b"), ("b", "a")]);
        let t = live_target(&cyc, "a");
        assert!(t == "a" || t == "b");
        // The chain's end is what must be caught.
        let m = [
            r("a", Status::Caught),
            r("b", Status::Caught),
            r("c", Status::Caught),
        ];
        let p = [
            r("a", Status::Escaped),
            r("b", Status::Escaped),
            r("c", Status::Caught),
        ];
        assert!(zoo_diff_retired(&m, &p, &ret).is_ok());
    }

    #[test]
    fn r7_ignores_retired_entries_only() {
        let rs = [r("old", Status::Escaped), r("x", Status::Escaped)];
        assert_eq!(r7_failures(&rs).len(), 2);
        let f = r7_failures_retired(&rs, &retired(&[("old", "new")]));
        assert_eq!(f.len(), 1);
        assert!(f[0].contains("`x`"), "{f:?}");
        let e = [r("old", Status::Error)];
        assert!(r7_failures_retired(&e, &retired(&[("old", "new")])).is_empty());
    }

    fn ids(xs: &[&str]) -> BTreeSet<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    fn ctl(id: &str) -> EntryResult {
        r(id, Status::ControlOk)
    }

    #[test]
    fn unknown_and_missing_ids_are_sorted_and_skip_what_they_are_told() {
        let rs = [
            r("z", Status::Caught),
            r("a", Status::Caught),
            r("y", Status::Caught),
        ];
        assert_eq!(unknown_ids(&rs, &ids(&["a"])), vec!["y", "z"]);
        assert!(unknown_ids(&rs, &ids(&["a", "y", "z"])).is_empty());
        let zoo = ids(&["a", "b", "c", "d"]);
        let skip = retired(&[("c", "d")]);
        assert_eq!(
            missing_ids(&[r("a", Status::Caught)], &zoo, &skip),
            vec!["b", "d"]
        );
        assert_eq!(
            missing_ids(&[r("a", Status::Caught)], &zoo, &BTreeMap::new()),
            vec!["b", "c", "d"]
        );
        assert!(
            missing_ids(
                &[
                    r("a", Status::Caught),
                    r("b", Status::Caught),
                    r("d", Status::Caught)
                ],
                &zoo,
                &skip
            )
            .is_empty()
        );
    }

    #[test]
    fn complete_diff_happy_paths_are_unchanged() {
        let zoo = ids(&["a", "k"]);
        let m = [r("a", Status::Caught), ctl("k")];
        let none = BTreeMap::new();
        assert_eq!(
            zoo_diff_complete(&m, &m, &zoo, &none).unwrap(),
            "zoo-diff: ok. main's judge catches 1/1, the PR's judge 1/1 (0 newly caught); none lost"
        );
        // A retired entry may be absent from the results; its replacement is checked.
        let zoo = ids(&["old", "new"]);
        let ret = retired(&[("old", "new")]);
        let m = [r("new", Status::Caught)];
        assert_eq!(
            zoo_diff_complete(&m, &m, &zoo, &ret).unwrap(),
            "zoo-diff: ok. main's judge catches 1/1, the PR's judge 1/1 (0 newly caught); none lost; 1 retired entries superseded"
        );
        // ... or present, and escaping on the PR side.
        let m = [r("old", Status::Caught), r("new", Status::Caught)];
        let p = [r("old", Status::Escaped), r("new", Status::Caught)];
        assert!(zoo_diff_complete(&m, &p, &zoo, &ret).is_ok());
    }

    #[test]
    fn complete_diff_refuses_missing_entries_on_either_side() {
        let zoo = ids(&["a", "b", "k"]);
        let none = BTreeMap::new();
        let full = [r("a", Status::Caught), r("b", Status::Escaped), ctl("k")];
        // Main's side is short: even a "none lost" diff over what it has must fail.
        let short = [r("a", Status::Caught)];
        let e = zoo_diff_complete(&short, &full, &zoo, &none).unwrap_err();
        assert_eq!(
            e,
            vec![
                "main judge: the results have no entry `b` of the zoo; zoo-diff fails closed"
                    .to_string(),
                "main judge: the results have no entry `k` of the zoo; zoo-diff fails closed"
                    .to_string(),
            ]
        );
        let e = zoo_diff_complete(&full, &short, &zoo, &none).unwrap_err();
        assert_eq!(
            e,
            vec![
                "PR judge: the results have no entry `b` of the zoo; zoo-diff fails closed"
                    .to_string(),
                "PR judge: the results have no entry `k` of the zoo; zoo-diff fails closed"
                    .to_string(),
            ]
        );
        // A missing control counts like any entry.
        let nok = [r("a", Status::Caught), r("b", Status::Escaped)];
        let e = zoo_diff_complete(&nok, &nok, &zoo, &none).unwrap_err();
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(
            e[0].starts_with("main judge: the results have no entry `k`"),
            "{e:?}"
        );
        assert!(
            e[1].starts_with("PR judge: the results have no entry `k`"),
            "{e:?}"
        );
    }

    #[test]
    fn complete_diff_refuses_entries_the_zoo_does_not_have() {
        let zoo = ids(&["a"]);
        let none = BTreeMap::new();
        let ok_side = [r("a", Status::Caught)];
        let extra = [r("a", Status::Caught), r("zz", Status::Caught)];
        let e = zoo_diff_complete(&extra, &ok_side, &zoo, &none).unwrap_err();
        assert_eq!(
            e,
            vec!["main judge: the results hold entry `zz`, which the zoo does not have; zoo-diff fails closed".to_string()]
        );
        let e = zoo_diff_complete(&ok_side, &extra, &zoo, &none).unwrap_err();
        assert_eq!(
            e,
            vec!["PR judge: the results hold entry `zz`, which the zoo does not have; zoo-diff fails closed".to_string()]
        );
    }

    #[test]
    fn complete_diff_still_needs_the_replacement_of_a_retired_entry() {
        let zoo = ids(&["old", "new"]);
        let ret = retired(&[("old", "new")]);
        // The replacement missing on the PR side: refused as a missing entry.
        let m = [r("new", Status::Caught)];
        let e = zoo_diff_complete(&m, &[r("old", Status::Caught)], &zoo, &ret).unwrap_err();
        assert_eq!(
            e,
            vec![
                "PR judge: the results have no entry `new` of the zoo; zoo-diff fails closed"
                    .to_string()
            ]
        );
        // A blocked control is an error status: refused by the ordinary diff.
        let zoo = ids(&["k"]);
        let e = zoo_diff_complete(
            &[r("k", Status::Error)],
            &[ctl("k")],
            &zoo,
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(e[0].starts_with("main judge: entry `k` errored"), "{e:?}");
    }
}
