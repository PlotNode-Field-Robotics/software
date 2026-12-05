//! The requirement tracer (stage 2 slice S2; D-009 item 9, D-164 #1).
//!
//! A test names the requirement it checks with a structured doc comment:
//!
//! ```text
//! /// satisfies: REQ-TOWER-0001 rev 2
//! ```
//!
//! It is read with `syn` from the tests the inventory sees (`rustsrc`, both
//! workspaces), never from an attribute macro. `locks/ids.lock` lists every
//! tag as `ID@rev <nextest binary id> <test name>`. `xtask ids-check`
//! (watch-only: not part of `ci-ok`) refuses:
//!
//! - `tracer-malformed`: a doc line that mentions `satisfies` and a colon but
//!   is not exactly `satisfies: <REQ ID> rev <N>` (`satisfies :`,
//!   `- satisfies:`, a backticked tag, a wrong letter case);
//! - `tracer-ambiguous`: the tagged test's (binary id, name) is held by more
//!   than one fn in the source (twins under different cfgs), so a passing
//!   result could belong to the other one;
//! - `tracer-conditional`: the tagged fn, or a module around it, carries a
//!   `cfg` other than plain `cfg(test)`, so whether it is built depends on
//!   the build;
//! - `tracer-ram-unclean`: `ram-check` has findings on `ram/` at the rev, so
//!   the IDs cannot be trusted;
//! - `tracer-phantom`: an ID that is not in `ram/`;
//! - `tracer-stale-rev`: a rev that is not the REQ's current rev;
//! - `tracer-req-not-live`: a REQ that is rejected, merged or tombstoned;
//! - `tracer-test-not-run`: a tagged test that did not run and pass in this
//!   run's evidence (cfg'd out, skipped, failed): it links nothing;
//! - `tracer-lock-stale`: `locks/ids.lock` differs from what the source says.

use crate::evidence::{TestResult, TestStatus};
use crate::ram;
use crate::rustsrc::TestFn;
use crate::util::truncate;
use std::collections::{BTreeMap, BTreeSet};

pub const LOCK: &str = "locks/ids.lock";
pub const MALFORMED: &str = "tracer-malformed";
pub const AMBIGUOUS: &str = "tracer-ambiguous";
pub const CONDITIONAL: &str = "tracer-conditional";
pub const RAM_UNCLEAN: &str = "tracer-ram-unclean";
pub const PHANTOM: &str = "tracer-phantom";
pub const STALE_REV: &str = "tracer-stale-rev";
pub const NOT_LIVE: &str = "tracer-req-not-live";
pub const NOT_RUN: &str = "tracer-test-not-run";
pub const LOCK_STALE: &str = "tracer-lock-stale";

const HEADER: &str = "\
# The requirement tags (D-009, D-164). One tag per line:
# `<REQ ID>@<rev> <nextest binary id> <test name>`, sorted.
# Generated from the `/// satisfies: <ID> rev <N>` doc comments on tests by
# `xtask ids-lock`; `xtask ids-check` compares it with the source. Any change
# to this file is a protected change (locks/): it needs a FLYNN KEY card.
";

/// One well-formed tag on one test.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tag {
    pub id: String,
    pub rev: u32,
    pub binary: String,
    pub test: String,
    pub file: String,
    /// The test is made by a `cases` attribute (D-153): see [`outcome`].
    pub cases: bool,
}

/// `satisfies: <REQ ID> rev <N>`, exactly: single spaces, a REQ ID, a rev of
/// 1 or more written without leading zeros.
pub fn parse_tag(line: &str) -> Result<(String, u32), String> {
    let parts: Vec<&str> = line.split(' ').collect();
    let &["satisfies:", id, "rev", n] = parts.as_slice() else {
        return Err("want `satisfies: <REQ ID> rev <N>`".into());
    };
    if ram::id_kind(id) != Some(ram::Kind::Req) {
        return Err(format!("`{}` is not a REQ ID", truncate(id, 40)));
    }
    let rev = match n.parse::<u32>() {
        Ok(r) if r >= 1 && n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0') => r,
        _ => return Err(format!("`{}` is not a rev (1 or more)", truncate(n, 20))),
    };
    Ok((id.to_string(), rev))
}

/// Every tag on the given tests (sorted, unique) and a message for every line
/// that starts `satisfies:` but does not parse.
pub fn collect(tests: &[TestFn]) -> (Vec<Tag>, Vec<String>) {
    let mut held: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for t in tests {
        *held
            .entry((t.binary.as_str(), t.name.as_str()))
            .or_insert(0) += 1;
    }
    let mut tags = BTreeSet::new();
    let mut bad = vec![];
    for t in tests.iter().filter(|t| !t.satisfies.is_empty()) {
        let at = format!("{}: {}", truncate(&t.file, 120), truncate(&t.name, 120));
        if held[&(t.binary.as_str(), t.name.as_str())] > 1 {
            bad.push(format!(
                "{AMBIGUOUS}: {at}: more than one fn is named {} in {} (twins under different cfgs?); a result could belong to the other",
                truncate(&t.name, 120),
                truncate(&t.binary, 80)
            ));
            continue;
        }
        if t.conditional {
            bad.push(format!(
                "{CONDITIONAL}: {at}: the fn or a module around it carries a cfg other than `cfg(test)`; tag a test that is always built"
            ));
            continue;
        }
        for line in &t.satisfies {
            match parse_tag(line) {
                Ok((id, rev)) => {
                    tags.insert(Tag {
                        id,
                        rev,
                        binary: t.binary.clone(),
                        test: t.name.clone(),
                        file: t.file.clone(),
                        cases: t.cases,
                    });
                }
                Err(why) => bad.push(format!(
                    "{MALFORMED}: {at}: {why}: `{}`",
                    truncate(line, 120)
                )),
            }
        }
    }
    bad.sort();
    (tags.into_iter().collect(), bad)
}

/// A `ram-check` finding is a tracer refusal: tags are judged against IDs
/// that must first be sound.
pub fn ram_errors(rep: &ram::Report) -> Vec<String> {
    rep.findings
        .iter()
        .map(|f| format!("{RAM_UNCLEAN}: {f}"))
        .collect()
}

/// The text of `locks/ids.lock`: the same bytes for the same tags.
pub fn format_lock(tags: &[Tag]) -> String {
    let lines: BTreeSet<String> = tags
        .iter()
        .map(|t| format!("{}@{} {} {}", t.id, t.rev, t.binary, t.test))
        .collect();
    let mut s = HEADER.to_string();
    for l in lines {
        s.push_str(&l);
        s.push('\n');
    }
    s
}

/// How the evidence sees a tagged test: `None` if it never ran. A `cases`
/// test (D-153) is one test per case, named like the fn or under a module
/// named like it; it passed when at least one ran and every one passed.
pub fn outcome(results: &[TestResult], tag: &Tag) -> Option<TestStatus> {
    let under = format!("{}::", tag.test);
    let mut seen = results
        .iter()
        .filter(|r| {
            r.binary == tag.binary
                && (r.name == tag.test || (tag.cases && r.name.starts_with(&under)))
        })
        .map(|r| r.status);
    let first = seen.next()?;
    Some(
        std::iter::once(first)
            .chain(seen)
            .find(|s| *s != TestStatus::Passed)
            .unwrap_or(TestStatus::Passed),
    )
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub errors: Vec<String>,
    /// The tags that link: `(ID, rev, binary id, test name)`.
    pub linked: Vec<(String, u32, String, String)>,
}

/// Judge every tag against the RAM items and this run's evidence. A tag
/// links only when its ID exists, its rev is current, the REQ is live and the
/// test ran and passed.
pub fn check(
    tags: &[Tag],
    malformed: &[String],
    items: &BTreeMap<String, ram::Item>,
    results: &[TestResult],
) -> Report {
    let mut rep = Report {
        errors: malformed.to_vec(),
        linked: vec![],
    };
    for t in tags {
        let at = format!(
            "{}: {}: {} rev {}",
            truncate(&t.file, 120),
            truncate(&t.test, 120),
            t.id,
            t.rev
        );
        let Some(item) = items.get(&t.id) else {
            rep.errors
                .push(format!("{PHANTOM}: {at}: no such ID in ram/"));
            continue;
        };
        if item.kind != ram::Kind::Req {
            rep.errors
                .push(format!("{PHANTOM}: {at}: that ID is not a REQ"));
            continue;
        }
        if item.rev != t.rev {
            rep.errors.push(format!(
                "{STALE_REV}: {at}: the current rev is {}; re-read the REQ and re-tag the test",
                item.rev
            ));
            continue;
        }
        if !item.state.is_live() {
            rep.errors.push(format!(
                "{NOT_LIVE}: {at}: the REQ is {}",
                item.state.name()
            ));
            continue;
        }
        match outcome(results, t) {
            Some(TestStatus::Passed) => {
                rep.linked
                    .push((t.id.clone(), t.rev, t.binary.clone(), t.test.clone()));
            }
            Some(s) => rep.errors.push(format!(
                "{NOT_RUN}: {at}: the test did not pass in this run ({s:?}), so it links nothing"
            )),
            None => rep.errors.push(format!(
                "{NOT_RUN}: {at}: the test did not run in this run (cfg'd out or not compiled?), so it links nothing"
            )),
        }
    }
    rep
}

/// `committed` (None: the file is missing) must be exactly what the tags
/// generate.
pub fn lock_errors(committed: Option<&str>, tags: &[Tag]) -> Vec<String> {
    let want = format_lock(tags);
    match committed {
        None => vec![format!(
            "{LOCK_STALE}: {LOCK} is missing; write it with `xtask ids-lock`"
        )],
        Some(c) if c != want => vec![format!(
            "{LOCK_STALE}: {LOCK} differs from the tags in the source; regenerate it with `xtask ids-lock`"
        )],
        Some(_) => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rustsrc::{self, tests::tree};

    fn tf(binary: &str, name: &str, lines: &[&str], cases: bool) -> TestFn {
        TestFn {
            binary: binary.into(),
            name: name.into(),
            package: binary.split("::").next().unwrap().into(),
            file: "crates/demo/src/lib.rs".into(),
            hash: "0".into(),
            cases,
            satisfies: lines.iter().map(|s| s.to_string()).collect(),
            conditional: false,
        }
    }

    fn res(binary: &str, name: &str, status: TestStatus) -> TestResult {
        TestResult {
            binary: binary.into(),
            name: name.into(),
            status,
        }
    }

    fn item(kind: ram::Kind, state: ram::State, rev: u32) -> ram::Item {
        ram::Item {
            kind,
            state,
            rev,
            text_hash: [0; 32],
            from: vec![],
            covers: vec![],
            test: None,
            reason: None,
            review: None,
            created: 0,
        }
    }

    fn items(rev: u32, state: ram::State) -> BTreeMap<String, ram::Item> {
        let mut m = BTreeMap::new();
        m.insert(
            "REQ-DEMO-0001".to_string(),
            item(ram::Kind::Req, state, rev),
        );
        m.insert(
            "IDEA-DEMO-0001".to_string(),
            item(ram::Kind::Idea, ram::State::Accepted, 1),
        );
        m
    }

    fn one_tag(rev: u32) -> Vec<Tag> {
        let line = format!("satisfies: REQ-DEMO-0001 rev {rev}");
        collect(&[tf("demo", "tests::t", &[&line], false)]).0
    }

    fn passed() -> Vec<TestResult> {
        vec![res("demo", "tests::t", TestStatus::Passed)]
    }

    #[test]
    fn parse_tag_accepts_only_the_exact_shape() {
        assert_eq!(
            parse_tag("satisfies: REQ-TOWER-0007 rev 2"),
            Ok(("REQ-TOWER-0007".to_string(), 2))
        );
        assert_eq!(
            parse_tag("satisfies: REQ-A1-0001 rev 10"),
            Ok(("REQ-A1-0001".to_string(), 10))
        );
        for bad in [
            "satisfies: REQ-TOWER-0007",
            "satisfies: REQ-TOWER-0007 rev",
            "satisfies: REQ-TOWER-0007 rev 0",
            "satisfies: REQ-TOWER-0007 rev 02",
            "satisfies: REQ-TOWER-0007 rev -1",
            "satisfies: REQ-TOWER-0007 rev +1",
            "satisfies: REQ-TOWER-0007 rev two",
            "satisfies: REQ-TOWER-0007 rev 99999999999",
            "satisfies: REQ-TOWER-0007 rev 1 extra",
            "satisfies: REQ-TOWER-0007  rev 1",
            "satisfies:  REQ-TOWER-0007 rev 1",
            "satisfies: REQ-TOWER-0007 REV 1",
            "satisfies: REQ-TOWER-0007@1",
            "satisfies: REQ-TOWER-007 rev 1",
            "satisfies: TEST-TOWER-0007 rev 1",
            "satisfies: IDEA-TOWER-0007 rev 1",
            "satisfies: D-164 rev 1",
            "satisfies: rev 1",
            "satisfies:",
            "Satisfies: REQ-TOWER-0007 rev 1",
            "satisfies : REQ-TOWER-0007 rev 1",
        ] {
            assert!(parse_tag(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn collect_sorts_dedups_and_reports_every_bad_line() {
        let tests = [
            tf(
                "demo",
                "tests::b",
                &[
                    "satisfies: REQ-DEMO-0002 rev 1",
                    "satisfies: REQ-DEMO-0001 rev 1",
                    "satisfies: REQ-DEMO-0001 rev 1",
                ],
                false,
            ),
            tf("demo", "tests::a", &["satisfies: nonsense"], true),
        ];
        let (tags, bad) = collect(&tests);
        let names: Vec<(&str, u32, &str)> = tags
            .iter()
            .map(|t| (t.id.as_str(), t.rev, t.test.as_str()))
            .collect();
        assert_eq!(
            names,
            vec![
                ("REQ-DEMO-0001", 1, "tests::b"),
                ("REQ-DEMO-0002", 1, "tests::b")
            ]
        );
        assert_eq!(bad.len(), 1);
        assert!(
            bad[0].starts_with(
                "tracer-malformed: crates/demo/src/lib.rs: tests::a: want `satisfies: <REQ ID> rev <N>`: `satisfies: nonsense`"
            ),
            "{}",
            bad[0]
        );
    }

    #[test]
    fn lock_lines_are_sorted_unique_and_stable() {
        let tests = [
            tf("demo::cli", "z", &["satisfies: REQ-DEMO-0002 rev 3"], false),
            tf(
                "demo",
                "tests::a",
                &[
                    "satisfies: REQ-DEMO-0002 rev 3",
                    "satisfies: REQ-DEMO-0001 rev 1",
                ],
                false,
            ),
        ];
        let (tags, _) = collect(&tests);
        let lock = format_lock(&tags);
        assert!(lock.starts_with(HEADER));
        assert_eq!(
            &lock[HEADER.len()..],
            "REQ-DEMO-0001@1 demo tests::a\nREQ-DEMO-0002@3 demo tests::a\nREQ-DEMO-0002@3 demo::cli z\n"
        );
        // Another order and a repeat give the same bytes.
        let mut again = tags.clone();
        again.reverse();
        again.push(again[0].clone());
        assert_eq!(format_lock(&again), lock);
        assert_eq!(format_lock(&[]), HEADER);
    }

    #[test]
    fn a_tag_on_a_passing_test_of_a_current_req_links() {
        let r = check(&one_tag(1), &[], &items(1, ram::State::Accepted), &passed());
        assert_eq!(r.errors, Vec::<String>::new());
        assert_eq!(
            r.linked,
            vec![("REQ-DEMO-0001".into(), 1, "demo".into(), "tests::t".into())]
        );
        // Every live state links; the other states do not.
        for s in [ram::State::Proposed, ram::State::Deferred] {
            let r = check(&one_tag(1), &[], &items(1, s), &passed());
            assert_eq!(r.linked.len(), 1, "{s:?}");
        }
    }

    #[test]
    fn a_phantom_id_is_refused() {
        let tags = collect(&[tf(
            "demo",
            "tests::t",
            &["satisfies: REQ-DEMO-0009 rev 1"],
            false,
        )])
        .0;
        let r = check(&tags, &[], &items(1, ram::State::Accepted), &passed());
        assert!(r.linked.is_empty());
        assert_eq!(
            r.errors,
            vec![
                "tracer-phantom: crates/demo/src/lib.rs: tests::t: REQ-DEMO-0009 rev 1: no such ID in ram/"
                    .to_string()
            ]
        );
        // An ID of another kind is no REQ either.
        let mut m = items(1, ram::State::Accepted);
        m.insert(
            "REQ-DEMO-0003".into(),
            item(ram::Kind::Idea, ram::State::Accepted, 1),
        );
        let tags = collect(&[tf(
            "demo",
            "tests::t",
            &["satisfies: REQ-DEMO-0003 rev 1"],
            false,
        )])
        .0;
        let r = check(&tags, &[], &m, &passed());
        assert!(r.linked.is_empty());
        assert!(
            r.errors[0].contains("that ID is not a REQ"),
            "{:?}",
            r.errors
        );
    }

    #[test]
    fn a_stale_rev_is_refused_in_both_directions() {
        for tag_rev in [1, 3] {
            let r = check(
                &one_tag(tag_rev),
                &[],
                &items(2, ram::State::Accepted),
                &passed(),
            );
            assert!(r.linked.is_empty(), "rev {tag_rev}");
            assert_eq!(r.errors.len(), 1);
            assert!(
                r.errors[0].starts_with("tracer-stale-rev: ")
                    && r.errors[0].contains(&format!(
                        "REQ-DEMO-0001 rev {tag_rev}: the current rev is 2"
                    )),
                "{}",
                r.errors[0]
            );
        }
    }

    #[test]
    fn a_dead_req_does_not_link() {
        for s in [
            ram::State::Rejected,
            ram::State::MergedInto,
            ram::State::Tombstoned,
        ] {
            let r = check(&one_tag(1), &[], &items(1, s), &passed());
            assert!(r.linked.is_empty(), "{s:?}");
            assert_eq!(r.errors.len(), 1);
            assert!(
                r.errors[0].starts_with("tracer-req-not-live: ")
                    && r.errors[0].ends_with(&format!("the REQ is {}", s.name())),
                "{}",
                r.errors[0]
            );
        }
    }

    #[test]
    fn a_test_that_did_not_run_or_pass_links_nothing() {
        let live = items(1, ram::State::Accepted);
        let none = check(&one_tag(1), &[], &live, &[]);
        assert!(none.linked.is_empty());
        assert!(
            none.errors[0].starts_with("tracer-test-not-run: ")
                && none.errors[0].contains("did not run in this run"),
            "{:?}",
            none.errors
        );
        // Another test's result, or the same name in another binary, is not it.
        let other = [
            res("demo", "tests::other", TestStatus::Passed),
            res("demo::cli", "tests::t", TestStatus::Passed),
        ];
        let r = check(&one_tag(1), &[], &live, &other);
        assert!(r.linked.is_empty());
        assert_eq!(r.errors.len(), 1);
        assert!(
            r.errors[0].starts_with("tracer-test-not-run: "),
            "{:?}",
            r.errors
        );
        for s in [TestStatus::Failed, TestStatus::Skipped, TestStatus::NotRun] {
            let r = check(&one_tag(1), &[], &live, &[res("demo", "tests::t", s)]);
            assert!(r.linked.is_empty(), "{s:?}");
            assert!(
                r.errors[0].contains(&format!("did not pass in this run ({s:?})")),
                "{:?}",
                r.errors
            );
        }
    }

    #[test]
    fn malformed_lines_are_carried_into_the_report() {
        let (tags, bad) = collect(&[tf("demo", "tests::t", &["satisfies: x"], false)]);
        let r = check(&tags, &bad, &items(1, ram::State::Accepted), &passed());
        assert_eq!(r.errors, bad);
        assert_eq!(r.errors.len(), 1);
    }

    #[test]
    fn a_cases_test_links_when_every_case_passed() {
        let tags = collect(&[tf("demo", "t", &["satisfies: REQ-DEMO-0001 rev 1"], true)]).0;
        let live = items(1, ram::State::Accepted);
        let ok = [
            res("demo", "t::case_1", TestStatus::Passed),
            res("demo", "t::case_2", TestStatus::Passed),
        ];
        assert_eq!(check(&tags, &[], &live, &ok).linked.len(), 1);
        let one_bad = [
            res("demo", "t::case_1", TestStatus::Passed),
            res("demo", "t::case_2", TestStatus::Failed),
        ];
        assert!(check(&tags, &[], &live, &one_bad).linked.is_empty());
        assert!(check(&tags, &[], &live, &[]).linked.is_empty());
        // A plain test does not take its neighbours' results under `name::`.
        let plain = collect(&[tf("demo", "t", &["satisfies: REQ-DEMO-0001 rev 1"], false)]).0;
        assert!(check(&plain, &[], &live, &ok).linked.is_empty());
    }

    #[test]
    fn the_lock_must_match_the_source_byte_for_byte() {
        let tags = one_tag(1);
        let good = format_lock(&tags);
        assert!(lock_errors(Some(&good), &tags).is_empty());
        let missing = lock_errors(None, &tags);
        assert_eq!(missing.len(), 1);
        assert!(missing[0].starts_with("tracer-lock-stale: locks/ids.lock is missing"));
        let off = lock_errors(Some(&format!("{good}\n")), &tags);
        assert_eq!(off.len(), 1);
        assert!(off[0].starts_with("tracer-lock-stale: locks/ids.lock differs"));
        assert_eq!(lock_errors(Some(&format_lock(&[])), &tags).len(), 1);
    }

    const MANIFEST: &str = "[package]\nname = \"demo\"\nversion = \"0.0.0\"\nedition = \"2021\"\n";
    const SRC: &str = "\
pub fn f() {}
#[cfg(test)]
mod tests {
    /// satisfies: REQ-DEMO-0001 rev 1
    /// satisfies: REQ-DEMO-0002 rev 4
    #[test]
    fn linked() {}

    /// Plain prose that mentions nothing.
    #[test]
    fn untagged() {}

    /// satisfies: REQ-DEMO-0001
    #[test]
    fn broken_tag() {}

    /** satisfies: REQ-DEMO-0003 rev 1 */
    #[test]
    fn block_comment() {}

    #[doc = \" SATISFIES: REQ-DEMO-0004 rev 1\"]
    #[test]
    fn attribute_form() {}
}
/// satisfies: REQ-DEMO-0005 rev 1
pub fn not_a_test() {}
";

    fn scanned(src: &str) -> rustsrc::Scan {
        rustsrc::scan(&tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", src),
        ]))
        .unwrap()
    }

    #[test]
    fn the_scan_hands_over_the_tag_lines_of_every_test() {
        let s = scanned(SRC);
        let got: Vec<(&str, Vec<&str>)> = s
            .tests
            .iter()
            .map(|t| {
                (
                    t.name.as_str(),
                    t.satisfies.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "tests::attribute_form",
                    vec!["SATISFIES: REQ-DEMO-0004 rev 1"]
                ),
                (
                    "tests::block_comment",
                    vec!["satisfies: REQ-DEMO-0003 rev 1"]
                ),
                ("tests::broken_tag", vec!["satisfies: REQ-DEMO-0001"]),
                (
                    "tests::linked",
                    vec![
                        "satisfies: REQ-DEMO-0001 rev 1",
                        "satisfies: REQ-DEMO-0002 rev 4"
                    ]
                ),
                ("tests::untagged", vec![]),
            ]
        );
    }

    #[test]
    fn a_tag_on_code_that_is_no_test_is_not_read() {
        let s = scanned(SRC);
        let (tags, _) = collect(&s.tests);
        assert!(tags.iter().all(|t| t.id != "REQ-DEMO-0005"), "{tags:?}");
    }

    /// The same source gives the same lock, byte for byte, however often it
    /// is regenerated, and a product test is read like a gate test.
    #[test]
    fn ids_lock_regenerates_byte_identical_from_both_workspaces() {
        let gate_manifest = MANIFEST;
        let product_manifest =
            "[package]\nname = \"pdemo\"\nversion = \"0.0.0\"\nedition = \"2021\"\n";
        let files = [
            ("crates/demo/Cargo.toml", gate_manifest),
            ("crates/demo/src/lib.rs", SRC),
            ("flynnos/crates/pdemo/Cargo.toml", product_manifest),
            (
                "flynnos/crates/pdemo/src/lib.rs",
                "/// satisfies: REQ-DEMO-0001 rev 1\n#[test]\nfn holds() {}\n",
            ),
            (crate::rustsrc::testattr::LIST, "builtin doc\n"),
        ];
        let first = {
            let s = rustsrc::scan(&tree(&files)).unwrap();
            let (tags, bad) = collect(&s.tests);
            // The wrongly cased tag and the one without a rev are refused.
            assert_eq!(bad.len(), 2, "{bad:?}");
            format_lock(&tags)
        };
        for _ in 0..3 {
            let s = rustsrc::scan(&tree(&files)).unwrap();
            assert_eq!(format_lock(&collect(&s.tests).0), first);
        }
        assert_eq!(
            &first[HEADER.len()..],
            "REQ-DEMO-0001@1 demo tests::linked\nREQ-DEMO-0001@1 pdemo holds\nREQ-DEMO-0002@4 demo tests::linked\nREQ-DEMO-0003@1 demo tests::block_comment\n"
        );
    }

    /// A test that is cfg'd out of the build is in the source (so the lock
    /// lists it) but never in the evidence, so it links nothing.
    #[test]
    fn a_cfg_d_out_test_is_in_the_lock_but_links_nothing() {
        let src = "\
#[cfg(test)]
mod tests {
    /// satisfies: REQ-DEMO-0001 rev 1
    #[test]
    fn live() {}

    /// satisfies: REQ-DEMO-0001 rev 1
    #[cfg(feature = \"never\")]
    #[test]
    fn gone() {}
}
";
        let s = scanned(src);
        let (tags, bad) = collect(&s.tests);
        // `gone` is built only under a feature: its tag is refused outright.
        assert_eq!(bad.len(), 1, "{bad:?}");
        assert!(
            bad[0].starts_with("tracer-conditional: ") && bad[0].contains("tests::gone"),
            "{}",
            bad[0]
        );
        assert_eq!(tags.len(), 1);
        // The run compiled only `live`.
        let run = [res("demo", "tests::live", TestStatus::Passed)];
        let r = check(&tags, &[], &items(1, ram::State::Accepted), &run);
        assert_eq!(
            r.linked,
            vec![(
                "REQ-DEMO-0001".into(),
                1,
                "demo".into(),
                "tests::live".into()
            )]
        );
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    }

    fn first_tests(src: &str) -> (Vec<Tag>, Vec<String>) {
        collect(&scanned(src).tests)
    }

    /// Near misses are reported, never silently dropped (a dropped tag would
    /// look like a test that satisfies nothing, and a "fixed" one would link).
    #[test]
    fn near_misses_are_malformed_and_prose_is_left_alone() {
        let src = "\
#[cfg(test)]
mod tests {
    /// satisfies : REQ-DEMO-0001 rev 1
    #[test]
    fn space_before_colon() {}

    /// - satisfies: REQ-DEMO-0001 rev 1
    #[test]
    fn list_item() {}

    /// `satisfies: REQ-DEMO-0001 rev 1`
    #[test]
    fn backticked() {}

    /// Satisfies: REQ-DEMO-0001 rev 1
    #[test]
    fn capital() {}

    /// This test satisfies the rule about parsing.
    #[test]
    fn prose() {}
}
";
        let (tags, bad) = first_tests(src);
        assert!(tags.is_empty(), "{tags:?}");
        assert_eq!(bad.len(), 4, "{bad:?}");
        for (b, name) in
            bad.iter()
                .zip(["backticked", "capital", "list_item", "space_before_colon"])
        {
            assert!(
                b.starts_with(&format!(
                    "tracer-malformed: crates/demo/src/lib.rs: tests::{name}: "
                )),
                "{b}"
            );
        }
    }

    #[test]
    fn a_twin_fn_makes_the_tag_ambiguous() {
        let src = "\
#[cfg(test)]
mod tests {
    /// satisfies: REQ-DEMO-0001 rev 1
    #[test]
    fn t() {}

    #[cfg(unix)]
    #[test]
    fn t() {}
}
";
        let (tags, bad) = first_tests(src);
        assert!(tags.is_empty(), "{tags:?}");
        assert_eq!(bad.len(), 1, "{bad:?}");
        assert!(
            bad[0].starts_with("tracer-ambiguous: crates/demo/src/lib.rs: tests::t: "),
            "{}",
            bad[0]
        );
    }

    #[test]
    fn a_twin_test_module_makes_the_tag_ambiguous() {
        let src = "\
#[cfg(test)]
mod tests {
    /// satisfies: REQ-DEMO-0001 rev 1
    #[test]
    fn t() {}
}
#[cfg(test)]
mod tests {
    #[test]
    fn t() {}
}
";
        let (tags, bad) = first_tests(src);
        assert!(tags.is_empty(), "{tags:?}");
        assert_eq!(bad.len(), 1, "{bad:?}");
        assert!(bad[0].starts_with("tracer-ambiguous: "), "{}", bad[0]);
        // The same names with no tag on either are nobody's business.
        let (tags, bad) = first_tests(&src.replace("    /// satisfies: REQ-DEMO-0001 rev 1\n", ""));
        assert!((tags.is_empty() && bad.is_empty()), "{tags:?} {bad:?}");
    }

    #[test]
    fn a_cfg_on_the_fn_or_a_module_around_it_refuses_the_tag() {
        let on_fn = "\
#[cfg(test)]
mod tests {
    /// satisfies: REQ-DEMO-0001 rev 1
    #[cfg(unix)]
    #[test]
    fn t() {}
}
";
        let on_mod = "\
#[cfg(feature = \"x\")]
mod tests {
    /// satisfies: REQ-DEMO-0001 rev 1
    #[test]
    fn t() {}
}
";
        let deep = "\
mod outer {
    #[cfg(all(test, unix))]
    mod tests {
        /// satisfies: REQ-DEMO-0001 rev 1
        #[test]
        fn t() {}
    }
}
";
        for src in [on_fn, on_mod, deep] {
            let (tags, bad) = first_tests(src);
            assert!(tags.is_empty(), "{src}: {tags:?}");
            assert_eq!(bad.len(), 1, "{src}: {bad:?}");
            assert!(bad[0].starts_with("tracer-conditional: "), "{}", bad[0]);
        }
        // Plain cfg(test) around it is the normal case.
        let plain = "#[cfg(test)]\nmod tests {\n    /// satisfies: REQ-DEMO-0001 rev 1\n    #[test]\n    fn t() {}\n}\n";
        let (tags, bad) = first_tests(plain);
        assert!(bad.is_empty(), "{bad:?}");
        assert_eq!(tags.len(), 1);
    }

    /// The lock does not depend on the order files or tests are found in.
    #[test]
    fn the_lock_is_the_same_from_a_shuffled_independently_built_scan() {
        let files = [
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", SRC),
            (
                "crates/other/Cargo.toml",
                "[package]\nname = \"other\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
            ),
            (
                "crates/other/src/lib.rs",
                "/// satisfies: REQ-DEMO-0009 rev 2\n#[test]\nfn z() {}\n/// satisfies: REQ-DEMO-0008 rev 1\n#[test]\nfn a() {}\n",
            ),
        ];
        let mut reversed = files;
        reversed.reverse();
        let a = rustsrc::scan(&tree(&files)).unwrap();
        let b = rustsrc::scan(&tree(&reversed)).unwrap();
        let mut shuffled = b.tests.clone();
        shuffled.reverse();
        shuffled.rotate_left(2);
        let want = format_lock(&collect(&a.tests).0);
        assert_eq!(format_lock(&collect(&b.tests).0), want);
        assert_eq!(format_lock(&collect(&shuffled).0), want);
        assert!(want.contains("REQ-DEMO-0008@1 other a\n"), "{want}");
    }

    #[test]
    fn a_ram_finding_is_a_tracer_refusal() {
        let mut rep = ram::Report::default();
        assert!(ram_errors(&rep).is_empty());
        rep.findings.push(ram::Finding {
            rule: ram::CHAIN,
            file: "000001-REQ-DEMO-0001.ram".into(),
            msg: "prev is wrong".into(),
        });
        assert_eq!(
            ram_errors(&rep),
            vec!["tracer-ram-unclean: ram-chain: ram/000001-REQ-DEMO-0001.ram: prev is wrong"]
        );
    }
}
