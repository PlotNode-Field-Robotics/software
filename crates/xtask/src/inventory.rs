//! The test inventory (`locks/tests.lock`, D-009: blocking verdicts are
//! state-based, never counts). The judge parses test names from the Rust
//! source of main and of the PR (`rustsrc`, git data only) and compares
//! them with the committed inventory:
//!
//! - `test-removed`: a test that must exist is gone from the PR tree. Every
//!   test in main's source, main's lock and the PR's lock must still exist,
//!   except tests whose lines the PR removes from `locks/tests.lock` (a
//!   protected path: the guard job requires a FLYNN KEY card for it).
//! - `test-not-run`: every test in the PR's source must appear as passed in
//!   the tests-run evidence (nextest list + JUnit), by name. A test that the
//!   source holds but the run never compiled (cfg'd out, `test = false`,
//!   `autotests = false`, ...) or skipped or failed is refused.
//!
//!   A product test made by a `cases` attribute (D-153, `rstest`,
//!   `test_case`) is one inventory line, the fn's name; the run must hold
//!   at least one test of that name or under it (`name::..`), all passed.
//!
//! The inventory is active once main has `locks/tests.lock`.

use crate::evidence::{TestResult, TestStatus};
use crate::rustsrc::TestFn;
use crate::util::truncate;
use std::collections::{BTreeMap, BTreeSet};

pub const LOCK: &str = "locks/tests.lock";
pub const TEST_REMOVED: &str = "test-removed";
pub const TEST_NOT_RUN: &str = "test-not-run";

/// (nextest binary id, test name).
pub type TestId = (String, String);

const HEADER: &str = "\
# The test inventory (D-009). One test per line: `<nextest binary id> <test name>`.
# Generated from the Rust source by `xtask inventory`; the judge refuses a PR
# whose tree lacks a test listed here (rule test-removed). Any change to this
# file is a protected change (locks/): it needs a FLYNN KEY card.
";

pub fn parse_lock(text: &str) -> Result<BTreeSet<TestId>, String> {
    let mut out = BTreeSet::new();
    for (n, l) in text.lines().enumerate() {
        let l = l.trim_end();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let bad = || format!("{LOCK}:{}: want `<binary id> <test name>`", n + 1);
        let (b, t) = l.split_once(' ').ok_or_else(bad)?;
        if b.is_empty() || t.is_empty() || t.contains(char::is_whitespace) {
            return Err(bad());
        }
        if !out.insert((b.to_string(), t.to_string())) {
            return Err(format!("{LOCK}:{}: duplicate entry", n + 1));
        }
    }
    Ok(out)
}

pub fn format_lock(tests: &[TestFn]) -> String {
    let set: BTreeSet<TestId> = tests
        .iter()
        .map(|t| (t.binary.clone(), t.name.clone()))
        .collect();
    let mut s = HEADER.to_string();
    for (b, t) in set {
        s.push_str(&format!("{b} {t}\n"));
    }
    s
}

pub struct Input<'a> {
    /// main's lock (None: inventory not active yet).
    pub base_lock: Option<&'a BTreeSet<TestId>>,
    /// the PR's lock.
    pub head_lock: Option<&'a BTreeSet<TestId>>,
    pub base_tests: &'a [TestFn],
    pub head_tests: &'a [TestFn],
    /// The tests-run evidence (list + JUnit, combined).
    pub results: &'a [TestResult],
    /// Only these packages (None: all).
    pub packages: Option<&'a BTreeSet<String>>,
}

pub struct Report {
    pub errors: Vec<String>,
    pub notes: Vec<String>,
}

fn package_of(binary: &str) -> &str {
    binary.split("::").next().unwrap_or(binary)
}

pub fn check(i: &Input) -> Report {
    let mut errors = vec![];
    let mut notes = vec![];
    let in_scope = |b: &str| i.packages.is_none_or(|p| p.contains(package_of(b)));
    let head: BTreeSet<TestId> = i
        .head_tests
        .iter()
        .map(|t| (t.binary.clone(), t.name.clone()))
        .collect();

    match (i.base_lock, i.head_lock) {
        (None, _) => notes.push(format!(
            "inventory not active: main has no {LOCK} (stage-0 base)"
        )),
        (Some(_), None) => errors.push(format!(
            "{TEST_REMOVED}: {LOCK} is missing from the PR tree (test removed from the inventory without a lock)"
        )),
        (Some(base_lock), Some(head_lock)) => {
            // Required: every test on main (source and lock) and every test
            // the PR's lock lists, minus only the lines the PR explicitly
            // removes from the lock (a protected, weakening change the card
            // shows). An append to the lock frees nothing (review P4: an
            // appended line must not hide a deleted unlisted test).
            let removed: BTreeSet<&TestId> = base_lock.difference(head_lock).collect();
            let mut required: BTreeMap<TestId, &str> = BTreeMap::new();
            for t in i.base_tests {
                required.insert((t.binary.clone(), t.name.clone()), "present on main");
            }
            for t in base_lock {
                required.insert(t.clone(), "listed in locks/tests.lock");
            }
            for t in head_lock {
                required.insert(t.clone(), "listed in the PR's locks/tests.lock");
            }
            required.retain(|t, _| !removed.contains(t));
            if !removed.is_empty() {
                notes.push(format!(
                    "this PR removes {} line(s) from {LOCK} (protected, weakening: needs a FLYNN KEY card); those tests may go",
                    removed.len()
                ));
            }
            let gone: Vec<(&TestId, &&str)> = required
                .iter()
                .filter(|(t, _)| in_scope(&t.0) && !head.contains(*t))
                .collect();
            for ((b, t), why) in gone.iter().take(50) {
                errors.push(format!(
                    "{TEST_REMOVED}: test removed: {} {} ({why}); removing a test needs a FLYNN KEY card on a locks/tests.lock change",
                    truncate(b, 80),
                    truncate(t, 160)
                ));
            }
            if gone.len() > 50 {
                errors.push(format!(
                    "{TEST_REMOVED}: ... and {} more tests removed",
                    gone.len() - 50
                ));
            }
            let fresh = head
                .iter()
                .filter(|t| in_scope(&t.0) && !head_lock.contains(*t))
                .count();
            if fresh > 0 {
                notes.push(format!(
                    "{fresh} test(s) not yet in {LOCK} (kept by main's tree from the next PR on; refresh the lock with `xtask inventory` in a carded PR)"
                ));
            }
        }
    }

    // Name match: every test in the PR's source passed in the evidence.
    let status: BTreeMap<(&str, &str), TestStatus> = i
        .results
        .iter()
        .map(|r| ((r.binary.as_str(), r.name.as_str()), r.status))
        .collect();
    // D-153 (product code): a test made by a `cases` attribute runs as one
    // test per case, named like the fn or under a module named like the fn
    // (`name::case_1`). It passed when at least one such test ran and none
    // of them did anything but pass.
    let cases: BTreeSet<(&str, &str)> = i
        .head_tests
        .iter()
        .filter(|t| t.cases)
        .map(|t| (t.binary.as_str(), t.name.as_str()))
        .collect();
    let case_status = |b: &str, t: &str| -> Option<TestStatus> {
        let under = format!("{t}::");
        let mut all = i
            .results
            .iter()
            .filter(|r| r.binary == b && (r.name == t || r.name.starts_with(&under)))
            .map(|r| r.status);
        let first = all.next()?;
        Some(
            std::iter::once(first)
                .chain(all)
                .find(|s| *s != TestStatus::Passed)
                .unwrap_or(TestStatus::Passed),
        )
    };
    let mut bad = vec![];
    for (b, t) in head.iter().filter(|t| in_scope(&t.0)) {
        let found = if cases.contains(&(b.as_str(), t.as_str())) {
            case_status(b, t)
        } else {
            status.get(&(b.as_str(), t.as_str())).copied()
        };
        match found {
            Some(TestStatus::Passed) => {}
            Some(s) => bad.push(format!(
                "{TEST_NOT_RUN}: test in the source did not pass in the evidence ({s:?}): {} {}",
                truncate(b, 80),
                truncate(t, 160)
            )),
            None => bad.push(format!(
                "{TEST_NOT_RUN}: test in the source was not run (not compiled: cfg, target or manifest settings?): {} {}",
                truncate(b, 80),
                truncate(t, 160)
            )),
        }
    }
    let n = bad.len();
    errors.extend(bad.into_iter().take(50));
    if n > 50 {
        errors.push(format!("{TEST_NOT_RUN}: ... and {} more", n - 50));
    }
    Report { errors, notes }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tf(b: &str, n: &str) -> TestFn {
        TestFn {
            binary: b.into(),
            name: n.into(),
            package: package_of(b).into(),
            file: "f.rs".into(),
            hash: "0".into(),
            cases: false,
            satisfies: vec![],
            conditional: false,
        }
    }

    fn passed(ts: &[TestFn]) -> Vec<TestResult> {
        ts.iter()
            .map(|t| TestResult {
                binary: t.binary.clone(),
                name: t.name.clone(),
                status: TestStatus::Passed,
            })
            .collect()
    }

    fn ids(ts: &[TestFn]) -> BTreeSet<TestId> {
        ts.iter()
            .map(|t| (t.binary.clone(), t.name.clone()))
            .collect()
    }

    fn run(
        base_lock: Option<&BTreeSet<TestId>>,
        head_lock: Option<&BTreeSet<TestId>>,
        base: &[TestFn],
        head: &[TestFn],
        results: &[TestResult],
    ) -> Report {
        check(&Input {
            base_lock,
            head_lock,
            base_tests: base,
            head_tests: head,
            results,
            packages: None,
        })
    }

    #[test]
    fn lock_round_trips_and_rejects_bad_lines() {
        let ts = vec![tf("a", "t::two"), tf("a::bin/a", "x"), tf("a", "t::one")];
        let text = format_lock(&ts);
        assert!(text.starts_with("# The test inventory"));
        assert_eq!(parse_lock(&text).unwrap(), ids(&ts));
        assert!(parse_lock("a\n").is_err());
        assert!(parse_lock("a b c\n").is_err());
        assert!(parse_lock("a b\na b\n").is_err());
    }

    #[test]
    fn removed_test_is_blocked_by_name() {
        let base = vec![tf("v", "tests::add_works"), tf("v", "tests::double_works")];
        let head = vec![tf("v", "tests::add_works")];
        let lock = ids(&base);
        let r = run(Some(&lock), Some(&lock), &base, &head, &passed(&head));
        assert_eq!(r.errors.len(), 1, "{:?}", r.errors);
        assert!(r.errors[0].contains("test removed: v tests::double_works"));
        assert!(r.errors[0].starts_with(TEST_REMOVED));
    }

    #[test]
    fn tests_on_main_but_not_yet_locked_are_kept_too() {
        let base = vec![tf("v", "a"), tf("v", "new_on_main")];
        let lock: BTreeSet<TestId> = ids(&base[..1]);
        let head = vec![tf("v", "a")];
        let r = run(Some(&lock), Some(&lock), &base, &head, &passed(&head));
        assert!(r.errors[0].contains("new_on_main (present on main)"));
    }

    #[test]
    fn an_explicit_lock_removal_frees_only_that_test() {
        let base = vec![tf("v", "a"), tf("v", "b")];
        let head = vec![tf("v", "a")];
        let base_lock = ids(&base);
        let head_lock = ids(&head);
        let r = run(
            Some(&base_lock),
            Some(&head_lock),
            &base,
            &head,
            &passed(&head),
        );
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(r.notes.iter().any(|n| n.contains("removes 1 line")));
        // ...but a test the PR's lock still lists must exist.
        let r = run(
            Some(&base_lock),
            Some(&ids(&[tf("v", "a"), tf("v", "c")])),
            &base,
            &head,
            &passed(&head),
        );
        assert!(r.errors[0].contains("test removed: v c"));
    }

    #[test]
    fn appending_to_the_lock_does_not_hide_a_deleted_test() {
        // R7 (flynn-card P4 review): x is on main but not in the lock; the PR
        // appends `new` to the lock and deletes x. x is still required.
        let base = vec![tf("v", "a"), tf("v", "b"), tf("v", "x")];
        let head = vec![tf("v", "a"), tf("v", "b"), tf("v", "new")];
        let base_lock = ids(&base[..2]);
        let head_lock = ids(&[tf("v", "a"), tf("v", "b"), tf("v", "new")]);
        let r = run(
            Some(&base_lock),
            Some(&head_lock),
            &base,
            &head,
            &passed(&head),
        );
        assert_eq!(r.errors.len(), 1, "{:?}", r.errors);
        assert!(r.errors[0].contains("test removed: v x (present on main)"));
    }

    #[test]
    fn missing_head_lock_fails_and_no_base_lock_is_inactive() {
        let t = vec![tf("v", "a")];
        let lock = ids(&t);
        let r = run(Some(&lock), None, &t, &t, &passed(&t));
        assert!(r.errors[0].contains("missing from the PR tree"));
        let r = run(None, None, &t, &[], &[]);
        assert!(r.errors.is_empty());
        assert!(r.notes[0].contains("not active"));
    }

    #[test]
    fn every_source_test_must_pass_by_name() {
        let head = vec![tf("v", "a"), tf("v", "skipped"), tf("v", "cfgd_out")];
        let mut results = passed(&head[..2]);
        results[1].status = TestStatus::Skipped;
        let r = run(None, None, &head, &head, &results);
        assert_eq!(r.errors.len(), 2, "{:?}", r.errors);
        assert!(r.errors[0].contains("not run") && r.errors[0].contains("cfgd_out"));
        assert!(r.errors[1].contains("(Skipped)") && r.errors[1].contains("skipped"));
    }

    #[test]
    fn package_scope_limits_both_checks() {
        let base = vec![tf("v", "a"), tf("w", "b")];
        let head = vec![tf("v", "a")];
        let lock = ids(&base);
        let only_v: BTreeSet<String> = ["v".to_string()].into();
        let r = check(&Input {
            base_lock: Some(&lock),
            head_lock: Some(&lock),
            base_tests: &base,
            head_tests: &head,
            results: &passed(&head),
            packages: Some(&only_v),
        });
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    }

    /// D-153: a product test made by a `cases` attribute is matched by
    /// its name or by the tests under it, never by a look-alike.
    #[test]
    fn a_cases_test_is_matched_by_the_tests_under_its_name() {
        let mut table = tf("nav", "tests::table");
        table.cases = true;
        let head = vec![table, tf("nav", "tests::plain")];
        let res = |v: &[(&str, &str, TestStatus)]| -> Vec<TestResult> {
            v.iter()
                .map(|(b, n, s)| TestResult {
                    binary: b.to_string(),
                    name: n.to_string(),
                    status: *s,
                })
                .collect()
        };
        use TestStatus::{Failed, NotRun, Passed, Skipped};
        let errs = |v: &[(&str, &str, TestStatus)]| {
            let mut all = res(v);
            all.extend(res(&[("nav", "tests::plain", Passed)]));
            run(None, None, &head, &head, &all).errors
        };
        // One test per case under a module named like the fn; or one test of that name.
        assert!(
            errs(&[
                ("nav", "tests::table::case_1", Passed),
                ("nav", "tests::table::case_2", Passed)
            ])
            .is_empty()
        );
        assert!(errs(&[("nav", "tests::table", Passed)]).is_empty());
        // Nothing under the name: not run. Look-alikes do not count.
        for miss in [
            vec![],
            vec![("nav", "tests::table_two", Passed)],
            vec![("nav", "tests::tablex::case_1", Passed)],
            vec![("nav", "other::tests::table::case_1", Passed)],
            vec![("nav::it", "tests::table::case_1", Passed)],
            vec![("navx", "tests::table", Passed)],
        ] {
            assert_eq!(
                errs(&miss),
                vec!["test-not-run: test in the source was not run (not compiled: cfg, target or manifest settings?): nav tests::table".to_string()],
                "{miss:?}"
            );
        }
        // Any case that did not pass fails the test, wherever it stands.
        for (status, shown) in [(Failed, "Failed"), (Skipped, "Skipped"), (NotRun, "NotRun")] {
            for order in [
                vec![
                    ("nav", "tests::table::a", Passed),
                    ("nav", "tests::table::b", status),
                ],
                vec![
                    ("nav", "tests::table::a", status),
                    ("nav", "tests::table::b", Passed),
                ],
                vec![("nav", "tests::table", status)],
            ] {
                assert_eq!(
                    errs(&order),
                    vec![format!(
                        "test-not-run: test in the source did not pass in the evidence ({shown}): nav tests::table"
                    )],
                    "{order:?}"
                );
            }
        }
        // A plain test is matched by its exact name only.
        let plain = vec![tf("nav", "tests::plain")];
        let r = run(
            None,
            None,
            &plain,
            &plain,
            &res(&[("nav", "tests::plain::case_1", Passed)]),
        );
        assert_eq!(r.errors.len(), 1, "{:?}", r.errors);
        assert!(r.errors[0].ends_with(
            "was not run (not compiled: cfg, target or manifest settings?): nav tests::plain"
        ));
        // Removing a cases test is test-removed like any other.
        let lock = ids(&head);
        let r = run(
            Some(&lock),
            Some(&lock),
            &head,
            &plain,
            &res(&[("nav", "tests::plain", Passed)]),
        );
        assert_eq!(
            r.errors,
            vec!["test-removed: test removed: nav tests::table (listed in the PR's locks/tests.lock); removing a test needs a FLYNN KEY card on a locks/tests.lock change".to_string()]
        );
    }

    fn many(b: &str, n: usize) -> Vec<TestFn> {
        (0..n).map(|i| tf(b, &format!("t{i:03}"))).collect()
    }

    #[test]
    fn lock_line_with_an_empty_binary_id_is_rejected() {
        assert!(parse_lock(" name\n").is_err());
        assert!(parse_lock("a name\n").is_ok());
        let e = parse_lock("# c\n\n b\n").unwrap_err();
        assert!(e.contains(":3:"), "line number is 1-based: {e}");
    }

    #[test]
    fn removed_tests_are_listed_up_to_fifty_then_counted() {
        let removed = |n: usize| {
            let base = many("v", n);
            let lock = ids(&base);
            run(Some(&lock), Some(&lock), &base, &[], &[]).errors
        };
        let e = removed(50);
        assert_eq!(e.len(), 50, "exactly fifty is listed in full");
        assert!(e.iter().all(|x| x.contains("test removed: v t")));
        let e = removed(51);
        assert_eq!(e.len(), 51);
        assert!(e[50].ends_with("... and 1 more tests removed"), "{}", e[50]);
        let e = removed(7);
        assert_eq!(e.len(), 7);
        assert!(!e.iter().any(|x| x.contains("more tests removed")));
    }

    #[test]
    fn tests_that_did_not_run_are_listed_up_to_fifty_then_counted() {
        let not_run = |n: usize| {
            let head = many("v", n);
            run(None, None, &head, &head, &[]).errors
        };
        let e = not_run(50);
        assert_eq!(e.len(), 50);
        assert!(e.iter().all(|x| x.starts_with(TEST_NOT_RUN)));
        assert!(!e.iter().any(|x| x.contains("... and")));
        let e = not_run(52);
        assert_eq!(e.len(), 51);
        assert!(e[50].ends_with("... and 2 more"), "{}", e[50]);
    }

    #[test]
    fn unlocked_tests_are_noted_with_their_count_and_only_in_scope() {
        let base = vec![tf("v", "a")];
        let lock = ids(&base);
        let mut head = base.clone();
        head.extend([tf("v", "new1"), tf("v", "new2"), tf("w", "other")]);
        let only_v: BTreeSet<String> = ["v".to_string()].into();
        let go = |packages: Option<&BTreeSet<String>>| {
            check(&Input {
                base_lock: Some(&lock),
                head_lock: Some(&lock),
                base_tests: &base,
                head_tests: &head,
                results: &passed(&head),
                packages,
            })
        };
        let notes = go(Some(&only_v)).notes;
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with("2 test(s) not yet in"), "{notes:?}");
        let notes = go(None).notes;
        assert!(notes[0].starts_with("3 test(s) not yet in"), "{notes:?}");
        // Everything locked: no note at all.
        let all = ids(&head);
        let r = run(Some(&all), Some(&all), &head, &head, &passed(&head));
        assert!(r.errors.is_empty() && r.notes.is_empty(), "{:?}", r.notes);
    }
}
