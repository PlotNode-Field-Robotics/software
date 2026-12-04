//! The source-state checks of `xtask check-tests` (TOWER AST bans and
//! inventories): main's and the PR's trees are read from git as data and
//! parsed (`rustsrc`), never built or run here.
//!
//! - `inventory`: tests in `locks/tests.lock` and on main still exist; every
//!   test in the PR's source passed in the evidence, by name.
//! - `escapes`: every escape hatch in the PR tree is listed in
//!   `locks/escape-hatches.lock`.
//! - `mutants`: the planned cargo-mutants runs left complete evidence with
//!   no missed mutant. D-115: the PR judge passes `--no-mutants` (not
//!   judged for PRs); the same rules run nightly on main ([`nightly`],
//!   `xtask mutants-nightly`).
//!
//! Also `xtask inventory` (writes both locks for a commit),
//! `xtask mutants-plan` (what the sandbox must mutate) and
//! `xtask mutants-lock` (locks/mutants-missed.lock and
//! locks/mutants-unviable.lock from a full run).

use crate::evidence::TestResult;
use crate::rustsrc::{self, Scan, Tree};
use crate::{escapes, inventory, mutants};
use std::collections::BTreeSet;
use std::path::Path;

pub struct Side {
    pub tree: Tree,
    pub scan: Scan,
}

pub fn load(git_dir: &str, rev: &str) -> Result<Side, String> {
    let tree = Tree::from_git(git_dir, rev)?;
    let scan = rustsrc::scan(&tree)?;
    Ok(Side { tree, scan })
}

/// D-104: the side the mutation plan is made against: the merge base of
/// `base` (main) and `head`. `None` when it is `base` itself. A stale PR is
/// then judged for its own changes only, and tests changed in one commit and
/// code in another are one diff.
pub fn merge_base_side(
    git_dir: &str,
    base: &str,
    head: &str,
) -> Result<(String, Option<Side>), String> {
    let mb = flynn::git::Git::git_dir(git_dir).merge_base(base, head)?;
    if mb == base {
        return Ok((mb, None));
    }
    let side = load(git_dir, &mb)?;
    Ok((mb, Some(side)))
}

pub struct Outcome {
    pub errors: Vec<String>,
    pub notes: Vec<String>,
}

/// What `check-tests` does about mutation testing.
pub enum Mutants<'a> {
    /// Judge the plan's runs from the evidence in `dir` (`DIR/shard-<k>/`
    /// for k in 0..shards), against `plan_base`; without `dir` every planned
    /// run is missing (fail closed). RINZLER's zoo and the canaries.
    Evidence {
        plan_base: &'a Side,
        dir: Option<&'a Path>,
        shards: usize,
    },
    /// D-115: not judged for a PR; the nightly mutants run on main applies
    /// the same rules ([`nightly`]), and the judge blocks PRs while it is
    /// red or stale (`xtask mutants-fresh`).
    Nightly,
}

pub const NOT_JUDGED: &str = "mutants: not judged for PRs (D-115); the nightly mutants run on main covers them (xtask mutants-fresh)";

pub fn check(
    base: &Side,
    head: &Side,
    results: &[TestResult],
    packages: Option<&BTreeSet<String>>,
    mutants: Mutants,
) -> Result<Outcome, String> {
    let lock = |s: &Side, p: &str| s.tree.get(p).map(str::to_string);
    let tl = |s: &Side| {
        lock(s, inventory::LOCK)
            .map(|t| inventory::parse_lock(&t))
            .transpose()
    };
    let (base_tl, head_tl) = (tl(base)?, tl(head));
    let el = |s: &Side| {
        lock(s, escapes::LOCK)
            .map(|t| escapes::parse_lock(&t))
            .transpose()
    };
    let (base_el, head_el) = (el(base)?, el(head));

    let mut errors = vec![];
    let mut notes = vec![];
    // A malformed lock in the PR is the PR's problem: refuse, do not crash.
    let head_tl = head_tl.unwrap_or_else(|e| {
        errors.push(format!("{}: {e}", inventory::TEST_REMOVED));
        None
    });
    let head_el = head_el.unwrap_or_else(|e| {
        errors.push(format!("{}: {e}", escapes::ESCAPE_HATCH));
        None
    });

    let r = inventory::check(&inventory::Input {
        base_lock: base_tl.as_ref(),
        head_lock: head_tl.as_ref(),
        base_tests: &base.scan.tests,
        head_tests: &head.scan.tests,
        results,
        packages,
    });
    errors.extend(r.errors);
    notes.extend(r.notes);

    let r = escapes::check(base_el.as_ref(), head_el.as_ref(), &head.scan.hatches);
    errors.extend(r.errors);
    notes.extend(r.notes);
    errors.extend(should_panic_removed(
        base,
        head,
        base_el.as_ref(),
        head_el.as_ref(),
    ));

    match mutants {
        Mutants::Evidence {
            plan_base,
            dir,
            shards,
        } => {
            let plan = mutants::plan(&plan_base.tree, &head.tree, &plan_base.scan, &head.scan);
            errors.extend(mutants::judge(&plan, dir, shards, &head.tree)?);
            notes.push(plan_note(&plan));
        }
        Mutants::Nightly => notes.push(NOT_JUDGED.to_string()),
    }
    notes.push(format!(
        "source: {} test(s), {} escape hatch(es) in the PR tree",
        head.scan.tests.len(),
        head.scan.hatches.len()
    ));
    Ok(Outcome { errors, notes })
}

/// Rule id (S1 of the v3 review, product code): `#[should_panic]` taken
/// off a test that stays. The test's meaning flips, so it needs a card:
/// the PR removes the hatch's line from `locks/escape-hatches.lock`.
pub const SHOULD_PANIC_REMOVED: &str = "should-panic-removed";

fn should_panic_removed(
    base: &Side,
    head: &Side,
    base_lock: Option<&escapes::Entries>,
    head_lock: Option<&escapes::Entries>,
) -> Vec<String> {
    use rustsrc::Hatch::ShouldPanic;
    let listed = |lock: Option<&escapes::Entries>, file: &str, item: &str| {
        lock.is_some_and(|l| {
            l.keys()
                .any(|(k, f, i, _)| *k == ShouldPanic && f == file && i == item)
        })
    };
    let mut out = vec![];
    for h in base.scan.hatches.iter().filter(|h| h.kind == ShouldPanic) {
        let still_test = head
            .scan
            .tests
            .iter()
            .any(|t| t.file == h.file && t.name == h.item);
        let still_panics = head
            .scan
            .hatches
            .iter()
            .any(|x| x.kind == ShouldPanic && x.file == h.file && x.item == h.item);
        // A card shows the change: main's lock lists the hatch and the PR's does not.
        let carded = listed(base_lock, &h.file, &h.item) && !listed(head_lock, &h.file, &h.item);
        if still_test && !still_panics && !carded {
            out.push(format!(
                "{SHOULD_PANIC_REMOVED}: `#[should_panic]` was taken off test {} in {}; that turns the test around and needs a FLYNN KEY card (remove its line from {})",
                crate::util::truncate(&h.item, 160),
                crate::util::truncate(&h.file, 160),
                escapes::LOCK
            ));
        }
    }
    out
}

fn plan_note(plan: &mutants::Plan) -> String {
    if plan.is_empty() {
        "mutants: nothing to mutate".to_string()
    } else {
        format!(
            "mutants: runs {} ({} changed .rs file(s); packages with changed tests: {})",
            plan.runs().join(", "),
            plan.diff_files.len(),
            if plan.packages.is_empty() {
                "none".to_string()
            } else {
                plan.packages.iter().cloned().collect::<Vec<_>>().join(", ")
            }
        )
    }
}

/// The nightly mutation run's verdict (D-115).
#[derive(Debug)]
pub struct Nightly {
    pub errors: Vec<String>,
    pub notes: Vec<String>,
    pub counts: mutants::Counts,
}

/// What a night mutates, and since when rule 1 applies (B1 of the part-C
/// review: there is no night without rule 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Since<'a> {
    /// The newest green night's commit: the code changed since it.
    Anchor(&'a str),
    /// The full run over the whole workspace; rule 1 and D-058 for the code
    /// changed since this floor (`locks/mutants-floor.lock`).
    Floor(&'a str),
}

/// D-115: judge the nightly mutation run over main's commit `rev` with the
/// PR judge's rules (`mutants::judge`: missed and timed-out mutants (D-058)
/// not in `locks/mutants-missed.lock`, unviable ones not in
/// `locks/mutants-unviable.lock` whose unit has no caught mutant, missing or
/// unfinished evidence, rule 1). `Since::Anchor` (the newest green night)
/// plans the code changed since it; `Since::Floor` is the full run (`mutants-run
/// --full`) with rule 1 and D-058 for the code changed since the floor. Either
/// commit must be an ancestor of `rev`, else the verdict fails closed.
pub fn nightly(
    git_dir: &str,
    rev: &str,
    since: Since,
    dir: &Path,
    shards: usize,
) -> Result<Nightly, String> {
    let (a, what) = match since {
        Since::Anchor(a) => (a, "anchor"),
        Since::Floor(f) => (f, "floor"),
    };
    if !flynn::git::Git::git_dir(git_dir).is_ancestor(a, rev)? {
        return Err(format!(
            "mutants-nightly: {what} {a} is not an ancestor of {rev}; failing closed"
        ));
    }
    let head = load(git_dir, rev)?;
    let base = load(git_dir, a)?;
    let changed = mutants::plan(&base.tree, &head.tree, &base.scan, &head.scan);
    let plan = match since {
        Since::Anchor(_) => changed,
        Since::Floor(_) => mutants::Plan::full_since(changed, &head.scan.gate()),
    };
    let (errors, counts) = mutants::judge_counted(&plan, Some(dir), shards, &head.tree)?;
    let mut notes = vec![match since {
        Since::Anchor(a) => format!("mutants-nightly: code changed since the last green night {a}"),
        Since::Floor(f) => format!(
            "mutants-nightly: full run; rule 1 for the {} unit(s) changed since the floor {f} ({})",
            plan.changed_units.len(),
            mutants::FLOOR_LOCK
        ),
    }];
    notes.push(plan_note(&plan));
    notes.push(format!(
        "mutants-nightly: {} mutant(s) tested, {} caught, {} error(s)",
        counts.tested,
        counts.caught,
        errors.len()
    ));
    Ok(Nightly {
        errors,
        notes,
        counts,
    })
}

/// `locks/mutants-missed.lock` and `locks/mutants-unviable.lock` from a
/// full cargo-mutants run (run name `full`, `DIR/shard-<k>/`) over the tree
/// at `rev`. Every shard must be complete with a passing baseline.
#[derive(Debug)]
pub struct BaselineLocks {
    pub missed: String,
    pub unviable: String,
    pub n_missed: usize,
    pub n_unviable: usize,
    pub tested: usize,
}

pub fn mutants_lock(
    git_dir: &str,
    rev: &str,
    dir: &Path,
    shards: usize,
) -> Result<BaselineLocks, String> {
    let tree = Tree::from_git(git_dir, rev)?;
    let mut keys = vec![];
    let mut unviable = vec![];
    let mut errs = vec![];
    let mut tested = 0;
    for (k, ev) in mutants::read_shards(dir, "full", shards)?
        .iter()
        .enumerate()
    {
        if let Some(ev) = ev
            && let Some(o) = ev
                .outcomes
                .as_ref()
                .and_then(|o| o.get("outcomes"))
                .and_then(|o| o.as_array())
        {
            tested += o.len().saturating_sub(1);
        }
        let v = mutants::judge_run(&format!("full shard {k}/{shards}"), ev.as_ref());
        errs.extend(v.errors);
        keys.extend(v.missed.iter().map(|(m, _)| mutants::missed_key(m, &tree)));
        unviable.extend(v.unviable.iter().map(|m| mutants::missed_key(m, &tree)));
    }
    if !errs.is_empty() {
        return Err(errs.join("; "));
    }
    Ok(BaselineLocks {
        missed: mutants::format_missed_lock(&keys),
        unviable: mutants::format_unviable_lock(&unviable),
        n_missed: keys.len(),
        n_unviable: unviable.len(),
        tested,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rustsrc::tests::Repo;
    use serde_json::{Value, json};

    const SRC: &str = "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n";

    fn mutant(mutation: &str) -> Value {
        json!({"name": format!("crates/v/src/lib.rs:2:5: {mutation}"), "file": "crates/v/src/lib.rs",
            "function": {"function_name": "add", "return_type": "-> u32",
                "span": {"start": {"line": 1, "column": 1}, "end": {"line": 3, "column": 2}}},
            "span": {"start": {"line": 2, "column": 5}, "end": {"line": 2, "column": 10}}})
    }

    /// One shard's `full` run: a passing baseline, then the mutants.
    fn write_full(d: &Path, baseline: &str, ms: &[(&str, &str)]) {
        std::fs::create_dir_all(d).unwrap();
        let mut all = vec![json!({"scenario": "Baseline", "summary": baseline})];
        let mut list = vec![];
        for (m, summary) in ms {
            let m = mutant(m);
            all.push(json!({"scenario": {"Mutant": m.clone()}, "summary": summary}));
            list.push(m);
        }
        std::fs::write(d.join("mutants-full.exit"), "0\n").unwrap();
        std::fs::write(
            d.join("mutants-full-list.json"),
            Value::Array(list).to_string(),
        )
        .unwrap();
        std::fs::write(
            d.join("mutants-full.json"),
            json!({"outcomes": all, "end_time": "2026-12-01T00:00:00Z"}).to_string(),
        )
        .unwrap();
    }

    /// S1 of the v3 review: `#[should_panic]` taken off a product test
    /// that stays needs a card (the hatch's lock line goes).
    #[test]
    fn taking_should_panic_off_a_product_test_needs_a_card() {
        use crate::evidence::TestStatus;
        let side = |lib: &str, lock: &str| -> Side {
            let tree = crate::rustsrc::tests::tree(&[
                (
                    "flynnos/Cargo.toml",
                    "[workspace]\nmembers = [\"crates/*\"]\n",
                ),
                (
                    "flynnos/crates/nav/Cargo.toml",
                    "[package]\nname = \"nav\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
                ),
                ("flynnos/crates/nav/src/lib.rs", lib),
                (
                    crate::rustsrc::testattr::LIST,
                    include_str!("../../../locks/product/test-attributes"),
                ),
                (inventory::LOCK, "nav t\n"),
                (escapes::LOCK, lock),
            ]);
            let scan = rustsrc::scan(&tree).unwrap();
            Side { tree, scan }
        };
        let panics =
            "#[test]\n#[should_panic(expected = \"boom\")]\nfn t() {\n    panic!(\"boom\")\n}\n";
        let plain = "#[test]\nfn t() {}\n";
        let base0 = side(panics, "# none\n");
        let line = escapes::format_lock(&base0.scan.hatches);
        assert!(
            line.contains("should-panic\tflynnos/crates/nav/src/lib.rs\tt\t"),
            "{line}"
        );
        let passed = [TestResult {
            binary: "nav".into(),
            name: "t".into(),
            status: TestStatus::Passed,
        }];
        let errs = |base: &Side, head: &Side| {
            check(base, head, &passed, None, Mutants::Nightly)
                .unwrap()
                .errors
        };
        let base = side(panics, &line);
        // Unchanged: nothing to say.
        assert_eq!(errs(&base, &side(panics, &line)), Vec::<String>::new());
        // Taken off, the lock untouched: refused.
        assert_eq!(
            errs(&base, &side(plain, &line)),
            vec!["should-panic-removed: `#[should_panic]` was taken off test t in flynnos/crates/nav/src/lib.rs; that turns the test around and needs a FLYNN KEY card (remove its line from locks/escape-hatches.lock)".to_string()]
        );
        // Taken off with its lock line removed (a protected change): the card shows it.
        assert_eq!(errs(&base, &side(plain, "# none\n")), Vec::<String>::new());
        // Main never listed it: there is no line whose removal a card could show.
        assert_eq!(errs(&base0, &side(plain, "# none\n")).len(), 1);
        // The test itself gone: that is test-removed's, not this rule's.
        let gone = errs(&base, &side("pub fn n() {}\n", &line));
        assert_eq!(gone.len(), 1, "{gone:?}");
        assert!(gone[0].starts_with("test-removed: "), "{gone:?}");
        // Added, or its message changed: an unlisted hatch.
        let added = errs(&side(plain, "# none\n"), &side(panics, "# none\n"));
        assert_eq!(added.len(), 1, "{added:?}");
        assert!(added[0].starts_with("escape-hatch: should-panic in flynnos/crates/nav/src/lib.rs at t is not in locks/escape-hatches.lock"), "{added:?}");
        let changed = errs(
            &base,
            &side(&panics.replace("= \"boom\"", "= \"bo\""), &line),
        );
        assert_eq!(changed.len(), 1, "{changed:?}");
        assert!(
            changed[0].starts_with("escape-hatch: should-panic in "),
            "{changed:?}"
        );
    }

    #[test]
    fn mutants_lock_collects_the_misses_of_every_shard_and_counts_what_ran() {
        let r = Repo::new("bans-lock");
        let blob = r.blob(SRC.as_bytes());
        let rev = r.tree(&[("100644", &blob, "crates/v/src/lib.rs")]);
        let d = r.dir.join("evidence");
        write_full(
            &d.join("shard-0"),
            "Success",
            &[
                ("replace + with * in add", "MissedMutant"),
                ("replace add -> u32 with 0", "CaughtMutant"),
            ],
        );
        write_full(
            &d.join("shard-1"),
            "Success",
            &[
                ("replace + with - in add", "MissedMutant"),
                ("replace add -> u32 with 1", "CaughtMutant"),
                ("replace add -> u32 with 2", "Unviable"),
            ],
        );
        let l = mutants_lock(&r.git_dir(), &rev, &d, 2).unwrap();
        let text = l.missed;
        assert_eq!(l.n_missed, 2);
        assert_eq!(l.n_unviable, 1);
        assert_eq!(l.tested, 5, "mutants run, baselines not counted");
        let tree = Tree::from_git(&r.git_dir(), &rev).unwrap();
        let keys = [
            mutants::missed_key(&mutant("replace + with * in add"), &tree),
            mutants::missed_key(&mutant("replace + with - in add"), &tree),
        ];
        assert_eq!(text, mutants::format_missed_lock(&keys));
        assert!(text.starts_with("# Mutants already missed on main"));
        let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("crates/v/src/lib.rs\tadd\treplace + with * in add\t"));
        assert!(lines[1].starts_with("crates/v/src/lib.rs\tadd\treplace + with - in add\t"));
        // The text round-trips into the lock the judge reads.
        let lock = mutants::parse_key_lock(mutants::MISSED_LOCK, &text).unwrap();
        assert_eq!(lock.len(), 2);
        assert!(lock.iter().all(|k| k.function == "add"));
        // D-058: a mutant that timed out on main is a miss, so it goes into the
        // missed lock (only a card clears a hang).
        write_full(
            &d.join("shard-1"),
            "Success",
            &[("replace add -> u32 with 1", "Timeout")],
        );
        let l = mutants_lock(&r.git_dir(), &rev, &d, 2).unwrap();
        assert_eq!((l.n_missed, l.n_unviable, l.tested), (2, 0, 3));
        assert_eq!(
            l.missed,
            mutants::format_missed_lock(&[
                mutants::missed_key(&mutant("replace + with * in add"), &tree),
                mutants::missed_key(&mutant("replace add -> u32 with 1"), &tree),
            ])
        );
        assert!(l.missed.contains("timed out"), "{}", l.missed);
    }

    #[test]
    fn mutants_lock_refuses_incomplete_evidence() {
        let r = Repo::new("bans-lock-bad");
        let blob = r.blob(SRC.as_bytes());
        let rev = r.tree(&[("100644", &blob, "crates/v/src/lib.rs")]);
        let d = r.dir.join("evidence");
        write_full(
            &d.join("shard-0"),
            "Success",
            &[("replace + with * in add", "MissedMutant")],
        );
        // Shard 1 left nothing behind.
        let e = mutants_lock(&r.git_dir(), &rev, &d, 2).unwrap_err();
        assert!(e.starts_with(mutants::MUTANTS_MISSING), "{e}");
        assert!(e.contains("full shard 1/2"), "{e}");
        // A shard whose baseline fails is refused even with misses recorded.
        write_full(
            &d.join("shard-1"),
            "Failure",
            &[("replace + with - in add", "MissedMutant")],
        );
        let e = mutants_lock(&r.git_dir(), &rev, &d, 2).unwrap_err();
        assert!(e.contains("baseline Failure"), "{e}");
        assert!(e.contains("full shard 1/2"), "{e}");
        // A single clean shard works and an empty run is an empty lock.
        let one = r.dir.join("one");
        write_full(&one.join("shard-0"), "Success", &[]);
        let l = mutants_lock(&r.git_dir(), &rev, &one, 1).unwrap();
        assert_eq!((l.n_missed, l.n_unviable, l.tested), (0, 0, 0));
        assert!(l.missed.lines().all(|x| x.starts_with('#')), "{}", l.missed);
        assert!(
            l.unviable.lines().all(|x| x.starts_with('#')),
            "{}",
            l.unviable
        );
    }
}
