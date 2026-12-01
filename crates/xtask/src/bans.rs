//! The source-state checks of `xtask check-tests` (TOWER AST bans and
//! inventories): main's and the PR's trees are read from git as data and
//! parsed (`rustsrc`), never built or run here.
//!
//! - `inventory`: tests in `locks/tests.lock` and on main still exist; every
//!   test in the PR's source passed in the evidence, by name.
//! - `escapes`: every escape hatch in the PR tree is listed in
//!   `locks/escape-hatches.lock`.
//! - `mutants`: the planned cargo-mutants runs left complete evidence with
//!   no missed mutant.
//!
//! Also `xtask inventory` (writes both locks for a commit) and
//! `xtask mutants-plan` (what the sandbox must mutate).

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

pub struct Outcome {
    pub errors: Vec<String>,
    pub notes: Vec<String>,
}

pub fn check(
    base: &Side,
    head: &Side,
    results: &[TestResult],
    packages: Option<&BTreeSet<String>>,
    mutants_dir: Option<&Path>,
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

    let plan = mutants::plan(&base.tree, &head.tree, &base.scan, &head.scan);
    errors.extend(mutants::judge(&plan, mutants_dir)?);
    notes.push(if plan.is_empty() {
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
    });
    notes.push(format!(
        "source: {} test(s), {} escape hatch(es) in the PR tree",
        head.scan.tests.len(),
        head.scan.hatches.len()
    ));
    Ok(Outcome { errors, notes })
}
