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

/// What a mutation run at `rev` must redo after a green run at `anchor` (a
/// commit on main, an ancestor of `rev`). D-127, D-144: the mutation run's
/// plan job (`xtask mutants-anchor`)
/// and the judge (`xtask mutants-fresh`) both ask this, so "nothing to
/// mutate since the last green run" and "that green run still speaks for
/// main" are one answer.
#[derive(Debug, PartialEq, Eq)]
pub enum Redo {
    /// Nothing the mutation verdict depends on changed.
    Nothing,
    /// Rust code, tests or package files changed: the plan's runs.
    Diff(Vec<&'static str>),
    /// The mutants locks, the mutation tooling or a file that steers the
    /// build changed (why): every mutant's verdict may differ, so a full run
    /// (D-144).
    Full(String),
}

/// Files that decide which mutants exist or how every one of them is run
/// and judged, beyond the Rust code a diff run mutates (D-144): the three
/// mutants locks; the sealed image that supplies cargo-mutants and the
/// toolchain (`locks/toolbox.lock`, `toolbox/`); the actions and the
/// workflow that run and judge the shards (and the runner install of
/// cargo-mutants); and xtask's mutation engine (`mutants.rs` the rules,
/// `mutrun.rs` the sealed run, `mutcover.rs` what a packages run covers).
/// A bare name (a file where the directory is) counts too.
pub const MUTATION_TOOLING: [&str; 12] = [
    mutants::MISSED_LOCK,
    mutants::UNVIABLE_LOCK,
    mutants::FLOOR_LOCK,
    "locks/toolbox.lock",
    "toolbox",
    ".github/actions/install-cargo-mutants",
    ".github/actions/mutants-shard",
    ".github/actions/mutants-verdict",
    ".github/workflows/mutants-nightly.yml",
    "crates/xtask/src/mutants.rs",
    "crates/xtask/src/mutrun.rs",
    "crates/xtask/src/mutcover.rs",
];

/// D-144: does a change to `path` make the next mutation run on main full?
/// [`MUTATION_TOOLING`] (a listed file, or anything under a listed
/// directory) or a build-steering file ([`flynn::zoo::builds_judge`]).
pub fn forces_full(path: &str) -> bool {
    flynn::zoo::builds_judge(path)
        || MUTATION_TOOLING.iter().any(|t| {
            path == *t
                || path
                    .strip_prefix(t)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}

pub fn redo(git_dir: &str, anchor: &str, rev: &str) -> Result<Redo, String> {
    if anchor == rev {
        return Ok(Redo::Nothing);
    }
    let steering: Vec<String> = flynn::git::Git::git_dir(git_dir)
        .raw_diff(anchor, rev)?
        .into_iter()
        .map(|c| c.path)
        .filter(|p| forces_full(p))
        .collect();
    if !steering.is_empty() {
        return Ok(Redo::Full(format!(
            "{} changed since {anchor}",
            flynn::rinzler::name_paths(&steering)
        )));
    }
    let base = load(git_dir, anchor)?;
    let head = load(git_dir, rev)?;
    let p = mutants::plan(&base.tree, &head.tree, &base.scan, &head.scan);
    Ok(if p.is_empty() {
        Redo::Nothing
    } else {
        Redo::Diff(p.runs())
    })
}

/// [`Redo`] as the judge's freshness note: None when nothing changed.
pub fn redo_note(r: &Redo) -> Option<String> {
    match r {
        Redo::Nothing => None,
        Redo::Diff(runs) => Some(format!(
            "Rust code or tests changed (mutation runs: {})",
            runs.join(", ")
        )),
        Redo::Full(why) => Some(format!("{why}, so a full mutation run")),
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
        Since::Floor(_) => mutants::Plan::full_since(changed, &head.scan),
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

    /// D-127: one answer for the
    /// mutation run's plan and the judge's freshness: nothing, the plan's
    /// runs, or a full run when the locks or the build changed.
    #[test]
    fn redo_follows_code_tests_locks_and_the_build() {
        let r = Repo::new("bans-redo");
        let gd = r.git_dir();
        let man = r.blob(b"[package]\nname = \"v\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
        let src = r.blob(SRC.as_bytes());
        let base = r.tree(&[
            ("100644", &man, "crates/v/Cargo.toml"),
            ("100644", &src, "crates/v/src/lib.rs"),
        ]);
        assert_eq!(redo(&gd, &base, &base), Ok(Redo::Nothing));
        let doc = r.blob(b"notes\n");
        let docs = r.tree(&[("100644", &doc, "docs/notes.md")]);
        assert_eq!(redo(&gd, &base, &docs), Ok(Redo::Nothing));
        let src2 = r.blob(b"pub fn add(a: u32, b: u32) -> u32 {\n    b + a\n}\n");
        let code = r.tree(&[("100644", &src2, "crates/v/src/lib.rs")]);
        match redo(&gd, &docs, &code) {
            Ok(Redo::Diff(runs)) => assert!(runs.contains(&"diff"), "{runs:?}"),
            other => panic!("{other:?}"),
        }
        let x = r.blob(b"x\n");
        for p in [
            mutants::MISSED_LOCK,
            mutants::UNVIABLE_LOCK,
            mutants::FLOOR_LOCK,
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            "crates/v/build.rs",
            "locks/toolbox.lock",
            "toolbox/Dockerfile",
            ".github/actions/mutants-shard/action.yml",
            ".github/workflows/mutants-nightly.yml",
        ] {
            r.git(&["read-tree", &docs]);
            let to = r.tree(&[("100644", &x, p)]);
            assert_eq!(
                redo(&gd, &docs, &to),
                Ok(Redo::Full(format!("{p} changed since {docs}"))),
                "{p}"
            );
        }
        // A lock change and code: still a full run.
        r.git(&["read-tree", &docs]);
        let both = r.tree(&[
            ("100644", &x, mutants::MISSED_LOCK),
            ("100644", &src2, "crates/v/src/lib.rs"),
        ]);
        assert_eq!(
            redo(&gd, &docs, &both),
            Ok(Redo::Full(format!(
                "{} changed since {docs}",
                mutants::MISSED_LOCK
            )))
        );
        assert!(redo(&gd, &"0".repeat(40), &docs).is_err());
    }

    /// D-144: the tooling list, file by file and directory by directory,
    /// with the near misses that must stay a diff run (or nothing).
    #[test]
    fn forces_full_names_exactly_the_mutation_tooling() {
        for p in [
            "locks/mutants-missed.lock",
            "locks/mutants-unviable.lock",
            "locks/mutants-floor.lock",
            "locks/toolbox.lock",
            "toolbox",
            "toolbox/Dockerfile",
            "toolbox/x/y.sh",
            ".github/actions/install-cargo-mutants",
            ".github/actions/install-cargo-mutants/action.yml",
            ".github/actions/mutants-shard/action.yml",
            ".github/actions/mutants-verdict/action.yml",
            ".github/workflows/mutants-nightly.yml",
            "crates/xtask/src/mutants.rs",
            "crates/xtask/src/mutrun.rs",
            "crates/xtask/src/mutcover.rs",
            "Cargo.toml",
            ".cargo",
            "crates/v/build.rs",
        ] {
            assert!(forces_full(p), "{p}");
        }
        for p in [
            "toolboxes/x",
            "locks/toolbox.lock.bak",
            "locks/tcb.lock",
            ".github/actions/mutants-shard-x/action.yml",
            ".github/actions/judge-guard/action.yml",
            ".github/workflows/mutants-nightly.yml.bak",
            ".github/workflows/judge.yml",
            "crates/xtask/src/mutants.rs.orig",
            "crates/xtask/src/mut_tests/mutants.rs",
            "crates/xtask/src/bans.rs",
            "docs/gate.md",
        ] {
            assert!(!forces_full(p), "{p}");
        }
        assert_eq!(MUTATION_TOOLING.len(), 12);
    }

    #[test]
    fn redo_note_says_what_changed() {
        assert_eq!(redo_note(&Redo::Nothing), None);
        assert_eq!(
            redo_note(&Redo::Diff(vec!["diff", "packages"])),
            Some("Rust code or tests changed (mutation runs: diff, packages)".into())
        );
        assert_eq!(
            redo_note(&Redo::Full("Cargo.lock changed since x".into())),
            Some("Cargo.lock changed since x, so a full mutation run".into())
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
