//! Mutation testing for weakened assertions (stage 1, P3).
//!
//! A test can be weakened so that it still passes but proves nothing
//! (`assert_eq!(add(2, 3), 5)` -> `assert!(add(2, 3) > 0)`). cargo-mutants
//! changes the code under test; a mutant that every test still passes is
//! "missed": the tests do not pin that code down.
//!
//! The plan (trusted, from git data via `rustsrc`; the same function runs
//! in tests-run to tell the sandbox what to mutate and in tests-check to
//! know what evidence to demand):
//! - run `diff`: `cargo mutants --in-diff` over the PR's changed Rust files
//!   (mutants in changed shipped code), if any `.rs` file under `crates/`
//!   changed;
//! - run `packages`: `cargo mutants -p <pkg>.. --in-diff cover.diff` over
//!   every package whose tests the PR added or changed. D-104 (amends
//!   D-038): `cover.diff` marks only the code those tests reach
//!   (`mutcover`: a name-based closure from the changed test files, both
//!   versions), or the whole package when that cannot be trusted (test-only
//!   PR, changed fixture or manifest, a test that spawns a process, nothing
//!   mutable reached). The full-crate run is mutants-baseline's.
//!
//! The plan is always made against the merge base of main and the PR
//! (`bans::merge_base_side`), never main's tip: tests changed in one commit
//! and code in another are one diff.
//!
//! cargo-mutants runs PR code, so it runs only in the tests-run sandbox; its
//! files are untrusted data here. The judge refuses (rule `mutant-missed`)
//! any missed mutant not in `locks/mutants-missed.lock` and a failing
//! baseline; (rule `mutant-unviable`) an unviable mutant that main's
//! baseline run does not also find unviable (`locks/mutants-unviable.lock`,
//! by identity) in a unit with no caught mutant; and (rule `mutants-missing`) a planned run without
//! evidence, without its mutants list (required even when it is empty), an
//! unfinished run, a listed mutant with no outcome, and rule 1 (review-2
//! J-10.f): a changed unit of shipped code (`rustsrc::Unit`: fn, fn-holding
//! macro) that no mutant in the evidence covers, whatever
//! the reason, unless the unit is exempt (`rustsrc::Unit::exempt`: an empty
//! safe body, or a constructor literal in `new` / `impl Default`). Unviable
//! mutants never count as coverage. Clearing order (D-040): refactor so
//! cargo-mutants can mutate it, a TCE (D-039) or Kani certificate, a card;
//! only the refactor exists today. Lock keys with an unknown position (`?`)
//! never match.
//!
//! D-058 (restores I10, review-2 J-13): a mutant that times out (hangs) is
//! NOT caught: it is judged like a missed mutant (rule `mutant-missed`), so
//! it passes only when main's baseline already has it in
//! `locks/mutants-missed.lock` (that lock changes only with a FLYNN card),
//! and later by a TCE or Kani certificate. "Nothing to test" is not caught
//! either: a planned package whose tests changed must have a tested mutant
//! in the packages run (rule `mutants-missing`), and a changed unit needs
//! one in the evidence (rule 1). The mutants list is required even when it
//! is empty.

use crate::rustsrc::{Scan, Tree, Unit};
use crate::util::truncate;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const MUTANT_MISSED: &str = "mutant-missed";
pub const MUTANT_UNVIABLE: &str = "mutant-unviable";
pub const MUTANTS_MISSING: &str = "mutants-missing";
/// Rule id: a changed static or const whose initializer holds logic (a
/// closure, call, block, ...) that no mutant covers; cargo-mutants does not
/// mutate inside closures or calls there (review F2).
pub const STATIC_LOGIC: &str = "static-logic";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Changed `.rs` files under `crates/` (for `--in-diff`).
    pub diff_files: Vec<String>,
    /// Packages whose tests were added or changed.
    pub packages: BTreeSet<String>,
    /// Units of shipped code that are new or changed (rule 1: each needs a
    /// mutant in the evidence). A unit is unchanged when the base has one
    /// of the same file, kind and hash.
    pub changed_units: Vec<Unit>,
    /// Every unit of the head tree (an unviable mutant needs a caught one
    /// in its unit).
    pub head_units: Vec<Unit>,
    /// Directory of each planned package in the head tree (D-058: the
    /// packages run must hold a tested mutant under it).
    pub package_dirs: BTreeMap<String, String>,
    /// D-104: the `--in-diff` file of the packages run (`cover.diff`): the
    /// code the changed tests reach, or whole packages (`mutcover`).
    pub cover_diff: String,
    /// Planned packages the packages run mutates whole.
    pub whole_packages: BTreeSet<String>,
    /// D-115: the nightly's full run over the whole workspace (run `full`,
    /// `mutants-run --full`) instead of the diff and packages runs; used
    /// when no green night exists to mutate from.
    pub full: bool,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        !self.full && self.diff_files.is_empty() && self.packages.is_empty()
    }

    /// The nightly's full run (D-115): every unit of the head tree may hold
    /// an unviable mutant's caught neighbour; nothing counts as changed
    /// (rule 1 applies to code changed since a green night).
    pub fn full(head: &Scan) -> Plan {
        Plan {
            head_units: head.units.clone(),
            full: true,
            ..Plan::default()
        }
    }

    /// B1 (part-C review): the nightly's full run that still judges rule 1
    /// and D-058 for every change since the floor (`locks/mutants-floor.lock`):
    /// `since_floor` is [`plan`] from the floor to the head; its changed
    /// units and planned packages are kept, its diff and packages runs are
    /// replaced by the one `full` run (which mutates a superset of them).
    pub fn full_since(since_floor: Plan, head: &Scan) -> Plan {
        let mut p = Plan::full(head);
        p.changed_units = since_floor.changed_units;
        p.packages = since_floor.packages;
        p.package_dirs = since_floor.package_dirs;
        p
    }

    /// The runs the evidence must hold.
    pub fn runs(&self) -> Vec<&'static str> {
        if self.full {
            return vec!["full"];
        }
        let mut v = vec![];
        if !self.diff_files.is_empty() {
            v.push("diff");
        }
        if !self.packages.is_empty() {
            v.push("packages");
        }
        v
    }
}

pub fn plan(base_tree: &Tree, head_tree: &Tree, base: &Scan, head: &Scan) -> Plan {
    // D-147, D-150: the gate's plan never holds product code (its own
    // night mutates it; the gate's run cannot build it).
    let (base, head) = (&base.gate(), &head.gate());
    let rs = |t: &Tree| -> BTreeMap<String, String> {
        t.files
            .iter()
            .filter(|(p, _)| p.starts_with("crates/") && p.ends_with(".rs"))
            .map(|(p, s)| (p.clone(), s.clone()))
            .collect()
    };
    let (b, h) = (rs(base_tree), rs(head_tree));
    // Files only in the base are deletions: no new text to mutate.
    let diff_files = h
        .iter()
        .filter(|(p, s)| b.get(*p) != Some(*s))
        .map(|(p, _)| p.clone())
        .collect();
    let before: BTreeMap<(&str, &str), &str> = base
        .tests
        .iter()
        .map(|t| ((t.binary.as_str(), t.name.as_str()), t.hash.as_str()))
        .collect();
    let mut packages: BTreeSet<String> = BTreeSet::new();
    // D-104: why each package is planned (see `mutcover`).
    let mut test_files: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut non_test: BTreeSet<String> = BTreeSet::new();
    for t in head
        .tests
        .iter()
        .filter(|t| before.get(&(t.binary.as_str(), t.name.as_str())) != Some(&t.hash.as_str()))
    {
        packages.insert(t.package.clone());
        test_files
            .entry(t.package.clone())
            .or_default()
            .insert(t.file.clone());
    }
    // Changed test code that is not a #[test] fn (helpers in cfg(test)
    // modules, tests/common/, benches/): the package's tests changed too.
    let files: BTreeSet<&String> = base.test_code.keys().chain(head.test_code.keys()).collect();
    for f in files {
        if base.test_code.get(f) != head.test_code.get(f)
            && let Some(p) = head.package_of(f)
        {
            packages.insert(p.name.clone());
            test_files
                .entry(p.name.clone())
                .or_default()
                .insert(f.clone());
        }
    }
    // Any other changed file in a package (fixtures and data read by tests,
    // manifests, Rust files no target reaches): the package run too.
    let paths: BTreeSet<&String> = base_tree.oids.keys().chain(head_tree.oids.keys()).collect();
    for f in paths {
        if base_tree.oids.get(f) != head_tree.oids.get(f)
            && !head.reached.contains(f)
            && let Some(p) = head.package_of(f)
        {
            packages.insert(p.name.clone());
            non_test.insert(p.name.clone());
        }
    }
    let had: BTreeSet<(&str, &str, &str)> = base
        .units
        .iter()
        .map(|u| (u.file.as_str(), u.kind, u.hash.as_str()))
        .collect();
    let changed_units: Vec<Unit> = head
        .units
        .iter()
        .filter(|u| !had.contains(&(u.file.as_str(), u.kind, u.hash.as_str())))
        .cloned()
        .collect();
    let package_dirs = head
        .packages
        .iter()
        .filter(|p| packages.contains(&p.name))
        .map(|p| (p.name.clone(), p.dir.clone()))
        .collect();
    let cover = crate::mutcover::cover(
        (base_tree, base),
        (head_tree, head),
        &packages,
        &non_test,
        &test_files,
        &changed_units,
    );
    Plan {
        diff_files,
        packages,
        changed_units,
        head_units: head.units.clone(),
        package_dirs,
        cover_diff: cover.diff,
        whole_packages: cover.whole,
        full: false,
    }
}

/// Write the plan for the sandbox: `packages.txt` and `diff-files.txt`
/// (the host turns the latter into a `git diff` for `--in-diff`).
pub fn write_plan(p: &Plan, dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let lines =
        |v: &mut dyn Iterator<Item = &String>| v.map(|s| format!("{s}\n")).collect::<String>();
    for (name, text) in [
        ("packages.txt", lines(&mut p.packages.iter())),
        ("diff-files.txt", lines(&mut p.diff_files.iter())),
        ("cover.diff", p.cover_diff.clone()),
    ] {
        let f = dir.join(name);
        std::fs::write(&f, text).map_err(|e| format!("{}: {e}", f.display()))?;
    }
    Ok(())
}

/// One run's evidence, as copied out of the sandbox.
pub struct RunEvidence {
    /// cargo-mutants exit code (None: the run did not record one).
    pub exit: Option<i32>,
    /// `mutants.out/mutants.json` (the mutants it set out to test).
    pub list: Option<Value>,
    /// `mutants.out/outcomes.json`.
    pub outcomes: Option<Value>,
}

fn read_opt(p: &Path) -> Result<Option<String>, String> {
    if !p.exists() {
        return Ok(None);
    }
    let meta = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
        return Err(format!("{}: not a regular file of sane size", p.display()));
    }
    std::fs::read_to_string(p)
        .map(Some)
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// Read `mutants-<run>.exit`, `mutants-<run>-list.json`, `mutants-<run>.json` from `dir`.
pub fn read_run(dir: &Path, run: &str) -> Result<RunEvidence, String> {
    let json = |s: Option<String>, what: &str| -> Result<Option<Value>, String> {
        s.map(|t| {
            serde_json::from_str(&t).map_err(|e| {
                format!(
                    "{MUTANTS_MISSING}: mutants {run} {what}: bad JSON: {}",
                    truncate(&e.to_string(), 120)
                )
            })
        })
        .transpose()
    };
    let exit = read_opt(&dir.join(format!("mutants-{run}.exit")))?
        .and_then(|s| s.trim().parse::<i32>().ok());
    Ok(RunEvidence {
        exit,
        list: json(
            read_opt(&dir.join(format!("mutants-{run}-list.json")))?,
            "list",
        )?,
        outcomes: json(
            read_opt(&dir.join(format!("mutants-{run}.json")))?,
            "outcomes",
        )?,
    })
}

fn mutant_where(m: &Value) -> String {
    truncate(m.get("name").and_then(Value::as_str).unwrap_or("?"), 240)
}

/// One run's verdict: evidence problems, and the missed mutants (as
/// cargo-mutants describes them) for the caller to check against the lock.
#[derive(Debug, Default)]
pub struct RunVerdict {
    pub errors: Vec<String>,
    /// (mutant JSON, summary) of every mutant no test caught.
    pub missed: Vec<(Value, String)>,
    /// Mutant JSON of every mutant cargo-mutants could not build.
    pub unviable: Vec<Value>,
    /// Mutant JSON of every mutant with an outcome other than Unviable
    /// (rule 1 coverage: an unviable mutant tests nothing).
    pub tested: Vec<Value>,
    /// Mutant JSON of every caught mutant.
    pub caught: Vec<Value>,
}

fn only(e: String) -> RunVerdict {
    RunVerdict {
        errors: vec![e],
        ..RunVerdict::default()
    }
}

/// Judge one run's evidence. `None` evidence = the run's files are missing.
pub fn judge_run(run: &str, ev: Option<&RunEvidence>) -> RunVerdict {
    let mut errs = vec![];
    let Some(ev) = ev else {
        return only(format!(
            "{MUTANTS_MISSING}: planned mutants run `{run}` left no evidence (the sandbox run failed or timed out)"
        ));
    };
    let Some(exit) = ev.exit else {
        return only(format!(
            "{MUTANTS_MISSING}: mutants run `{run}` recorded no exit code"
        ));
    };
    let Some(out) = &ev.outcomes else {
        // cargo-mutants stops before testing when nothing matches the filters
        // (e.g. a diff that only touches comments or test code): exit 0, no
        // outcomes. The sandbox then writes an empty list; a missing list is
        // never "nothing to test" (review-2 J-13).
        let Some(listed) = ev.list.as_ref().and_then(Value::as_array).map(Vec::len) else {
            return only(format!(
                "{MUTANTS_MISSING}: mutants run `{run}` has no mutants list (exit {exit}); the list is required even when it is empty"
            ));
        };
        if exit != 0 || listed != 0 {
            errs.push(format!(
                "{MUTANTS_MISSING}: mutants run `{run}` has no outcomes (exit {exit}, {listed} mutant(s) listed)"
            ));
        }
        return RunVerdict {
            errors: errs,
            ..RunVerdict::default()
        };
    };
    let outcomes = out.get("outcomes").and_then(Value::as_array);
    let Some(outcomes) = outcomes else {
        return only(format!(
            "{MUTANTS_MISSING}: mutants run `{run}`: outcomes.json has no outcomes list"
        ));
    };
    if out.get("end_time").is_none_or(Value::is_null) {
        errs.push(format!(
            "{MUTANTS_MISSING}: mutants run `{run}` did not finish"
        ));
    }
    let mut tested: BTreeSet<String> = BTreeSet::new();
    let mut missed = vec![];
    let mut unviable = vec![];
    let mut with_outcome = vec![];
    let mut caught = vec![];
    for o in outcomes {
        let summary = o.get("summary").and_then(Value::as_str).unwrap_or("");
        match o.get("scenario") {
            Some(Value::String(s)) if s == "Baseline" => {
                if summary != "Success" {
                    errs.push(format!(
                        "{MUTANT_MISSED}: mutants run `{run}`: the tests fail or hang in the unmutated tree (baseline {summary})"
                    ));
                }
            }
            Some(Value::Object(m)) if m.contains_key("Mutant") => {
                let m = &m["Mutant"];
                if let Some(n) = m.get("name").and_then(Value::as_str) {
                    tested.insert(n.to_string());
                }
                match summary {
                    "CaughtMutant" => caught.push(m.clone()),
                    // Timeout (a hang) falls through to missed: D-058.
                    // Unviable: never coverage; passes only if main's
                    // baseline has it or its unit has a caught mutant (judge).
                    "Unviable" => unviable.push(m.clone()),
                    _ => missed.push((m.clone(), summary.to_string())),
                }
                if summary != "Unviable" {
                    with_outcome.push(m.clone());
                }
            }
            _ => errs.push(format!(
                "{MUTANTS_MISSING}: mutants run `{run}`: unknown scenario in outcomes.json"
            )),
        }
    }
    match ev.list.as_ref().and_then(Value::as_array) {
        None => errs.push(format!(
            "{MUTANTS_MISSING}: mutants run `{run}` has no mutants list"
        )),
        Some(list) => {
            let untested = list
                .iter()
                .filter_map(|m| m.get("name").and_then(Value::as_str))
                .filter(|n| !tested.contains(*n))
                .count();
            if untested > 0 {
                errs.push(format!(
                    "{MUTANTS_MISSING}: mutants run `{run}`: {untested} listed mutant(s) have no outcome"
                ));
            }
        }
    }
    RunVerdict {
        errors: errs,
        missed,
        unviable,
        tested: with_outcome,
        caught,
    }
}

pub const MISSED_LOCK: &str = "locks/mutants-missed.lock";
pub const UNVIABLE_LOCK: &str = "locks/mutants-unviable.lock";
/// B1 (part-C review): the commit since which a full night still judges
/// rule 1 (changed units, macro-wrapped units, static logic) and D-058. All
/// of main up to it was judged by a per-PR mutation judge, and every night
/// after D-115 judges from a green night or from it, so no change can be
/// anchored past without rule 1. It may only move forward (to a commit
/// whose code was judged) with a FLYNN card: `locks/` is protected.
pub const FLOOR_LOCK: &str = "locks/mutants-floor.lock";

/// The floor commit in [`FLOOR_LOCK`]: exactly one line that is a full
/// commit sha, besides `#` comments and blank lines.
pub fn parse_floor(text: &str) -> Result<String, String> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    match lines.as_slice() {
        [one] if flynn::util::is_commit(one) => Ok(one.to_string()),
        _ => Err(format!(
            "{FLOOR_LOCK}: want exactly one full commit sha besides comments"
        )),
    }
}

/// A missed mutant, keyed so that it survives line moves but not code
/// changes: file, enclosing function, the mutation (cargo-mutants'
/// description without the location) and a hash of the function's tokens,
/// read from the judged tree.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MissedKey {
    pub file: String,
    pub function: String,
    pub mutation: String,
    pub hash: String,
    /// Where in the function: `t<N>`, the index of the mutated token in the
    /// function's token stream (formatting-proof), or `?` without a span.
    /// Identical mutations at two places in one function are two keys, so
    /// the lock is a set, never a count (review-2 J-15.b, D-009).
    pub pos: String,
}

/// The lock: the set of allowed keys (identity, not counts).
pub type MissedLock = BTreeSet<MissedKey>;

const MISSED_HEADER: &str = "\
# Mutants already missed on main (cargo-mutants, full workspace run). One per
# line, tab-separated: <file>\\t<function>\\t<mutation>\\t<function hash>\\t<token position>.
# A missed mutant not listed here fails the judge (rule mutant-missed); the
# hash ties an entry to the function's current code, so changing a function
# re-arms its mutants. A mutant that timed out is listed too: a hang is not
# caught (D-058). Generated by `xtask mutants-lock`. Any change to this
# file is a protected change (locks/): it needs a FLYNN KEY card.
";

const UNVIABLE_HEADER: &str = "\
# Mutants cargo-mutants cannot build on main (full workspace run, the same
# key as locks/mutants-missed.lock). An unviable mutant in a PR's evidence
# that is not listed here fails the judge (rule mutant-unviable): a PR must
# not turn a viable mutant into an unviable one. Generated by
# `xtask mutants-lock`. A protected change (locks/): FLYNN KEY card.
";

fn span_lines(v: &Value) -> Option<(usize, usize)> {
    let l = |k: &str| v.get(k)?.get("line")?.as_u64().map(|x| x as usize);
    Some((l("start")?, l("end")?))
}

/// Key of a missed mutant against the judged tree.
pub fn missed_key(m: &Value, head: &Tree) -> MissedKey {
    let s = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or("?").to_string();
    let file = s("file");
    let name = s("name");
    let mutation = name
        .split_once(": ")
        .map(|(_, d)| d.to_string())
        .unwrap_or(name);
    let f = m.get("function").filter(|f| !f.is_null());
    let function = f
        .and_then(|f| f.get("function_name"))
        .and_then(Value::as_str)
        .unwrap_or("(none)")
        .to_string();
    let span = f
        .and_then(|f| f.get("span"))
        .or_else(|| m.get("span"))
        .and_then(span_lines);
    let text: String = match (head.get(&file), span) {
        (Some(t), Some((a, b))) if a >= 1 && b >= a => t
            .lines()
            .skip(a - 1)
            .take(b - a + 1)
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    };
    // Token-normalized when it lexes (formatting changes keep the key).
    let parsed = text.parse::<proc_macro2::TokenStream>().ok();
    let norm = parsed
        .as_ref()
        .map(|t| t.to_string())
        .unwrap_or_else(|| text.split_whitespace().collect::<Vec<_>>().join(" "));
    let at = m.get("span").and_then(|s| s.get("start")).and_then(|p| {
        Some((
            p.get("line")?.as_u64()? as usize,
            p.get("column")?.as_u64()? as usize,
        ))
    });
    let pos = match (parsed, span, at) {
        (Some(ts), Some((a, _)), Some((line, col))) if line >= a && col >= 1 => {
            format!("t{}", tokens_before(&ts, (line - a + 1, col - 1)))
        }
        _ => "?".to_string(),
    };
    MissedKey {
        file,
        function,
        mutation,
        hash: crate::rustsrc::hash_str(&norm),
        pos,
    }
}

/// How many tokens (leaves and group delimiters) start before `at` (1-based
/// line, 0-based column, relative to the stream's text).
fn tokens_before(ts: &proc_macro2::TokenStream, at: (usize, usize)) -> usize {
    use proc_macro2::TokenTree;
    let before = |s: proc_macro2::Span| {
        let p = s.start();
        (p.line, p.column) < at
    };
    let mut n = 0;
    for t in ts.clone() {
        match t {
            TokenTree::Group(g) => {
                n += usize::from(before(g.span_open()));
                n += tokens_before(&g.stream(), at);
                n += usize::from(before(g.span_close()));
            }
            t => n += usize::from(before(t.span())),
        }
    }
    n
}

/// Parse `locks/mutants-missed.lock` or `locks/mutants-unviable.lock`
/// (`name` is the path, for messages). A duplicate line is an error: the
/// lock is a set.
///
/// A 4-field line (`<file>\t<function>\t<mutation>\t<hash>`) is the
/// format main's judge read before token positions (review-2 P4). It is
/// accepted so the lock can stay readable by the judge that merges this
/// format (the bootstrap), and it is inert: without a position it never
/// matches a missed mutant (as `?` never does), so it allows nothing.
/// `xtask mutants-lock` writes only 5-field lines.
pub fn parse_key_lock(name: &str, text: &str) -> Result<MissedLock, String> {
    let mut out = MissedLock::new();
    for (n, l) in text.lines().enumerate() {
        if l.trim().is_empty() || l.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = l.split('\t').collect();
        let (file, function, mutation, hash, pos) = match f.as_slice() {
            [file, function, mutation, hash, pos] => (file, function, mutation, hash, Some(pos)),
            [file, function, mutation, hash] => (file, function, mutation, hash, None),
            _ => {
                return Err(format!(
                    "{name}:{}: want <file>\\t<function>\\t<mutation>\\t<hash>\\t<pos>",
                    n + 1
                ));
            }
        };
        if hash.len() != 16 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("{name}:{}: bad hash", n + 1));
        }
        let Some(pos) = pos else {
            continue;
        };
        let pos_ok = *pos == "?"
            || pos
                .strip_prefix('t')
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
        if !pos_ok {
            return Err(format!("{name}:{}: bad token position", n + 1));
        }
        let k = MissedKey {
            file: file.to_string(),
            function: function.to_string(),
            mutation: mutation.to_string(),
            hash: hash.to_string(),
            pos: pos.to_string(),
        };
        if !out.insert(k) {
            return Err(format!("{name}:{}: duplicate entry", n + 1));
        }
    }
    Ok(out)
}

fn format_keys(header: &str, keys: &[MissedKey]) -> String {
    let v: BTreeSet<&MissedKey> = keys.iter().collect();
    let mut s = header.to_string();
    for k in v {
        s.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            k.file, k.function, k.mutation, k.hash, k.pos
        ));
    }
    s
}

pub fn format_missed_lock(keys: &[MissedKey]) -> String {
    format_keys(MISSED_HEADER, keys)
}

pub fn format_unviable_lock(keys: &[MissedKey]) -> String {
    format_keys(UNVIABLE_HEADER, keys)
}

/// Read one run's evidence from every shard directory (`DIR/shard-<k>/`).
pub fn read_shards(
    dir: &Path,
    run: &str,
    shards: usize,
) -> Result<Vec<Option<RunEvidence>>, String> {
    (0..shards)
        .map(|k| {
            let d = dir.join(format!("shard-{k}"));
            let ev = read_run(&d, run)?;
            Ok((ev.exit.is_some() || ev.outcomes.is_some() || ev.list.is_some()).then_some(ev))
        })
        .collect()
}

/// A lock from the head tree; a malformed one is reported under `rule`.
fn head_lock(head: &Tree, path: &str, rule: &str, errs: &mut Vec<String>) -> MissedLock {
    match head.get(path) {
        Some(t) => parse_key_lock(path, t).unwrap_or_else(|e| {
            errs.push(format!("{rule}: {e}"));
            MissedLock::new()
        }),
        None => MissedLock::new(),
    }
}

/// (file, line, column) where a mutant's span starts (1-based).
fn mutant_start(m: &Value) -> Option<(String, usize, usize)> {
    let file = m.get("file")?.as_str()?.to_string();
    let p = m.get("span")?.get("start")?;
    let line = p.get("line")?.as_u64()? as usize;
    let col = p.get("column")?.as_u64()? as usize;
    Some((file, line, col))
}

/// Does `u` contain the position (line, column)? By line AND column: a
/// mutant of a decoy fn written on the unit's last line, after its closing
/// brace, is outside it (review F1).
fn contains(u: &Unit, line: usize, col: usize) -> bool {
    (u.start, u.start_col) <= (line, col) && (line, col) <= (u.end, u.end_col)
}

/// Rule 1 (review-2 J-10.f): every changed unit needs a mutant in the
/// evidence whose span starts inside it (line and column). A changed macro
/// unit is never covered: cargo-mutants never mutates inside a macro call,
/// so a mutant "in" one is a decoy (review F1).
pub fn uncovered<'a>(units: &'a [Unit], tested: &[Value]) -> Vec<&'a Unit> {
    let at: Vec<(String, usize, usize)> = tested.iter().filter_map(mutant_start).collect();
    units
        .iter()
        .filter(|u| {
            !u.exempt
                && (u.kind == "macro"
                    || !at
                        .iter()
                        .any(|(f, l, c)| *f == u.file && contains(u, *l, *c)))
        })
        .collect()
}

/// The innermost unit a mutant's span starts in.
fn unit_of<'a>(units: &'a [Unit], m: &Value) -> Option<&'a Unit> {
    let (file, line, col) = mutant_start(m)?;
    units
        .iter()
        .filter(|u| u.file == file && contains(u, line, col))
        .min_by_key(|u| (u.end - u.start, u.end_col.abs_diff(u.start_col)))
}

/// The unviable mutants that count (review-2 P4): an unviable mutant the
/// lock lacks passes only if its unit (the innermost of `units` its span
/// starts in) has a caught mutant, because the unit is still pinned by the
/// tests. Shared by the gate's verdict and the product night's (D-150).
pub fn unpinned_unviable<'a>(
    units: &[Unit],
    caught: &[Value],
    unviable: &'a [Value],
) -> Vec<&'a Value> {
    let caught_units: Vec<&Unit> = caught.iter().filter_map(|m| unit_of(units, m)).collect();
    unviable
        .iter()
        .filter(|m| !unit_of(units, m).is_some_and(|u| caught_units.contains(&u)))
        .collect()
}

/// A lock key matches only with a known position (`?` never matches,
/// review-2 P4).
fn locked(lock: &MissedLock, k: &MissedKey) -> bool {
    k.pos != "?" && lock.contains(k)
}

fn capped(
    errs: &mut Vec<String>,
    rule: &str,
    items: &[String],
    what: &str,
    msg: &dyn Fn(&str) -> String,
) {
    for m in items.iter().take(30) {
        errs.push(msg(m));
    }
    if items.len() > 30 {
        errs.push(format!("{rule}: ... and {} more {what}", items.len() - 30));
    }
}

/// The `mutant-missed` error for one missed mutant (`m` as cargo-mutants
/// names it). A timeout is a hang, never a catch (D-058).
fn missed_message(m: &str, summary: &str) -> String {
    if summary == "Timeout" {
        format!(
            "{MUTANT_MISSED}: mutant timed out (a hang is not caught, D-058): {m} (Timeout; not in {MISSED_LOCK}). Make the tests fail fast on it; a TCE or Kani certificate or a card can clear a hang that cannot be fixed"
        )
    } else {
        format!(
            "{MUTANT_MISSED}: assertion weakened or code untested: no test fails when cargo-mutants changes {m} ({summary}; not in {MISSED_LOCK})"
        )
    }
}

/// Does `tested` hold a mutant in package `pkg` (by its file, under the
/// package directory from the trusted plan)? A planned package with no
/// known directory never passes.
fn package_tested(plan: &Plan, pkg: &str, tested: &[Value]) -> bool {
    let Some(dir) = plan.package_dirs.get(pkg) else {
        return false;
    };
    let prefix = format!("{dir}/");
    tested.iter().any(|m| {
        m.get("file")
            .and_then(Value::as_str)
            .is_some_and(|f| f.starts_with(&prefix))
    })
}

/// Judge every planned run from the evidence directory (`DIR/shard-<k>/`
/// for k in 0..shards). Missed mutants listed in the head tree's
/// `locks/mutants-missed.lock` (already missed on main) are allowed;
/// unviable ones only if listed in `locks/mutants-unviable.lock`; every
/// changed unit needs a mutant (rule 1).
pub fn judge(
    plan: &Plan,
    dir: Option<&Path>,
    shards: usize,
    head: &Tree,
) -> Result<Vec<String>, String> {
    judge_counted(plan, dir, shards, head).map(|(errs, _)| errs)
}

/// Totals of a judged evidence set (the nightly's marker, D-115).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// Mutants with an outcome other than unviable.
    pub tested: usize,
    pub caught: usize,
}

/// [`judge`], with the totals.
pub fn judge_counted(
    plan: &Plan,
    dir: Option<&Path>,
    shards: usize,
    head: &Tree,
) -> Result<(Vec<String>, Counts), String> {
    let mut errs = vec![];
    if shards == 0 {
        return Err("--mutants-shards must be at least 1".into());
    }
    let lock = head_lock(head, MISSED_LOCK, MUTANT_MISSED, &mut errs);
    let unviable_lock = head_lock(head, UNVIABLE_LOCK, MUTANT_UNVIABLE, &mut errs);
    let mut new_missed = vec![];
    let mut new_unviable = vec![];
    let mut tested = vec![];
    let mut caught = vec![];
    let mut unviable_new: Vec<Value> = vec![];
    // A mutant can be in both runs (changed code in a planned package): judge it once.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut seen_unviable: BTreeSet<String> = BTreeSet::new();
    let name_of = |m: &Value| {
        m.get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    // D-058: every planned package needs a tested mutant in the packages run
    // (judged when every shard of that run left evidence; a missing shard is
    // its own error).
    let mut in_packages_run: Vec<Value> = vec![];
    let mut packages_complete = true;
    for run in plan.runs() {
        let evs = match dir {
            Some(d) => read_shards(d, run, shards)?,
            None => (0..shards).map(|_| None).collect(),
        };
        // The full run mutates every package whole: it is the packages run
        // of a full night (B1).
        let whole = run == "packages" || run == "full";
        if whole {
            packages_complete = evs.iter().all(Option::is_some);
        }
        for (k, ev) in evs.iter().enumerate() {
            let label = if shards == 1 {
                run.to_string()
            } else {
                format!("{run} shard {k}/{shards}")
            };
            let v = judge_run(&label, ev.as_ref());
            errs.extend(v.errors);
            if whole {
                in_packages_run.extend(v.tested.iter().cloned());
            }
            tested.extend(v.tested);
            caught.extend(v.caught);
            for (m, summary) in v.missed {
                let name = name_of(&m);
                if !name.is_empty() && !seen.insert(name) {
                    continue;
                }
                if !locked(&lock, &missed_key(&m, head)) {
                    new_missed.push(missed_message(&mutant_where(&m), &summary));
                }
            }
            for m in v.unviable {
                let name = name_of(&m);
                if !name.is_empty() && !seen_unviable.insert(name) {
                    continue;
                }
                if !locked(&unviable_lock, &missed_key(&m, head)) {
                    unviable_new.push(m);
                }
            }
        }
    }
    for m in unpinned_unviable(&plan.head_units, &caught, &unviable_new) {
        new_unviable.push(mutant_where(m));
    }
    capped(
        &mut errs,
        MUTANT_MISSED,
        &new_missed,
        "missed mutants",
        &|m| m.to_string(),
    );
    let empty: Vec<String> = plan
        .packages
        .iter()
        .filter(|p| packages_complete && !package_tested(plan, p, &in_packages_run))
        .map(|p| truncate(p, 120))
        .collect();
    capped(&mut errs, MUTANTS_MISSING, &empty, "packages", &|p| {
        format!(
            "{MUTANTS_MISSING}: nothing to test: the packages run holds no tested mutant in package `{p}`, whose tests changed; nothing shows those tests catch anything, and nothing to test is not caught (D-058)"
        )
    });
    capped(
        &mut errs,
        MUTANT_UNVIABLE,
        &new_unviable,
        "unviable mutants",
        &|m| {
            format!(
                "{MUTANT_UNVIABLE}: cargo-mutants could not build {m}; main's baseline does not have that unviable mutant ({UNVIABLE_LOCK}) and no mutant of its unit was caught: an unviable mutant is not a caught one"
            )
        },
    );
    let gap = |u: &Unit| {
        format!(
            "{}:{}-{} {} {}",
            truncate(&u.file, 160),
            u.start,
            u.end,
            u.kind,
            truncate(&u.label, 120)
        )
    };
    let (mut fns, mut macros, mut statics) = (vec![], vec![], vec![]);
    for u in uncovered(&plan.changed_units, &tested) {
        match u.kind {
            "macro" => macros.push(gap(u)),
            "static" | "const" => statics.push(gap(u)),
            _ => fns.push(gap(u)),
        }
    }
    capped(&mut errs, MUTANTS_MISSING, &fns, "uncovered units", &|g| {
        format!(
            "{MUTANTS_MISSING}: changed code with no mutant in the evidence: {g}. cargo-mutants cannot mutate it (an empty body, unsafe, `new`, a Default impl, ...). Clear it by refactoring so it can be mutated (a TCE or Kani certificate and a card come later, D-040)"
        )
    });
    capped(
        &mut errs,
        MUTANTS_MISSING,
        &macros,
        "changed macro units",
        &|g| {
            format!(
                "{MUTANTS_MISSING}: changed macro unit {g}: cargo-mutants never mutates inside a macro call, so no mutant can cover it (review F1). Move the fn out of the macro (a TCE or Kani certificate and a card come later, D-040)"
            )
        },
    );
    capped(
        &mut errs,
        STATIC_LOGIC,
        &statics,
        "changed static/const initializers",
        &|g| {
            format!(
                "{STATIC_LOGIC}: changed {g}: its initializer holds logic (a closure, call, block, ...) that no mutant covers; cargo-mutants does not mutate it there (review F2). Move the logic into a fn"
            )
        },
    );
    let counts = Counts {
        tested: tested.len(),
        caught: caught.len(),
    };
    Ok((errs, counts))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::rustsrc::{scan, tests::tree};
    use serde_json::json;

    const MANIFEST: &str = "[package]\nname = \"v\"\nversion = \"0.0.0\"\n";
    const LIB: &str = "pub fn add(a: u32, b: u32) -> u32 { a + b }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert_eq!(super::add(2, 3), 5); }\n}\n";

    fn trees(lib: &str) -> (Tree, Tree) {
        (
            tree(&[
                ("crates/v/Cargo.toml", MANIFEST),
                ("crates/v/src/lib.rs", LIB),
            ]),
            tree(&[
                ("crates/v/Cargo.toml", MANIFEST),
                ("crates/v/src/lib.rs", lib),
            ]),
        )
    }

    fn plan_of(lib: &str) -> Plan {
        let (b, h) = trees(lib);
        plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap())
    }

    /// D-147, D-150: product code changes (tests, helpers, shipped fns,
    /// fixtures, a build script) plan nothing for the gate's night; the
    /// same change in a gate crate does.
    #[test]
    fn product_code_is_never_in_the_gate_s_plan() {
        let list = (
            crate::rustsrc::testattr::LIST,
            include_str!("../../../locks/product/test-attributes"),
        );
        let files = |root: &str, lib: &str, data: &str| -> Vec<(String, String)> {
            vec![
                (
                    format!("{root}/v/Cargo.toml"),
                    format!("{MANIFEST}edition = \"2021\"\n"),
                ),
                (format!("{root}/v/src/lib.rs"), lib.to_string()),
                (
                    format!("{root}/v/tests/fixtures/data.txt"),
                    data.to_string(),
                ),
            ]
        };
        let plan_in = |root: &str| {
            let weak = LIB
                .replace(
                    "assert_eq!(super::add(2, 3), 5)",
                    "assert!(super::add(2, 3) > 0)",
                )
                .replace("a + b", "b + a");
            let own = |v: &[(String, String)]| {
                let mut f: Vec<(&str, &str)> =
                    v.iter().map(|(p, t)| (p.as_str(), t.as_str())).collect();
                f.push(list);
                tree(&f)
            };
            let (b, h) = (
                own(&files(root, LIB, "1\n")),
                own(&files(root, &weak, "2\n")),
            );
            let (bs, hs) = (scan(&b).unwrap(), scan(&h).unwrap());
            assert_eq!(hs.tests.len(), 1, "{root}: the scan itself sees the test");
            assert_eq!(hs.packages[0].dir, format!("{root}/v"));
            plan(&b, &h, &bs, &hs)
        };
        let gate = plan_in("crates");
        assert_eq!(gate.packages, ["v".to_string()].into());
        assert_eq!(gate.diff_files, vec!["crates/v/src/lib.rs".to_string()]);
        assert_eq!(gate.changed_units.len(), 1);
        assert_eq!(gate.head_units.len(), 1);
        let product = plan_in("flynnos/crates");
        assert!(product.is_empty(), "{product:?}");
        assert!(product.packages.is_empty() && product.diff_files.is_empty());
        assert!(product.changed_units.is_empty() && product.head_units.is_empty());
        assert!(product.package_dirs.is_empty() && product.whole_packages.is_empty());
        assert_eq!(product.cover_diff, "");
        assert!(product.runs().is_empty());
    }

    #[test]
    fn plan_follows_changed_tests_and_changed_code() {
        assert!(plan_of(LIB).is_empty());
        let weakened = plan_of(&LIB.replace(
            "assert_eq!(super::add(2, 3), 5)",
            "assert!(super::add(2, 3) > 0)",
        ));
        assert_eq!(weakened.packages, ["v".to_string()].into());
        assert_eq!(weakened.runs(), vec!["diff", "packages"]);
        let code = plan_of(&LIB.replace("a + b", "b + a"));
        assert!(code.packages.is_empty());
        assert_eq!(code.diff_files, vec!["crates/v/src/lib.rs".to_string()]);
        assert_eq!(code.runs(), vec!["diff"]);
    }

    #[test]
    fn plan_follows_changed_test_helpers() {
        // A helper (not a #[test] fn) in a cfg(test) module.
        let base = LIB.replace(
            "mod tests {\n",
            "mod tests {\n    fn check(got: u32, want: u32) { assert_eq!(got, want); }\n",
        );
        let weak = base.replace("assert_eq!(got, want);", "assert!(got > 0 || want == 0);");
        let t = |lib: &str| {
            tree(&[
                ("crates/v/Cargo.toml", MANIFEST),
                ("crates/v/src/lib.rs", lib),
            ])
        };
        let (b, h) = (t(&base), t(&weak));
        let p = plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap());
        assert_eq!(p.packages, ["v".to_string()].into(), "{p:?}");
        // tests/common/mod.rs, reached from an integration test.
        let it = |common: &str| {
            tree(&[
                ("crates/v/Cargo.toml", MANIFEST),
                ("crates/v/src/lib.rs", LIB),
                (
                    "crates/v/tests/it.rs",
                    "mod common;\n#[test]\nfn t() { common::check(1); }\n",
                ),
                ("crates/v/tests/common/mod.rs", common),
            ])
        };
        let (b, h) = (
            it("pub fn check(x: u32) { assert_eq!(x, 1); }\n"),
            it("pub fn check(_x: u32) {}\n"),
        );
        let p = plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap());
        assert_eq!(p.packages, ["v".to_string()].into(), "{p:?}");
        // A shipped-code-only change does not plan the package run.
        let (b, h) = (t(&base), t(&base.replace("a + b", "b + a")));
        assert!(
            plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap())
                .packages
                .is_empty()
        );
    }

    #[test]
    fn plan_follows_changed_fixtures_and_unreached_files() {
        let t = |data: &str| {
            tree(&[
                ("crates/v/Cargo.toml", MANIFEST),
                ("crates/v/src/lib.rs", LIB),
                ("crates/v/tests/fixtures/expected.json", data),
            ])
        };
        let (b, h) = (t("{\"sum\": 5}\n"), t("{\"sum\": 0}\n"));
        let p = plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap());
        assert_eq!(p.packages, ["v".to_string()].into(), "{p:?}");
        assert!(p.diff_files.is_empty());
        // An unchanged fixture plans nothing.
        let p = plan(&b, &b, &scan(&b).unwrap(), &scan(&b).unwrap());
        assert!(p.is_empty(), "{p:?}");
    }

    pub fn mutant(name: &str, summary: &str) -> Value {
        json!({"scenario": {"Mutant": {"name": name, "package": "v", "file": "crates/v/src/lib.rs",
            "function": null, "span": {"start": {"line": 1, "column": 1}, "end": {"line": 1, "column": 9}},
            "replacement": "1", "genre": "FnValue"}}, "summary": summary})
    }

    pub fn evidence(outcomes: &[(&str, &str)]) -> RunEvidence {
        let mut all = vec![json!({"scenario": "Baseline", "summary": "Success"})];
        all.extend(outcomes.iter().map(|(n, s)| mutant(n, s)));
        RunEvidence {
            exit: Some(if outcomes.iter().any(|(_, s)| *s == "MissedMutant") {
                2
            } else {
                0
            }),
            list: Some(Value::Array(
                outcomes.iter().map(|(n, _)| json!({"name": n})).collect(),
            )),
            outcomes: Some(json!({"outcomes": all, "end_time": "2026-12-01T00:00:00Z"})),
        }
    }

    #[test]
    fn missed_mutants_are_reported_for_the_lock_check() {
        let ev = evidence(&[
            ("replace add -> u32 with 0", "CaughtMutant"),
            ("replace add -> u32 with 1", "MissedMutant"),
            ("replace + with * in add", "Unviable"),
        ]);
        let v = judge_run("packages", Some(&ev));
        assert!(v.errors.is_empty(), "{:?}", v.errors);
        assert_eq!(v.missed.len(), 1);
        // Unviable is handed to the judge for the baseline check, not passed.
        assert_eq!(v.unviable.len(), 1);
        // Unviable is never coverage; only the caught one is "caught".
        assert_eq!(v.tested.len(), 2);
        assert_eq!(v.caught.len(), 1);
        assert_eq!(v.missed[0].0["name"], "replace add -> u32 with 1");
        assert!(
            judge_run("packages", Some(&evidence(&[("m", "CaughtMutant")])))
                .missed
                .is_empty()
        );
    }

    #[test]
    fn incomplete_or_missing_evidence_fails_closed() {
        let errs = |run: &str, ev: Option<&RunEvidence>| judge_run(run, ev).errors;
        assert!(errs("diff", None)[0].starts_with(MUTANTS_MISSING));
        let mut ev = evidence(&[("m", "CaughtMutant")]);
        ev.list = Some(json!([{"name": "m"}, {"name": "never-ran"}]));
        assert!(
            errs("diff", Some(&ev))
                .iter()
                .any(|e| e.contains("have no outcome"))
        );
        let mut ev = evidence(&[("m", "CaughtMutant")]);
        ev.outcomes.as_mut().unwrap()["end_time"] = Value::Null;
        assert!(
            errs("diff", Some(&ev))
                .iter()
                .any(|e| e.contains("did not finish"))
        );
        let mut ev = evidence(&[]);
        ev.outcomes.as_mut().unwrap()["outcomes"][0]["summary"] = json!("Failure");
        assert!(errs("diff", Some(&ev))[0].contains("baseline Failure"));
        // No outcomes is fine only for "nothing to mutate" (exit 0, empty list).
        let ev = |exit, list: Option<Value>| RunEvidence {
            exit,
            list,
            outcomes: None,
        };
        assert!(errs("diff", Some(&ev(Some(0), Some(json!([]))))).is_empty());
        assert!(!errs("diff", Some(&ev(Some(4), Some(json!([]))))).is_empty());
        assert!(!errs("diff", Some(&ev(None, Some(json!([]))))).is_empty());
        assert!(!errs("diff", Some(&ev(Some(0), Some(json!([{"name": "m"}]))))).is_empty());
    }

    /// R7 (review-2 J-13): exit 0 with no outcomes and no mutants list is
    /// not "nothing to test"; the list is required even when it is empty.
    #[test]
    fn a_missing_mutants_list_is_missing_even_at_exit_0() {
        let ev = RunEvidence {
            exit: Some(0),
            list: None,
            outcomes: None,
        };
        let e = judge_run("diff", Some(&ev)).errors;
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with(MUTANTS_MISSING) && e[0].contains("no mutants list"));
        let mut ev = evidence(&[("m", "CaughtMutant")]);
        ev.list = None;
        assert!(
            judge_run("diff", Some(&ev))
                .errors
                .iter()
                .any(|e| e.contains("no mutants list"))
        );
    }

    const SRC: &str = "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n";

    fn located(name: &str) -> Value {
        json!({"name": format!("crates/v/src/lib.rs:2:5: {name}"), "file": "crates/v/src/lib.rs",
            "function": {"function_name": "add", "return_type": "-> u32",
                "span": {"start": {"line": 1, "column": 1}, "end": {"line": 3, "column": 2}}},
            "span": {"start": {"line": 2, "column": 5}, "end": {"line": 2, "column": 10}}})
    }

    #[test]
    fn missed_keys_follow_the_function_code_not_its_position() {
        let t = tree(&[("crates/v/src/lib.rs", SRC)]);
        let k = missed_key(&located("replace + with * in add"), &t);
        assert_eq!(k.file, "crates/v/src/lib.rs");
        assert_eq!(k.function, "add");
        assert_eq!(k.mutation, "replace + with * in add");
        let reformatted = tree(&[(
            "crates/v/src/lib.rs",
            "pub fn add(a: u32, b: u32) -> u32 { a + b }\n\n\n",
        )]);
        let mut m = located("replace + with * in add");
        m["function"]["span"]["end"]["line"] = json!(1);
        // The same `a` token, now on line 1 (column 1-based).
        m["span"]["start"] = json!({"line": 1, "column": 37});
        let r = missed_key(&m, &reformatted);
        assert_eq!(
            (r.hash.as_str(), r.pos.as_str()),
            (k.hash.as_str(), k.pos.as_str())
        );
        let changed = tree(&[("crates/v/src/lib.rs", &SRC.replace("a + b", "b + a"))]);
        assert_ne!(
            missed_key(&located("replace + with * in add"), &changed).hash,
            k.hash
        );
        // The lock is a set (J-15.b): one line per key, a repeat is refused.
        let text = format_missed_lock(&[k.clone(), k.clone()]);
        let lock = parse_key_lock(MISSED_LOCK, &text).unwrap();
        assert!(lock.contains(&k) && lock.len() == 1);
        let line = text.lines().last().unwrap();
        assert!(parse_key_lock(MISSED_LOCK, &format!("{text}{line}\n")).is_err());
        assert!(parse_key_lock(MISSED_LOCK, "a\tb\tc\n").is_err());
        assert!(parse_key_lock(MISSED_LOCK, &line.replace("\tt", "\tx")).is_err());
    }

    /// R7 (review-2 J-15.b): two identical mutations at two places in one
    /// fn are two keys, so locking one never allows the other.
    #[test]
    fn identical_mutations_in_one_fn_are_distinct_keys() {
        let src = "pub fn f(a: u64) -> u64 {\n    (a >> 1) ^ (a >> 2)\n}\n";
        let t = tree(&[("crates/v/src/lib.rs", src)]);
        let at = |col: u64| {
            json!({"name": format!("crates/v/src/lib.rs:2:{col}: replace >> with << in f"),
                "file": "crates/v/src/lib.rs",
                "function": {"function_name": "f",
                    "span": {"start": {"line": 1, "column": 1}, "end": {"line": 3, "column": 2}}},
                "span": {"start": {"line": 2, "column": col}, "end": {"line": 2, "column": col + 2}}})
        };
        let (k1, k2) = (missed_key(&at(8), &t), missed_key(&at(19), &t));
        assert_eq!(
            (k1.hash.as_str(), k1.mutation.as_str()),
            (k2.hash.as_str(), k2.mutation.as_str())
        );
        assert_ne!(k1.pos, k2.pos);
        assert!(k1.pos.starts_with('t') && k2.pos.starts_with('t'));
    }

    fn write_shard(d: &Path, run: &str, ev: RunEvidence) {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(
            d.join(format!("mutants-{run}.exit")),
            format!("{}\n", ev.exit.unwrap()),
        )
        .unwrap();
        if let Some(l) = ev.list {
            std::fs::write(d.join(format!("mutants-{run}-list.json")), l.to_string()).unwrap();
        }
        if let Some(o) = ev.outcomes {
            std::fs::write(d.join(format!("mutants-{run}.json")), o.to_string()).unwrap();
        }
    }

    fn evidence_of(ms: &[(Value, &str)]) -> RunEvidence {
        let mut all = vec![json!({"scenario": "Baseline", "summary": "Success"})];
        all.extend(
            ms.iter()
                .map(|(m, s)| json!({"scenario": {"Mutant": m}, "summary": s})),
        );
        RunEvidence {
            exit: Some(0),
            list: Some(Value::Array(ms.iter().map(|(m, _)| m.clone()).collect())),
            outcomes: Some(json!({"outcomes": all, "end_time": "2026-12-01T00:00:00Z"})),
        }
    }

    #[test]
    fn judge_reads_shards_and_allows_only_locked_misses() {
        let d = std::env::temp_dir().join(format!("xtask-mutants-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = Plan {
            diff_files: vec!["crates/v/src/lib.rs".into()],
            packages: ["v".to_string()].into(),
            changed_units: vec![],
            head_units: vec![],
            package_dirs: [("v".to_string(), "crates/v".to_string())].into(),
            ..Plan::default()
        };
        let head = tree(&[("crates/v/src/lib.rs", SRC)]);
        // No evidence at all: both runs, both shards, are missing.
        let e = judge(&p, Some(&d), 2, &head).unwrap();
        assert_eq!(e.len(), 4, "{e:?}");
        assert!(e.iter().all(|x| x.starts_with(MUTANTS_MISSING)));
        let old = located("replace add -> u32 with 1");
        let new = located("replace + with * in add");
        write_shard(
            &d.join("shard-0"),
            "diff",
            RunEvidence {
                exit: Some(0),
                list: Some(json!([])),
                outcomes: None,
            },
        );
        write_shard(
            &d.join("shard-1"),
            "diff",
            RunEvidence {
                exit: Some(0),
                list: Some(json!([])),
                outcomes: None,
            },
        );
        write_shard(
            &d.join("shard-0"),
            "packages",
            evidence_of(&[(old.clone(), "MissedMutant")]),
        );
        write_shard(
            &d.join("shard-1"),
            "packages",
            evidence_of(&[(new.clone(), "MissedMutant")]),
        );
        let e = judge(&p, Some(&d), 2, &head).unwrap();
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e.iter().all(|x| x.contains("assertion weakened")));
        // Lock the old miss: only the new one is left.
        let lock = format_missed_lock(&[missed_key(&old, &head)]);
        let locked = tree(&[("crates/v/src/lib.rs", SRC), (MISSED_LOCK, &lock)]);
        let e = judge(&p, Some(&d), 2, &locked).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("replace + with * in add") && e[0].contains(MISSED_LOCK));
        assert!(judge(&Plan::default(), None, 1, &head).unwrap().is_empty());
        assert!(judge(&p, None, 0, &head).is_err());
        // The same mutant reported by both runs is judged (and locked) once.
        write_shard(
            &d.join("shard-0"),
            "diff",
            evidence_of(&[(new.clone(), "MissedMutant")]),
        );
        let lock = format_missed_lock(&[missed_key(&old, &head), missed_key(&new, &head)]);
        let locked = tree(&[("crates/v/src/lib.rs", SRC), (MISSED_LOCK, &lock)]);
        let e = judge(&p, Some(&d), 2, &locked).unwrap();
        assert!(e.is_empty(), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    fn unit_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("xtask-mutants-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// R7 (review-2 J-13): an unviable mutant passes only if main's
    /// baseline has the same one (by identity).
    #[test]
    fn unviable_mutants_must_match_the_baseline() {
        let d = unit_dir("unviable");
        let p = Plan {
            diff_files: vec!["crates/v/src/lib.rs".into()],
            packages: BTreeSet::new(),
            changed_units: vec![],
            head_units: vec![],
            package_dirs: BTreeMap::new(),
            ..Plan::default()
        };
        let head = tree(&[("crates/v/src/lib.rs", SRC)]);
        let m = located("replace + with * in add");
        write_shard(
            &d.join("shard-0"),
            "diff",
            evidence_of(&[(m.clone(), "Unviable")]),
        );
        let e = judge(&p, Some(&d), 1, &head).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with(MUTANT_UNVIABLE), "{e:?}");
        let lock = format_unviable_lock(&[missed_key(&m, &head)]);
        let based = tree(&[("crates/v/src/lib.rs", SRC), (UNVIABLE_LOCK, &lock)]);
        assert!(judge(&p, Some(&d), 1, &based).unwrap().is_empty());
        // D-058: a timeout is not caught (and the unviable lock never clears it).
        write_shard(&d.join("shard-0"), "diff", evidence_of(&[(m, "Timeout")]));
        let e = judge(&p, Some(&d), 1, &based).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with(MUTANT_MISSED) && e[0].contains("timed out"),
            "{e:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// R7 (D-058, review-2 J-13): a mutant that times out is NOT caught. It
    /// is a miss of its own kind: never coverage for an unviable mutant's
    /// unit, cleared only by main's missed lock (a card), and main's
    /// baseline lists it there (mutants-lock).
    #[test]
    fn a_timeout_is_not_caught() {
        let v = judge_run("diff", Some(&evidence_of(&[(located("m"), "Timeout")])));
        assert!(v.errors.is_empty(), "{:?}", v.errors);
        assert!(v.caught.is_empty());
        assert_eq!(v.missed.len(), 1);
        assert_eq!(v.missed[0].1, "Timeout");
        // Still tested (it ran), so a changed unit is covered by it; the miss is
        // reported on its own.
        assert_eq!(v.tested.len(), 1);

        let d = unit_dir("timeout");
        let p = Plan {
            diff_files: vec!["crates/v/src/lib.rs".into()],
            ..Plan::default()
        };
        let head = tree(&[("crates/v/src/lib.rs", SRC)]);
        let hung = located("replace + with * in add");
        write_shard(
            &d.join("shard-0"),
            "diff",
            evidence_of(&[(hung.clone(), "Timeout")]),
        );
        let e = judge(&p, Some(&d), 1, &head).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with(&format!("{MUTANT_MISSED}: mutant timed out"))
                && e[0].contains("D-058")
                && e[0].contains("replace + with * in add (Timeout;"),
            "{e:?}"
        );
        // Main's baseline already hangs on it (listed in the missed lock, a
        // FLYNN-card file): not new, so it passes.
        let lock = format_missed_lock(&[missed_key(&hung, &head)]);
        let locked = tree(&[("crates/v/src/lib.rs", SRC), (MISSED_LOCK, &lock)]);
        assert!(judge(&p, Some(&d), 1, &locked).unwrap().is_empty());
        // A plain miss keeps its own message.
        write_shard(
            &d.join("shard-0"),
            "diff",
            evidence_of(&[(hung.clone(), "MissedMutant")]),
        );
        let e = judge(&p, Some(&d), 1, &head).unwrap();
        assert!(
            e[0].contains("assertion weakened") && e[0].contains("(MissedMutant;"),
            "{e:?}"
        );
        // A timeout never stands in for the caught mutant an unviable one needs.
        let two = "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n";
        let h = tree(&[
            ("crates/v/Cargo.toml", MANIFEST),
            ("crates/v/src/lib.rs", two),
        ]);
        let lock = format_missed_lock(&[missed_key(&caught_at(2, "replace + with * in add"), &h)]);
        let hl = tree(&[
            ("crates/v/Cargo.toml", MANIFEST),
            ("crates/v/src/lib.rs", two),
            (MISSED_LOCK, &lock),
        ]);
        let p = Plan {
            diff_files: vec!["crates/v/src/lib.rs".into()],
            head_units: scan(&h).unwrap().units,
            ..Plan::default()
        };
        write_shard(
            &d.join("shard-0"),
            "diff",
            evidence_of(&[
                (caught_at(2, "replace + with * in add"), "Timeout"),
                (
                    caught_at(2, "replace add -> u32 with Default::default()"),
                    "Unviable",
                ),
            ]),
        );
        let e = judge(&p, Some(&d), 1, &hl).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with(MUTANT_UNVIABLE), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// B1 (part-C review): on a full night the full run is the packages
    /// run, so D-058 still holds for packages whose tests changed since the
    /// floor: no tested mutant in the full run under the package is "nothing
    /// to test", one is enough, and a missing full shard skips the judgement
    /// (it is its own error).
    #[test]
    fn b1_a_full_night_judges_d058_from_the_full_run() {
        let d = unit_dir("full-d058");
        let head = tree(&[("crates/v/src/lib.rs", SRC)]);
        let p = Plan {
            packages: ["v".to_string()].into(),
            package_dirs: [("v".to_string(), "crates/v".to_string())].into(),
            full: true,
            ..Plan::default()
        };
        let empty = || RunEvidence {
            exit: Some(0),
            list: Some(json!([])),
            outcomes: None,
        };
        write_shard(&d.join("shard-0"), "full", empty());
        let e = judge(&p, Some(&d), 1, &head).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with(&format!("{MUTANTS_MISSING}: nothing to test"))
                && e[0].contains("package `v`"),
            "{e:?}"
        );
        let m = located("replace + with * in add");
        write_shard(
            &d.join("shard-0"),
            "full",
            evidence_of(&[(m, "CaughtMutant")]),
        );
        assert!(judge(&p, Some(&d), 1, &head).unwrap().is_empty());
        // Shard 1 of 2 missing: only that error, no "nothing to test".
        let e = judge(&p, Some(&d), 2, &head).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("`full shard 1/2` left no evidence"), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// R7 (D-058): "nothing to test" is not caught. A planned package whose
    /// tests changed needs a tested mutant in the packages run, across all
    /// shards; an empty shard alone is fine, and so is an empty diff run
    /// (rule 1 judges the changed units). Unviable mutants do not count.
    #[test]
    fn nothing_to_test_in_a_planned_package_is_not_caught() {
        let d = unit_dir("nothing");
        let head = tree(&[("crates/v/src/lib.rs", SRC)]);
        let p = Plan {
            packages: ["v".to_string()].into(),
            package_dirs: [("v".to_string(), "crates/v".to_string())].into(),
            ..Plan::default()
        };
        let empty = || RunEvidence {
            exit: Some(0),
            list: Some(json!([])),
            outcomes: None,
        };
        // Nothing listed in any shard.
        write_shard(&d.join("shard-0"), "packages", empty());
        write_shard(&d.join("shard-1"), "packages", empty());
        let e = judge(&p, Some(&d), 2, &head).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with(&format!("{MUTANTS_MISSING}: nothing to test"))
                && e[0].contains("package `v`")
                && e[0].contains("D-058"),
            "{e:?}"
        );
        // One shard empty, the other tested a mutant of v: fine.
        let m = located("replace + with * in add");
        write_shard(
            &d.join("shard-1"),
            "packages",
            evidence_of(&[(m.clone(), "CaughtMutant")]),
        );
        assert!(judge(&p, Some(&d), 2, &head).unwrap().is_empty());
        // Only unviable mutants (locked, so not refused for that): still nothing tested.
        let lock = format_unviable_lock(&[missed_key(&m, &head)]);
        let based = tree(&[("crates/v/src/lib.rs", SRC), (UNVIABLE_LOCK, &lock)]);
        write_shard(
            &d.join("shard-1"),
            "packages",
            evidence_of(&[(m.clone(), "Unviable")]),
        );
        let e = judge(&p, Some(&d), 2, &based).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("nothing to test"), "{e:?}");
        // A tested mutant of another package does not count for v.
        let mut other = m.clone();
        other["file"] = json!("crates/vx/src/lib.rs");
        other["name"] = json!("crates/vx/src/lib.rs:2:5: replace + with * in add");
        write_shard(
            &d.join("shard-1"),
            "packages",
            evidence_of(&[(other, "CaughtMutant")]),
        );
        let e = judge(&p, Some(&d), 2, &head).unwrap();
        assert!(e.iter().any(|x| x.contains("package `v`")), "{e:?}");
        // A planned package without a known directory never passes.
        let nodir = Plan {
            packages: ["v".to_string()].into(),
            ..Plan::default()
        };
        write_shard(
            &d.join("shard-1"),
            "packages",
            evidence_of(&[(m, "CaughtMutant")]),
        );
        let e = judge(&nodir, Some(&d), 2, &head).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("nothing to test"), "{e:?}");
        // An empty diff run with no changed unit is not an error.
        let diff = Plan {
            diff_files: vec!["crates/v/tests/t.rs".into()],
            ..Plan::default()
        };
        write_shard(&d.join("shard-0"), "diff", empty());
        assert!(judge(&diff, Some(&d), 1, &head).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&d);

        // Both runs planned: only the packages run's own shards decide whether
        // "nothing to test" is judged (a missing shard is its own error).
        let both = Plan {
            diff_files: vec!["crates/v/src/lib.rs".into()],
            ..p
        };
        let d = unit_dir("nothing-both");
        write_shard(&d.join("shard-0"), "diff", empty());
        write_shard(&d.join("shard-0"), "packages", empty());
        write_shard(&d.join("shard-1"), "packages", empty());
        // diff shard 1 missing, packages complete and empty: both errors.
        let e = judge(&both, Some(&d), 2, &head).unwrap();
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].contains("`diff shard 1/2` left no evidence"), "{e:?}");
        assert!(e[1].contains("nothing to test"), "{e:?}");
        // diff complete, packages shard 1 missing: only the missing shard.
        write_shard(&d.join("shard-1"), "diff", empty());
        let _ = std::fs::remove_file(d.join("shard-1/mutants-packages.exit"));
        let _ = std::fs::remove_file(d.join("shard-1/mutants-packages-list.json"));
        let e = judge(&both, Some(&d), 2, &head).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].contains("`packages shard 1/2` left no evidence"),
            "{e:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The plan records the directory of every planned package (D-058).
    #[test]
    fn the_plan_knows_each_planned_package_directory() {
        let p = plan_of(
            "pub fn add(a: u32, b: u32) -> u32 { a + b }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert_eq!(super::add(2, 3), 6 - 1); }\n}\n",
        );
        assert_eq!(p.packages, ["v".to_string()].into());
        assert_eq!(
            p.package_dirs,
            [("v".to_string(), "crates/v".to_string())].into()
        );
        assert!(plan_of(LIB).package_dirs.is_empty());
    }

    const WRAPPED: &str = "macro_rules! keep {\n    ($($i:item)*) => { $($i)* };\n}\nkeep! {\n    pub fn add(a: u32, b: u32) -> u32 {\n        a * b\n    }\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert!(super::add(2, 3) > 0); }\n}\n";

    /// R7 (review-2 J-10.a, rule 1): a fn wrapped in a pass-through macro
    /// has no mutants; every mutant left is caught, and the judge must
    /// still fail: a changed unit with no mutant in the evidence.
    #[test]
    fn a_changed_unit_without_a_mutant_fails() {
        let (b, h) = trees(WRAPPED);
        let p = plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap());
        let kinds: Vec<(&str, &str)> = p
            .changed_units
            .iter()
            .map(|u| (u.kind, u.label.as_str()))
            .collect();
        assert_eq!(kinds, vec![("macro", "(keep!)")], "{p:?}");
        let d = unit_dir("rule1");
        // The packages run: every mutant it found (none in add) was caught.
        let other = json!({"name": "crates/v/src/lib.rs:12:30: replace > with == in add_works",
            "file": "crates/v/src/lib.rs", "function": null,
            "span": {"start": {"line": 12, "column": 30}, "end": {"line": 12, "column": 31}}});
        for run in ["diff", "packages"] {
            write_shard(
                &d.join("shard-0"),
                run,
                evidence_of(&[(other.clone(), "CaughtMutant")]),
            );
        }
        let e = judge(&p, Some(&d), 1, &h).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with(MUTANTS_MISSING) && e[0].contains("macro (keep!)"),
            "{e:?}"
        );
        // A plainly changed fn with a mutant inside it is covered.
        let (b, h) = trees(&LIB.replace("a + b", "b + a"));
        let p = plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap());
        assert_eq!(p.changed_units.len(), 1, "{p:?}");
        let inside = json!({"name": "crates/v/src/lib.rs:1:37: replace + with * in add",
            "file": "crates/v/src/lib.rs", "function": null,
            "span": {"start": {"line": 1, "column": 37}, "end": {"line": 1, "column": 38}}});
        write_shard(
            &d.join("shard-0"),
            "diff",
            evidence_of(&[(inside, "CaughtMutant")]),
        );
        assert!(judge(&p, Some(&d), 1, &h).unwrap().is_empty());
        // No mutant at all for it: missing.
        write_shard(&d.join("shard-0"), "diff", evidence_of(&[]));
        let e = judge(&p, Some(&d), 1, &h).unwrap();
        assert!(
            e.iter()
                .any(|x| x.starts_with(MUTANTS_MISSING) && x.contains("fn add")),
            "{e:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A caught mutant starting at (line, column) of crates/v/src/lib.rs.
    fn caught_at_col(line: u64, col: u64, what: &str) -> Value {
        json!({"name": format!("crates/v/src/lib.rs:{line}:{col}: {what}"),
            "file": "crates/v/src/lib.rs", "function": null,
            "span": {"start": {"line": line, "column": col}, "end": {"line": line, "column": col + 1}}})
    }

    fn judge_with(lib: &str, tag: &str, mutants: &[Value]) -> (Plan, Vec<String>) {
        let (b, h) = trees(lib);
        let p = plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap());
        let d = unit_dir(tag);
        let ev: Vec<(Value, &str)> = mutants
            .iter()
            .map(|m| (m.clone(), "CaughtMutant"))
            .collect();
        write_shard(&d.join("shard-0"), "diff", evidence_of(&ev));
        write_shard(&d.join("shard-0"), "packages", evidence_of(&ev));
        let e = judge(&p, Some(&d), 1, &h).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        (p, e)
    }

    /// R7 (review F1): a tested decoy fn written on the same line as a
    /// macro unit's closing brace does not cover the macro; a changed macro
    /// unit is never covered, whatever the evidence says.
    #[test]
    fn a_decoy_on_the_macro_closing_line_never_covers_it() {
        let lib = "macro_rules! keep {\n    ($($i:item)*) => { $($i)* };\n}\nkeep! {\n    pub fn add(a: u32, b: u32) -> u32 {\n        a * b\n    }\n} pub fn decoy(x: u32) -> u32 { x + 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert!(super::add(2, 3) > 0); assert_eq!(super::decoy(1), 2); }\n}\n";
        // Line 8: `} pub fn decoy(x: u32) -> u32 { x + 1 }`; `+` is column 35.
        let decoy = caught_at_col(8, 35, "replace + with * in decoy");
        // Even a mutant claimed inside the macro's own lines is refused.
        let inside = caught_at_col(6, 11, "replace * with + in add");
        let (p, e) = judge_with(lib, "f1-macro", &[decoy, inside]);
        let kinds: Vec<&str> = p.changed_units.iter().map(|u| u.kind).collect();
        assert_eq!(kinds, ["fn", "macro"], "{p:?}");
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with(&format!("{MUTANTS_MISSING}: changed macro unit"))
                && e[0].contains("(keep!)"),
            "{e:?}"
        );
    }

    /// R7 (review F1): coverage is by line AND column. A decoy after the
    /// closing brace of an unsafe fn (which cargo-mutants skips) on the
    /// same line leaves the unsafe fn uncovered; a mutant inside it covers it.
    #[test]
    fn coverage_is_matched_by_line_and_column() {
        let lib = "pub unsafe fn f(a: u32) -> u32 { a * 3 } pub fn decoy(x: u32) -> u32 { x + 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert_eq!(super::decoy(1), 2); }\n}\n";
        let decoy = caught_at_col(1, 74, "replace + with * in decoy");
        let (_, e) = judge_with(lib, "f1-col", std::slice::from_ref(&decoy));
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with(MUTANTS_MISSING) && e[0].contains("fn f"),
            "{e:?}"
        );
        // A mutant inside f's braces (`*` at column 36) covers it.
        let in_f = caught_at_col(1, 36, "replace * with + in f");
        let (_, e) = judge_with(lib, "f1-col2", &[decoy, in_f]);
        assert!(e.is_empty(), "{e:?}");
    }

    /// R7 (review F2): a static or const initializer holding logic is a
    /// unit; with no mutant in it (cargo-mutants does not mutate closures
    /// or calls there) it is refused under its own rule id. Plain data is
    /// not a unit; an operator that cargo-mutants mutates is covered.
    #[test]
    fn static_and_const_logic_is_a_unit() {
        let lib = "pub static ADD: fn(u32, u32) -> u32 = |a, b| a.wrapping_mul(b);\npub const K: u32 = 7;\npub const T: (u32, &str) = (1, \"x\");\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert!((super::ADD)(2, 3) > 0); }\n}\n";
        let (p, e) = judge_with(lib, "f2-static", &[]);
        let units: Vec<(&str, &str)> = p
            .changed_units
            .iter()
            .map(|u| (u.kind, u.label.as_str()))
            .collect();
        assert_eq!(units, [("static", "ADD")], "{p:?}");
        // (No mutant at all: the package's changed test proves nothing either, D-058.)
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].contains("nothing to test"), "{e:?}");
        assert!(
            e[1].starts_with(&format!(
                "{STATIC_LOGIC}: changed crates/v/src/lib.rs:1-1 static ADD"
            )),
            "{e:?}"
        );
        // `const _` blocks, impl and trait consts count too.
        let lib2 = "const _: () = { fn hidden() {} };\npub struct S;\nimpl S { pub const C: u32 = 2 * 3; }\npub trait Tr { const D: u32 = u32::MAX.wrapping_add(1); }\n";
        let (p, e) = judge_with(
            lib2,
            "f2-const",
            &[caught_at_col(3, 33, "replace * with + in C")],
        );
        let units: Vec<(&str, &str)> = p
            .changed_units
            .iter()
            .map(|u| (u.kind, u.label.as_str()))
            .collect();
        assert_eq!(
            units,
            [("const", "<impl S>::C"), ("const", "Tr::D"), ("const", "_")],
            "{p:?}"
        );
        // C is covered by its mutated operator; `_` and D are refused.
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e.iter().all(|x| x.starts_with(STATIC_LOGIC)), "{e:?}");
        assert!(e.iter().any(|x| x.contains("const _")), "{e:?}");
        assert!(e.iter().any(|x| x.contains("const Tr::D")), "{e:?}");
    }

    /// Rule 1 is about changed code: a renamed or moved fn with the same
    /// body, a doc-comment edit or a test-only change adds no unit.
    #[test]
    fn units_change_with_their_body_only() {
        let units = |lib: &str| plan_of(lib).changed_units;
        assert!(units(&LIB.replace("pub fn add(", "/// Adds.\npub fn add(")).is_empty());
        assert!(
            units(
                &LIB.replace("pub fn add(a: u32", "pub fn plus(a: u32")
                    .replace("super::add", "super::plus")
            )
            .is_empty()
        );
        assert!(
            units(&LIB.replace(
                "assert_eq!(super::add(2, 3), 5)",
                "assert_eq!(super::add(3, 2), 5)"
            ))
            .is_empty()
        );
        let u = units(&format!("{LIB}pub fn noop() {{}}\n"));
        assert_eq!(u.len(), 1, "an empty new fn is a unit too: {u:?}");
        assert!(u[0].exempt, "an empty safe body needs no mutant: {u:?}");
        assert!(
            units(&format!(
                "{LIB}#[mutants::skip]\npub fn skipped() {{ 1; }}\n"
            ))
            .is_empty()
        );
    }

    fn caught_at(line: u64, what: &str) -> Value {
        json!({"name": format!("crates/v/src/lib.rs:{line}:5: {what}"), "file": "crates/v/src/lib.rs",
            "function": null, "span": {"start": {"line": line, "column": 5}, "end": {"line": line, "column": 9}}})
    }

    /// R7 (review-2 P4, item 8): an unviable mutant main lacks passes only
    /// if its unit has a caught mutant, and it never covers a unit (rule 1).
    #[test]
    fn unviable_needs_a_caught_mutant_in_its_unit_and_never_covers() {
        let two = "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\npub fn mul(a: u32, b: u32) -> u32 {\n    a * b\n}\n";
        let h = tree(&[
            ("crates/v/Cargo.toml", MANIFEST),
            ("crates/v/src/lib.rs", two),
        ]);
        let mut p = Plan {
            diff_files: vec!["crates/v/src/lib.rs".into()],
            head_units: scan(&h).unwrap().units,
            ..Plan::default()
        };
        assert_eq!(p.head_units.len(), 2, "{p:?}");
        let d = unit_dir("unviable-unit");
        // add: one caught, one unviable -> fine. mul: only unviable -> refused.
        write_shard(
            &d.join("shard-0"),
            "diff",
            evidence_of(&[
                (caught_at(2, "replace + with * in add"), "CaughtMutant"),
                (
                    caught_at(2, "replace add -> u32 with Default::default()"),
                    "Unviable",
                ),
                (
                    caught_at(5, "replace mul -> u32 with Default::default()"),
                    "Unviable",
                ),
            ]),
        );
        let e = judge(&p, Some(&d), 1, &h).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with(MUTANT_UNVIABLE) && e[0].contains("replace mul"),
            "{e:?}"
        );
        // Both fns changed: mul's only mutant is unviable, so rule 1 fails too.
        p.changed_units = p.head_units.clone();
        let e = judge(&p, Some(&d), 1, &h).unwrap();
        assert!(
            e.iter()
                .any(|x| x.starts_with(MUTANTS_MISSING) && x.contains("fn mul")),
            "{e:?}"
        );
        assert!(!e.iter().any(|x| x.contains("fn add")), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// R7 (review-2 P4, item 9): a lock key with an unknown position never
    /// matches.
    #[test]
    fn a_key_position_counts_the_tokens_strictly_before_the_mutant() {
        let t = tree(&[("crates/v/src/lib.rs", SRC)]);
        // `pub fn add ( a : u32 , b : u32 ) - > u32 {` then the mutated `a`.
        assert_eq!(missed_key(&located("m"), &t).pos, "t16");
        let mut m = located("m");
        m["span"]["start"] = json!({"line": 2, "column": 7});
        assert_eq!(missed_key(&m, &t).pos, "t17");
        m["span"]["start"] = json!({"line": 3, "column": 1});
        assert_eq!(missed_key(&m, &t).pos, "t19");
        m["span"]["start"] = json!({"line": 1, "column": 1});
        assert_eq!(missed_key(&m, &t).pos, "t0");
        // A start before the function, or column 0, has no position.
        m["span"]["start"] = json!({"line": 0, "column": 5});
        assert_eq!(missed_key(&m, &t).pos, "?");
        m["span"]["start"] = json!({"line": 2, "column": 0});
        assert_eq!(missed_key(&m, &t).pos, "?");
        let mut late = located("m");
        late["function"]["span"]["start"]["line"] = json!(2);
        late["span"]["start"] = json!({"line": 1, "column": 5});
        assert_eq!(missed_key(&late, &t).pos, "?");
    }

    /// The bootstrap: main's 4-field lines parse (so main's judge and this
    /// one read the same file) and allow nothing.
    #[test]
    fn a_four_field_line_parses_and_is_inert() {
        let head = tree(&[("crates/v/src/lib.rs", SRC)]);
        let k = missed_key(&located("replace + with * in add"), &head);
        let v1 = format!("{}\t{}\t{}\t{}\n", k.file, k.function, k.mutation, k.hash);
        let lock = parse_key_lock(MISSED_LOCK, &format!("# header\n{v1}{v1}")).unwrap();
        assert!(lock.is_empty());
        let bad = v1.replace(&k.hash, "not-a-hash-16chr");
        assert!(
            parse_key_lock(MISSED_LOCK, &bad)
                .unwrap_err()
                .contains("bad hash")
        );
        let mixed = format!("{v1}{}", format_missed_lock(std::slice::from_ref(&k)));
        let lock = parse_key_lock(MISSED_LOCK, &mixed).unwrap();
        assert!(lock.len() == 1 && lock.contains(&k));
        // Judged: a v1 line does not allow the missed mutant it names.
        let d = unit_dir("v1-inert");
        let p = Plan {
            diff_files: vec!["crates/v/src/lib.rs".into()],
            ..Plan::default()
        };
        write_shard(
            &d.join("shard-0"),
            "diff",
            evidence_of(&[(located("replace + with * in add"), "MissedMutant")]),
        );
        let locked = tree(&[("crates/v/src/lib.rs", SRC), (MISSED_LOCK, &v1)]);
        let e = judge(&p, Some(&d), 1, &locked).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with(MUTANT_MISSED), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_lock_position_is_t_and_digits() {
        let k = missed_key(
            &located("replace + with * in add"),
            &tree(&[("crates/v/src/lib.rs", SRC)]),
        );
        let text = format_missed_lock(std::slice::from_ref(&k));
        assert!(parse_key_lock(MISSED_LOCK, &text).is_ok());
        let line = text.lines().last().unwrap();
        let base = line.rsplit_once('\t').unwrap().0;
        for bad in ["t", "t1x", "tx1", "", "1"] {
            let e = parse_key_lock(MISSED_LOCK, &format!("{base}\t{bad}\n")).unwrap_err();
            assert!(e.contains("token position"), "{bad}: {e}");
        }
        for good in ["?", "t0", "t123"] {
            assert!(parse_key_lock(MISSED_LOCK, &format!("{base}\t{good}\n")).is_ok());
        }
    }

    fn unit(start: usize, end: usize, start_col: usize, end_col: usize, label: &str) -> Unit {
        Unit {
            file: "crates/v/src/lib.rs".into(),
            kind: "fn",
            label: label.into(),
            start,
            end,
            start_col,
            end_col,
            hash: String::new(),
            exempt: false,
        }
    }

    #[test]
    fn a_mutant_belongs_to_its_innermost_unit() {
        let at = |line: u64, col: u64| json!({"file": "crates/v/src/lib.rs", "span": {"start": {"line": line, "column": col}}});
        // Fewest lines wins.
        let us = [unit(1, 10, 1, 2, "outer"), unit(5, 8, 1, 2, "inner")];
        assert_eq!(unit_of(&us, &at(6, 3)).unwrap().label, "inner");
        assert_eq!(unit_of(&us, &at(2, 3)).unwrap().label, "outer");
        assert!(unit_of(&us, &at(11, 1)).is_none());
        // Same lines: the narrower column span wins.
        let us = [unit(4, 9, 1, 2, "outer"), unit(4, 8, 20, 6, "inner")];
        assert_eq!(unit_of(&us, &at(5, 10)).unwrap().label, "inner");
        let us = [unit(4, 8, 1, 30, "wide"), unit(4, 8, 2, 5, "narrow")];
        assert_eq!(unit_of(&us, &at(5, 10)).unwrap().label, "narrow");
    }

    #[test]
    fn an_unviable_mutant_in_both_runs_is_judged_once() {
        let d = unit_dir("unviable-twice");
        let p = Plan {
            diff_files: vec!["crates/v/src/lib.rs".into()],
            packages: ["v".to_string()].into(),
            ..Plan::default()
        };
        let head = tree(&[("crates/v/src/lib.rs", SRC)]);
        let m = located("replace + with * in add");
        for run in ["diff", "packages"] {
            write_shard(
                &d.join("shard-0"),
                run,
                evidence_of(&[(m.clone(), "Unviable")]),
            );
        }
        let e = judge(&p, Some(&d), 1, &head).unwrap();
        let unviable: Vec<_> = e
            .iter()
            .filter(|x| x.starts_with(MUTANT_UNVIABLE))
            .collect();
        assert_eq!(unviable.len(), 1, "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unknown_positions_never_match() {
        let d = unit_dir("qpos");
        let p = Plan {
            diff_files: vec!["crates/v/src/lib.rs".into()],
            ..Plan::default()
        };
        let head = tree(&[("crates/v/src/lib.rs", SRC)]);
        // No span: the key's position is `?`.
        let m = json!({"name": "crates/v/src/lib.rs: replace add -> u32 with 1", "file": "crates/v/src/lib.rs",
            "function": {"function_name": "add", "span": {"start": {"line": 1, "column": 1}, "end": {"line": 3, "column": 2}}}});
        let k = missed_key(&m, &head);
        assert_eq!(k.pos, "?");
        let lock = format_missed_lock(std::slice::from_ref(&k));
        let locked = tree(&[("crates/v/src/lib.rs", SRC), (MISSED_LOCK, &lock)]);
        write_shard(
            &d.join("shard-0"),
            "diff",
            evidence_of(&[(m, "MissedMutant")]),
        );
        let e = judge(&p, Some(&d), 1, &locked).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with(MUTANT_MISSED), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// R7 (review-2 P4, item 7): rule 1 passes an uncovered unit only for an
    /// empty safe body or a constructor literal in `new` / `impl Default`,
    /// decided from the syntax, never from the name alone.
    #[test]
    fn rule_1_exemptions_are_syntactic() {
        let exempt = |item: &str| -> Vec<(String, bool)> {
            let (b, h) = trees(&format!("pub struct S {{ a: u32, b: Vec<u8> }}\n{item}\n"));
            plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap())
                .changed_units
                .into_iter()
                .filter(|u| u.label != "add")
                .map(|u| (u.label, u.exempt))
                .collect()
        };
        let one = |item: &str| {
            let v = exempt(item);
            assert_eq!(v.len(), 1, "{item}: {v:?}");
            v[0].1
        };
        // Passes: empty bodies, constructor literals.
        assert!(one("pub fn hook() {}"));
        assert!(one(
            "impl S { pub fn new(a: u32) -> Self { Self { a, b: Vec::new() } } }"
        ));
        assert!(one(
            "impl S { pub fn new() -> Self { S { a: LIMIT, b: Default::default() } } }"
        ));
        assert!(one(
            "impl Default for S { fn default() -> Self { Self { a: 1, ..Default::default() } } }"
        ));
        assert!(one(
            "pub struct T(u32, u8);\nimpl T { pub fn new(x: u32) -> Self { Self(x, 0) } }"
        ));
        // Refused: logic, any call with arguments, macros, method calls,
        // branches, closures, statements, unsafe, or a literal outside new/Default.
        for item in [
            "impl S { pub fn new(a: u32) -> Self { Self { a: a + 1, b: Vec::new() } } }",
            "impl S { pub fn new(a: u32) -> Self { Self { a: clamp(a), b: Vec::new() } } }",
            "impl S { pub fn new() -> Self { Self { a: 0, b: vec![1] } } }",
            "impl S { pub fn new(v: &[u8]) -> Self { Self { a: 0, b: v.to_vec() } } }",
            "impl S { pub fn new(f: bool) -> Self { Self { a: if f { 1 } else { 0 }, b: Vec::new() } } }",
            "impl S { pub fn new() -> Self { Self { a: (|| 3)(), b: Vec::new() } } }",
            "impl S { pub fn new() -> Self { let a = 1; Self { a, b: Vec::new() } } }",
            "impl S { pub fn new() -> Self { Self { a: 0, b: Vec::with_capacity(9) } } }",
            "impl S { pub unsafe fn new() -> Self { Self { a: 0, b: Vec::new() } } }",
            "pub unsafe fn hook() {}",
            "pub fn make(a: u32) -> S { S { a, b: Vec::new() } }",
            "impl S { pub fn build(a: u32) -> Self { Self { a, b: Vec::new() } } }",
        ] {
            assert!(!one(item), "{item}");
        }
    }
}
