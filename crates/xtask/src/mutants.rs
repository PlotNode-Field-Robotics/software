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
//! - run `packages`: `cargo mutants -p <pkg>..` over every package whose
//!   tests the PR added or changed (the code those tests cover; stage-1
//!   proxy: the whole package).
//!
//! cargo-mutants runs PR code, so it runs only in the tests-run sandbox; its
//! files are untrusted data here. The judge (rule `mutant-missed`) refuses
//! any missed mutant, a failing baseline, an unfinished run, a listed mutant
//! with no outcome, and (rule `mutants-missing`) a planned run without
//! evidence.

use crate::rustsrc::{Scan, Tree};
use crate::util::truncate;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const MUTANT_MISSED: &str = "mutant-missed";
pub const MUTANTS_MISSING: &str = "mutants-missing";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Changed `.rs` files under `crates/` (for `--in-diff`).
    pub diff_files: Vec<String>,
    /// Packages whose tests were added or changed.
    pub packages: BTreeSet<String>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.diff_files.is_empty() && self.packages.is_empty()
    }

    /// The runs the evidence must hold.
    pub fn runs(&self) -> Vec<&'static str> {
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
    let mut packages: BTreeSet<String> = head
        .tests
        .iter()
        .filter(|t| before.get(&(t.binary.as_str(), t.name.as_str())) != Some(&t.hash.as_str()))
        .map(|t| t.package.clone())
        .collect();
    // Changed test code that is not a #[test] fn (helpers in cfg(test)
    // modules, tests/common/, benches/): the package's tests changed too.
    let files: BTreeSet<&String> = base.test_code.keys().chain(head.test_code.keys()).collect();
    for f in files {
        if base.test_code.get(f) != head.test_code.get(f)
            && let Some(p) = head.package_of(f)
        {
            packages.insert(p.name.clone());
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
        }
    }
    Plan {
        diff_files,
        packages,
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
}

fn only(e: String) -> RunVerdict {
    RunVerdict {
        errors: vec![e],
        missed: vec![],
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
        // (e.g. a diff that only touches comments or test code): exit 0, no outcomes.
        let listed = ev
            .list
            .as_ref()
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if exit != 0 || listed != 0 {
            errs.push(format!(
                "{MUTANTS_MISSING}: mutants run `{run}` has no outcomes (exit {exit}, {listed} mutant(s) listed)"
            ));
        }
        return RunVerdict {
            errors: errs,
            missed: vec![],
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
                    "CaughtMutant" | "Unviable" | "Timeout" => {}
                    _ => missed.push((m.clone(), summary.to_string())),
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
    }
}

pub const MISSED_LOCK: &str = "locks/mutants-missed.lock";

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
}

/// The lock: key -> how many identical missed mutants are allowed.
pub type MissedLock = BTreeMap<MissedKey, usize>;

const MISSED_HEADER: &str = "\
# Mutants already missed on main (cargo-mutants, full workspace run). One per
# line, tab-separated: <file>\\t<function>\\t<mutation>\\t<function hash>.
# A missed mutant not listed here fails the judge (rule mutant-missed); the
# hash ties an entry to the function's current code, so changing a function
# re-arms its mutants. Generated by `xtask mutants-lock`. Any change to this
# file is a protected change (locks/): it needs a FLYNN KEY card.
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
    let norm = text
        .parse::<proc_macro2::TokenStream>()
        .map(|t| t.to_string())
        .unwrap_or_else(|_| text.split_whitespace().collect::<Vec<_>>().join(" "));
    MissedKey {
        file,
        function,
        mutation,
        hash: crate::rustsrc::hash_str(&norm),
    }
}

pub fn parse_missed_lock(text: &str) -> Result<MissedLock, String> {
    let mut out = MissedLock::new();
    for (n, l) in text.lines().enumerate() {
        if l.trim().is_empty() || l.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = l.split('\t').collect();
        let [file, function, mutation, hash] = f.as_slice() else {
            return Err(format!(
                "{MISSED_LOCK}:{}: want <file>\\t<function>\\t<mutation>\\t<hash>",
                n + 1
            ));
        };
        if hash.len() != 16 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("{MISSED_LOCK}:{}: bad hash", n + 1));
        }
        *out.entry(MissedKey {
            file: file.to_string(),
            function: function.to_string(),
            mutation: mutation.to_string(),
            hash: hash.to_string(),
        })
        .or_default() += 1;
    }
    Ok(out)
}

pub fn format_missed_lock(keys: &[MissedKey]) -> String {
    let mut v = keys.to_vec();
    v.sort();
    let mut s = MISSED_HEADER.to_string();
    for k in v {
        s.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            k.file, k.function, k.mutation, k.hash
        ));
    }
    s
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

/// Judge every planned run from the evidence directory (`DIR/shard-<k>/`
/// for k in 0..shards). Missed mutants listed in the head tree's
/// `locks/mutants-missed.lock` (already missed on main) are allowed.
pub fn judge(
    plan: &Plan,
    dir: Option<&Path>,
    shards: usize,
    head: &Tree,
) -> Result<Vec<String>, String> {
    let mut errs = vec![];
    if shards == 0 {
        return Err("--mutants-shards must be at least 1".into());
    }
    let mut lock = match head.get(MISSED_LOCK) {
        Some(t) => match parse_missed_lock(t) {
            Ok(l) => l,
            Err(e) => {
                errs.push(format!("{MUTANT_MISSED}: {e}"));
                MissedLock::new()
            }
        },
        None => MissedLock::new(),
    };
    let mut new_missed = vec![];
    // A mutant can be in both runs (changed code in a planned package): judge it once.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for run in plan.runs() {
        let evs = match dir {
            Some(d) => read_shards(d, run, shards)?,
            None => (0..shards).map(|_| None).collect(),
        };
        for (k, ev) in evs.iter().enumerate() {
            let label = if shards == 1 {
                run.to_string()
            } else {
                format!("{run} shard {k}/{shards}")
            };
            let v = judge_run(&label, ev.as_ref());
            errs.extend(v.errors);
            for (m, summary) in v.missed {
                let name = m
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if !name.is_empty() && !seen.insert(name) {
                    continue;
                }
                let key = missed_key(&m, head);
                match lock.get_mut(&key) {
                    Some(n) if *n > 0 => *n -= 1,
                    _ => new_missed.push(format!("{} ({summary})", mutant_where(&m))),
                }
            }
        }
    }
    for m in new_missed.iter().take(30) {
        errs.push(format!(
            "{MUTANT_MISSED}: assertion weakened or code untested: no test fails when cargo-mutants changes {m} (not in {MISSED_LOCK})"
        ));
    }
    if new_missed.len() > 30 {
        errs.push(format!(
            "{MUTANT_MISSED}: ... and {} more missed mutants",
            new_missed.len() - 30
        ));
    }
    Ok(errs)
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
        let ev = |exit| RunEvidence {
            exit,
            list: None,
            outcomes: None,
        };
        assert!(errs("diff", Some(&ev(Some(0)))).is_empty());
        assert!(!errs("diff", Some(&ev(Some(4)))).is_empty());
        assert!(!errs("diff", Some(&ev(None))).is_empty());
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
        assert_eq!(missed_key(&m, &reformatted).hash, k.hash);
        let changed = tree(&[("crates/v/src/lib.rs", &SRC.replace("a + b", "b + a"))]);
        assert_ne!(
            missed_key(&located("replace + with * in add"), &changed).hash,
            k.hash
        );
        let text = format_missed_lock(&[k.clone(), k.clone()]);
        assert_eq!(parse_missed_lock(&text).unwrap().get(&k), Some(&2));
        assert!(parse_missed_lock("a\tb\tc\n").is_err());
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
                list: None,
                outcomes: None,
            },
        );
        write_shard(
            &d.join("shard-1"),
            "diff",
            RunEvidence {
                exit: Some(0),
                list: None,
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
}
