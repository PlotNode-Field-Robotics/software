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
    let packages = head
        .tests
        .iter()
        .filter(|t| before.get(&(t.binary.as_str(), t.name.as_str())) != Some(&t.hash.as_str()))
        .map(|t| t.package.clone())
        .collect();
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
    let s = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or("?").to_string();
    let line = m
        .get("span")
        .and_then(|s| s.get("start"))
        .and_then(|s| s.get("line"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    format!(
        "{}:{line}: {}",
        truncate(&s("file"), 120),
        truncate(&s("name"), 200)
    )
}

/// Judge one run's evidence. `None` evidence = the run's files are missing.
pub fn judge_run(run: &str, ev: Option<&RunEvidence>) -> Vec<String> {
    let mut errs = vec![];
    let Some(ev) = ev else {
        return vec![format!(
            "{MUTANTS_MISSING}: planned mutants run `{run}` left no evidence (the sandbox run failed or timed out)"
        )];
    };
    let Some(exit) = ev.exit else {
        return vec![format!(
            "{MUTANTS_MISSING}: mutants run `{run}` recorded no exit code"
        )];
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
        return errs;
    };
    let outcomes = out.get("outcomes").and_then(Value::as_array);
    let Some(outcomes) = outcomes else {
        return vec![format!(
            "{MUTANTS_MISSING}: mutants run `{run}`: outcomes.json has no outcomes list"
        )];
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
                    _ => missed.push(format!("{} ({summary})", mutant_where(m))),
                }
            }
            _ => errs.push(format!(
                "{MUTANTS_MISSING}: mutants run `{run}`: unknown scenario in outcomes.json"
            )),
        }
    }
    for m in missed.iter().take(30) {
        errs.push(format!(
            "{MUTANT_MISSED}: assertion weakened or code untested: no test fails when cargo-mutants changes {m}"
        ));
    }
    if missed.len() > 30 {
        errs.push(format!(
            "{MUTANT_MISSED}: ... and {} more missed mutants",
            missed.len() - 30
        ));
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
    errs
}

/// Judge every planned run from the evidence directory.
pub fn judge(plan: &Plan, dir: Option<&Path>) -> Result<Vec<String>, String> {
    let mut errs = vec![];
    for run in plan.runs() {
        let ev = match dir {
            Some(d) => {
                let ev = read_run(d, run)?;
                (ev.exit.is_some() || ev.outcomes.is_some() || ev.list.is_some()).then_some(ev)
            }
            None => None,
        };
        errs.extend(judge_run(run, ev.as_ref()));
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
    fn missed_mutant_is_an_assertion_weakened_block() {
        let ev = evidence(&[
            ("replace add -> u32 with 0", "CaughtMutant"),
            ("replace add -> u32 with 1", "MissedMutant"),
            ("replace + with * in add", "Unviable"),
        ]);
        let e = judge_run("packages", Some(&ev));
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with(MUTANT_MISSED) && e[0].contains("assertion weakened"));
        assert!(e[0].contains("replace add -> u32 with 1"));
        assert!(judge_run("packages", Some(&evidence(&[("m", "CaughtMutant")]))).is_empty());
    }

    #[test]
    fn incomplete_or_missing_evidence_fails_closed() {
        assert!(judge_run("diff", None)[0].starts_with(MUTANTS_MISSING));
        let mut ev = evidence(&[("m", "CaughtMutant")]);
        ev.list = Some(json!([{"name": "m"}, {"name": "never-ran"}]));
        assert!(
            judge_run("diff", Some(&ev))
                .iter()
                .any(|e| e.contains("have no outcome"))
        );
        let mut ev = evidence(&[("m", "CaughtMutant")]);
        ev.outcomes.as_mut().unwrap()["end_time"] = Value::Null;
        assert!(
            judge_run("diff", Some(&ev))
                .iter()
                .any(|e| e.contains("did not finish"))
        );
        let mut ev = evidence(&[]);
        ev.outcomes.as_mut().unwrap()["outcomes"][0]["summary"] = json!("Failure");
        assert!(judge_run("diff", Some(&ev))[0].contains("baseline Failure"));
        // No outcomes is fine only for "nothing to mutate" (exit 0, empty list).
        let none = RunEvidence {
            exit: Some(0),
            list: None,
            outcomes: None,
        };
        assert!(judge_run("diff", Some(&none)).is_empty());
        let failed = RunEvidence {
            exit: Some(4),
            list: None,
            outcomes: None,
        };
        assert!(!judge_run("diff", Some(&failed)).is_empty());
        let no_exit = RunEvidence {
            exit: None,
            list: None,
            outcomes: None,
        };
        assert!(!judge_run("diff", Some(&no_exit)).is_empty());
    }

    #[test]
    fn judge_reads_the_evidence_directory() {
        let d = std::env::temp_dir().join(format!("xtask-mutants-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = Plan {
            diff_files: vec!["x.rs".into()],
            packages: ["v".to_string()].into(),
        };
        let e = judge(&p, Some(&d)).unwrap();
        assert_eq!(e.len(), 2, "{e:?}");
        let ev = evidence(&[("m", "MissedMutant")]);
        std::fs::write(d.join("mutants-packages.exit"), "2\n").unwrap();
        std::fs::write(
            d.join("mutants-packages-list.json"),
            ev.list.unwrap().to_string(),
        )
        .unwrap();
        std::fs::write(
            d.join("mutants-packages.json"),
            ev.outcomes.unwrap().to_string(),
        )
        .unwrap();
        std::fs::write(d.join("mutants-diff.exit"), "0\n").unwrap();
        let e = judge(&p, Some(&d)).unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("assertion weakened"));
        assert!(judge(&Plan::default(), None).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
