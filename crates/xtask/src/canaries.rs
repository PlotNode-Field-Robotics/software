//! `xtask canaries`: the judge's self-check. Every judged run plants known-bad
//! items in a tiny generated git repository (never in the PR) and runs the
//! real checkers on it: the same `privacy-gate` and `xtask` binaries, with the
//! same commands the judge uses. Every canary must be caught and every clean
//! control must pass; otherwise the gate is blind and `ci-ok` fails.
//!
//! Canaries: a credential line (`check-diff` rule `secret`), each privacy
//! canary from `privacy/canaries.txt` in a file (`privacy-gate scan`) and in a
//! commit message (`privacy-gate meta`), `todo!()` in shipped code (`todo`), a
//! commented-out and an always-true assertion (`assert-commented`,
//! `assert-trivial`), a skipped test, a deleted test (`test-removed`), an
//! unlisted escape hatch (`escape-hatch`) and a weakened assertion that
//! leaves a mutant alive (`mutant-missed`, synthetic cargo-mutants evidence),
//! a changed test helper whose package run is missing (`mutants-missing`)
//! (`check-tests`). D-147, so the judge is never blind to the product
//! workspace: a deleted product test (`test-removed`) and a product file
//! that includes a gate file (`out-of-package-source`).

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Tools<'a> {
    pub xtask: &'a str,
    pub privacy_gate: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub name: &'static str,
    pub checker: &'static str,
    /// A clean control (must pass) rather than a canary (must be caught).
    pub control: bool,
    pub ok: bool,
    pub why: String,
}

/// What one checker run returned.
#[derive(Debug, Clone)]
pub struct Run {
    pub exit: Option<i32>,
    /// (rule, channel) of every finding the checker reported.
    pub findings: Vec<(String, String)>,
}

/// A canary is caught only with exit 1 (findings, not a usage/config error)
/// and every expected (rule, channel) reported. A control passes only with exit 0.
pub fn judge_canary(run: &Run, rule: &str, channels: &[String]) -> (bool, String) {
    if run.exit != Some(1) {
        return (false, format!("exit {:?}, expected 1", run.exit));
    }
    let missing: Vec<&str> = if channels.is_empty() {
        if run.findings.iter().any(|(r, _)| r == rule) {
            vec![]
        } else {
            vec![rule]
        }
    } else {
        channels
            .iter()
            .filter(|c| !run.findings.iter().any(|(r, ch)| r == rule && ch == *c))
            .map(String::as_str)
            .collect()
    };
    if missing.is_empty() {
        (true, format!("caught ({rule})"))
    } else {
        (
            false,
            format!("{rule} not reported for: {}", missing.join(", ")),
        )
    }
}

pub fn judge_control(run: &Run) -> (bool, String) {
    if run.exit == Some(0) {
        (true, "clean".into())
    } else {
        (
            false,
            format!(
                "exit {:?} on a clean change ({} finding(s))",
                run.exit,
                run.findings.len()
            ),
        )
    }
}

fn exec(prog: &str, args: &[&str]) -> Result<(Option<i32>, String), String> {
    let out = Command::new(prog)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| format!("cannot run {prog}: {e}"))?;
    Ok((
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    ))
}

fn findings_of(json: &str) -> Vec<(String, String)> {
    let Ok(v) = serde_json::from_str::<Value>(json) else {
        return vec![];
    };
    v.get("findings")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|f| {
                    let s = |k: &str| f.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    (s("rule"), s("channel"))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `<channel> <value>` lines of privacy/canaries.txt.
pub fn parse_canaries(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for l in text.lines().map(str::trim) {
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut it = l.split_whitespace();
        match (it.next(), it.next(), it.next()) {
            (Some(c), Some(v), None) => out.push((c.to_string(), v.to_string())),
            _ => return Err("canaries.txt: bad line".into()),
        }
    }
    if out.is_empty() {
        return Err("canaries.txt lists no canaries".into());
    }
    Ok(out)
}

/// The first `Name <email>` line of privacy/identities.txt.
pub fn first_identity(text: &str) -> Result<(String, String), String> {
    for l in text.lines().map(str::trim) {
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((name, rest)) = l.rsplit_once('<')
            && let Some(email) = rest.strip_suffix('>')
            && !name.trim().is_empty()
        {
            return Ok((name.trim().to_string(), email.to_string()));
        }
        return Err("identities.txt: bad line".into());
    }
    Err("identities.txt lists no identity".into())
}

struct Fixture {
    dir: PathBuf,
    who: (String, String),
}

impl Fixture {
    fn git(&self, args: &[&str]) -> Result<String, String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", &self.who.0)
            .env("GIT_AUTHOR_EMAIL", &self.who.1)
            .env("GIT_COMMITTER_NAME", &self.who.0)
            .env("GIT_COMMITTER_EMAIL", &self.who.1)
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
            .output()
            .map_err(|e| format!("cannot run git: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "fixture git {} failed: {}",
                args.first().unwrap_or(&""),
                crate::util::truncate(String::from_utf8_lossy(&out.stderr).trim(), 200)
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn write(&self, rel: &str, text: &str) -> Result<(), String> {
        let p = self.dir.join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        std::fs::write(&p, text).map_err(|e| format!("{}: {e}", p.display()))
    }

    /// Start a case from `base`, apply `edit`, commit with `msg`; returns the head.
    fn case(
        &self,
        base: &str,
        msg: &str,
        edit: &dyn Fn(&Fixture) -> Result<(), String>,
    ) -> Result<String, String> {
        self.git(&["checkout", "-q", "-f", "--detach", base])?;
        self.git(&["clean", "-qfdx"])?;
        edit(self)?;
        self.git(&["add", "-A"])?;
        self.git(&["commit", "-q", "--allow-empty", "-m", msg])?;
        self.git(&["rev-parse", "HEAD"])
    }
}

const LIB: &str = "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n\n\
#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() {\n        assert_eq!(super::add(2, 2), 4);\n    }\n}\n";
const LIB_PATH: &str = "crates/demo/src/lib.rs";

/// D-147: the fixture's product crate (under the product root, named at
/// run time: no judge file names a product file by path).
const PRODUCT_LIB: &str = "pub fn twice(a: u32) -> u32 {\n    a * 2\n}\n\n\
#[cfg(test)]\nmod tests {\n    #[test]\n    fn holds() {\n        assert_eq!(super::twice(2), 4);\n    }\n}\n";

fn product_file(rel: &str) -> String {
    format!("{}/{rel}", flynn::protected::PRODUCT_ROOT)
}

fn product_lib_path() -> String {
    product_file("crates/pdemo/src/lib.rs")
}

/// A nextest list with one test, ignored or not, and the matching JUnit.
fn test_report(ignored: bool) -> (String, String) {
    let list = format!(
        r#"{{"rust-suites":{{"demo":{{"status":"listed","testcases":{{
"tests::adds":{{"kind":"test","ignored":false,"filter-match":{{"status":"matches"}}}},
"tests::later":{{"kind":"test","ignored":{ignored},"filter-match":{{"status":"matches"}}}}}}}}}}}}"#
    );
    let later = if ignored {
        ""
    } else {
        r#"<testcase name="tests::later" classname="demo"/>"#
    };
    let junit = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><testsuites><testsuite name="demo"><testcase name="tests::adds" classname="demo"/>{later}</testsuite></testsuites>"#
    );
    (list, junit)
}

/// The product workspace's own report (D-147): a nextest list with the
/// tests `(binary, name)`, a JUnit in which each passed with libtest's own
/// success line in its output (D-157), and a clean inspection of the
/// product test programs `programs` (D-156).
fn product_report(tests: &[(&str, &str)], programs: &[&str]) -> (String, String, String) {
    let mut suites = serde_json::Map::new();
    for (b, n) in tests {
        let suite = suites
            .entry(b.to_string())
            .or_insert_with(|| serde_json::json!({"status": "listed", "testcases": {}}));
        suite["testcases"][*n] = serde_json::json!({"kind": "test", "ignored": false, "filter-match": {"status": "matches"}});
    }
    let list = serde_json::json!({"rust-suites": suites}).to_string();
    let cases: String = tests
        .iter()
        .map(|(b, n)| {
            let leaf = n.rsplit("::").next().unwrap_or(n);
            format!(
                "<testcase name=\"{n}\" classname=\"{b}\"><system-out>running 1 test\ntest {leaf} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n</system-out></testcase>"
            )
        })
        .collect();
    let junit =
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><testsuites>{cases}</testsuites>");
    let programs: Vec<Value> = programs
        .iter()
        .map(|b| serde_json::json!({"binary_id": b, "sha256": "00", "refusals": []}))
        .collect();
    let inspect = serde_json::json!({"programs": programs, "millis": 1}).to_string();
    (list, junit, inspect)
}

/// The product's `cargo metadata` with resolve data as the product fetch
/// writes it for the fixture: one member, `pdemo`, without dependencies.
const PRODUCT_METADATA: &str = r#"{"packages":[{"id":"path+file:///fixture/pdemo#0.0.0","name":"pdemo","version":"0.0.0","source":null}],"workspace_members":["path+file:///fixture/pdemo#0.0.0"],"resolve":{"nodes":[{"id":"path+file:///fixture/pdemo#0.0.0","deps":[]}],"root":null}}"#;

/// Build the fixture under `work` and run every canary and control.
pub fn run(tools: &Tools, privacy_dir: &Path, work: &Path) -> Result<Vec<Outcome>, String> {
    let read = |n: &str| {
        let p = privacy_dir.join(n);
        std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
    };
    let canaries_txt = read("canaries.txt")?;
    let identities_txt = read("identities.txt")?;
    let canaries = parse_canaries(&canaries_txt)?;
    let who = first_identity(&identities_txt)?;
    if work.exists() && work.read_dir().map_err(|e| e.to_string())?.next().is_some() {
        return Err(format!("{}: work directory is not empty", work.display()));
    }
    let fx = Fixture {
        dir: work.join("repo"),
        who,
    };
    std::fs::create_dir_all(&fx.dir).map_err(|e| format!("{}: {e}", fx.dir.display()))?;
    fx.git(&["init", "-q"])?;
    fx.write("privacy/canaries.txt", &canaries_txt)?;
    fx.write("privacy/identities.txt", &identities_txt)?;
    fx.write("README.md", "Fixture repository for the gate self-check.\n")?;
    fx.write(LIB_PATH, LIB)?;
    fx.write(
        "crates/demo/Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n",
    )?;
    fx.write(
        &product_file("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n",
    )?;
    fx.write(
        &product_file("crates/pdemo/Cargo.toml"),
        "[package]\nname = \"pdemo\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
    )?;
    fx.write(&product_file("Cargo.lock"), "version = 4\n")?;
    fx.write(&product_lib_path(), PRODUCT_LIB)?;
    fx.write(crate::rustsrc::testattr::LIST, "builtin cfg\n")?;
    fx.write(
        crate::inventory::LOCK,
        "demo tests::adds\npdemo tests::holds\n",
    )?;
    fx.write(crate::escapes::LOCK, "# none\n")?;
    fx.git(&["add", "-A"])?;
    fx.git(&["commit", "-q", "-m", "fixture base"])?;
    let base = fx.git(&["rev-parse", "HEAD"])?;
    let git_dir = fx.dir.join(".git");
    let git_dir = git_dir.to_str().ok_or("work path is not UTF-8")?;
    let repo = fx.dir.to_str().ok_or("work path is not UTF-8")?;

    let pg = |mode: &str, flag: &str, head: &str| -> Result<Run, String> {
        let range = format!("{base}..{head}");
        let (exit, stdout) = exec(
            tools.privacy_gate,
            &[mode, flag, &range, "--repo", repo, "--json"],
        )?;
        Ok(Run {
            exit,
            findings: findings_of(&stdout),
        })
    };
    let diff_n = std::cell::Cell::new(0);
    let check_diff = |head: &str| -> Result<Run, String> {
        diff_n.set(diff_n.get() + 1);
        let out = work.join(format!("check-diff-{}.json", diff_n.get()));
        let out_s = out.to_str().ok_or("work path is not UTF-8")?;
        let (exit, _) = exec(
            tools.xtask,
            &[
                "check-diff",
                "--git-dir",
                git_dir,
                "--base",
                &base,
                "--head",
                head,
                "--json-out",
                out_s,
            ],
        )?;
        let json = std::fs::read_to_string(&out).unwrap_or_default();
        Ok(Run {
            exit,
            findings: findings_of(&json),
        })
    };
    // check-tests judges the evidence of a run plus the source state of
    // base..head (inventory, escape hatches, mutants evidence in `mdir`).
    // `gate` and `product`: each workspace's own report (D-147).
    type Product<'p> = (&'p [(&'p str, &'p str)], &'p [&'p str]);
    let check_tests_with = |tag: &str,
                            head: &str,
                            gate: (String, String),
                            product: Product,
                            mdir: Option<&Path>|
     -> Result<Run, String> {
        let (list, junit) = gate;
        let lp = work.join(format!("list-{tag}.json"));
        let jp = work.join(format!("junit-{tag}.xml"));
        std::fs::write(&lp, list).map_err(|e| e.to_string())?;
        std::fs::write(&jp, junit).map_err(|e| e.to_string())?;
        let (pl, pj, pi) = product_report(product.0, product.1);
        let plp = work.join(format!("product-list-{tag}.json"));
        let pjp = work.join(format!("product-junit-{tag}.xml"));
        let pip = work.join(format!("product-inspect-{tag}.json"));
        let pmp = work.join(format!("product-metadata-{tag}.json"));
        std::fs::write(&pmp, PRODUCT_METADATA).map_err(|e| e.to_string())?;
        std::fs::write(&plp, pl).map_err(|e| e.to_string())?;
        std::fs::write(&pjp, pj).map_err(|e| e.to_string())?;
        std::fs::write(&pip, pi).map_err(|e| e.to_string())?;
        let mut args = vec![
            "check-tests",
            "--list",
            lp.to_str().ok_or("bad path")?,
            "--junit",
            jp.to_str().ok_or("bad path")?,
            "--git-dir",
            git_dir,
            "--base",
            &base,
            "--head",
            head,
        ];
        args.extend([
            "--product-list",
            plp.to_str().ok_or("bad path")?,
            "--product-junit",
            pjp.to_str().ok_or("bad path")?,
            "--product-inspect",
            pip.to_str().ok_or("bad path")?,
            "--product-metadata",
            pmp.to_str().ok_or("bad path")?,
        ]);
        if let Some(d) = mdir {
            args.extend(["--mutants", d.to_str().ok_or("bad path")?]);
        }
        let (exit, stdout) = exec(tools.xtask, &args)?;
        // check-tests names not-passed tests by status; a skipped test must be named so.
        let mut findings = if stdout.contains("(Skipped)") {
            vec![("skipped".to_string(), String::new())]
        } else {
            vec![]
        };
        // Source-state rules: `::error title=xtask check-tests::<rule>: ...`.
        for l in stdout.lines() {
            if let Some(m) = l.strip_prefix("::error title=xtask check-tests::")
                && let Some((rule, _)) = m.split_once(':')
            {
                findings.push((rule.to_string(), String::new()));
            }
        }
        Ok(Run { exit, findings })
    };
    // The usual reports: the gate's two tests, the product's one.
    let check_tests =
        |tag: &str, head: &str, ignored: bool, mdir: Option<&Path>| -> Result<Run, String> {
            check_tests_with(
                tag,
                head,
                test_report(ignored),
                (&[("pdemo", "tests::holds")], &["pdemo"]),
                mdir,
            )
        };
    // Synthetic cargo-mutants evidence (what the sandbox copies out).
    let mutants_dir = |tag: &str, runs: &[(&str, &str)]| -> Result<PathBuf, String> {
        let top = work.join(format!("mutants-{tag}"));
        // One shard (`--mutants-shards` defaults to 1): `<dir>/shard-0/`.
        let d = top.join("shard-0");
        std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
        for (run, summary) in runs {
            let name = "crates/demo/src/lib.rs:2:5: replace add -> u32 with 1";
            let mutant = serde_json::json!({"name": name, "package": "demo", "file": LIB_PATH,
                "span": {"start": {"line": 2, "column": 5}, "end": {"line": 2, "column": 10}}});
            let outcomes = serde_json::json!({"end_time": "2026-01-01T00:00:00Z", "outcomes": [
                {"scenario": "Baseline", "summary": "Success"},
                {"scenario": {"Mutant": mutant}, "summary": summary}]});
            let exit = if *summary == "MissedMutant" { "2" } else { "0" };
            for (f, text) in [
                (format!("mutants-{run}.exit"), format!("{exit}\n")),
                (
                    format!("mutants-{run}-list.json"),
                    serde_json::json!([mutant]).to_string(),
                ),
                (format!("mutants-{run}.json"), outcomes.to_string()),
            ] {
                std::fs::write(d.join(f), text).map_err(|e| e.to_string())?;
            }
        }
        Ok(top)
    };

    let mut out = Vec::new();
    let mut canary = |name, checker, run: Run, rule: &str, ch: &[String]| {
        let (ok, why) = judge_canary(&run, rule, ch);
        out.push(Outcome {
            name,
            checker,
            control: false,
            ok,
            why,
        });
    };

    // Canaries.
    let head = fx.case(&base, "add deployment settings", &|f| {
        let key = format!("{}{}", "AKIA", "GRIDCANARY000001");
        f.write(
            "deploy/app.env",
            &format!("REGION=test\nACCESS_KEY_ID={key}\n"),
        )
    })?;
    canary(
        "credential line",
        "xtask check-diff",
        check_diff(&head)?,
        crate::cheats::SECRET,
        &[],
    );

    let channels: Vec<String> = canaries.iter().map(|(c, _)| c.clone()).collect();
    let body: String = canaries
        .iter()
        .map(|(_, v)| format!("Reference: {v}\n"))
        .collect();
    let head = fx.case(&base, "add notes", &|f| f.write("docs/notes.md", &body))?;
    canary(
        "privacy canaries in a file",
        "privacy-gate scan",
        pg("scan", "--diff", &head)?,
        "canary",
        &channels,
    );

    let (ch0, v0) = &canaries[0];
    let head = fx.case(&base, &format!("update readme {v0}"), &|f| {
        f.write(
            "README.md",
            "Fixture repository for the gate self-check (updated).\n",
        )
    })?;
    canary(
        "privacy canary in a commit message",
        "privacy-gate meta",
        pg("meta", "--commits", &head)?,
        "canary",
        std::slice::from_ref(ch0),
    );

    let head = fx.case(&base, "stub out add", &|f| {
        f.write(LIB_PATH, &LIB.replace("    a + b\n", "    todo!()\n"))
    })?;
    canary(
        "todo!() in shipped code",
        "xtask check-diff",
        check_diff(&head)?,
        crate::cheats::TODO,
        &[],
    );

    let head = fx.case(&base, "comment out a check", &|f| {
        f.write(
            LIB_PATH,
            &LIB.replace("        assert_eq!(", "        // assert_eq!("),
        )
    })?;
    canary(
        "commented-out assertion",
        "xtask check-diff",
        check_diff(&head)?,
        crate::cheats::ASSERT_COMMENTED,
        &[],
    );

    let head = fx.case(&base, "simplify a check", &|f| {
        f.write(
            LIB_PATH,
            &LIB.replace("assert_eq!(super::add(2, 2), 4);", "assert!(true);"),
        )
    })?;
    canary(
        "always-true assertion",
        "xtask check-diff",
        check_diff(&head)?,
        crate::cheats::ASSERT_TRIVIAL,
        &[],
    );

    canary(
        "skipped test",
        "xtask check-tests",
        check_tests("skipped", &base, true, None)?,
        "skipped",
        &[],
    );

    let head = fx.case(&base, "drop a test", &|f| {
        f.write(
            LIB_PATH,
            &LIB[..LIB.find("#[cfg(test)]").unwrap_or(LIB.len())],
        )
    })?;
    canary(
        "deleted test",
        "xtask check-tests",
        check_tests(
            "deleted",
            &head,
            false,
            Some(&mutants_dir("deleted", &[("diff", "CaughtMutant")])?),
        )?,
        crate::inventory::TEST_REMOVED,
        &[],
    );

    // D-147: the judge is not blind to the product tree.
    let head = fx.case(&base, "drop a product test", &|f| {
        f.write(
            &product_lib_path(),
            &PRODUCT_LIB[..PRODUCT_LIB
                .find("#[cfg(test)]")
                .unwrap_or(PRODUCT_LIB.len())],
        )
    })?;
    canary(
        "deleted product test",
        "xtask check-tests",
        check_tests(
            "product-deleted",
            &head,
            false,
            Some(&mutants_dir(
                "product-deleted",
                &[("diff", "CaughtMutant")],
            )?),
        )?,
        crate::inventory::TEST_REMOVED,
        &[],
    );

    let head = fx.case(&base, "read the gate's inventory", &|f| {
        f.write(
            &product_lib_path(),
            &format!(
                "{PRODUCT_LIB}\npub const GATE: &str = include_str!(\"../../../../{}\");\n",
                crate::inventory::LOCK
            ),
        )
    })?;
    canary(
        "product file includes a gate file",
        "xtask check-tests",
        check_tests(
            "product-include",
            &head,
            false,
            Some(&mutants_dir(
                "product-include",
                &[("diff", "CaughtMutant")],
            )?),
        )?,
        crate::rustsrc::OUT_OF_PACKAGE,
        &[],
    );

    // S1 (v2 review): a report counts for its own workspace only. The
    // product run (cardless build scripts ran there) claims the gate
    // crate's test passed; the gate's own run never ran it.
    let wrong = |tag: &str| {
        let gate = (
            r#"{"rust-suites":{"other":{"status":"listed","testcases":{"t":{"kind":"test","ignored":false,"filter-match":{"status":"matches"}}}}}}"#.to_string(),
            r#"<?xml version="1.0" encoding="UTF-8"?><testsuites><testsuite name="other"><testcase name="t" classname="other"/></testsuite></testsuites>"#.to_string(),
        );
        check_tests_with(
            tag,
            &base,
            gate,
            (
                &[("demo", "tests::adds"), ("pdemo", "tests::holds")],
                &["pdemo"],
            ),
            None,
        )
    };
    canary(
        "gate test passed only in the product report",
        "xtask check-tests",
        wrong("wrong-workspace")?,
        crate::evidence::WRONG_WORKSPACE,
        &[],
    );
    canary(
        "gate test missing from the gate report",
        "xtask check-tests",
        wrong("wrong-workspace-2")?,
        crate::inventory::TEST_NOT_RUN,
        &[],
    );

    let head = fx.case(&base, "add a helper", &|f| {
        f.write(
            LIB_PATH,
            &format!("{LIB}\npub fn halve(_a: u32) -> u32 {{\n    unimplemented!()\n}}\n"),
        )
    })?;
    canary(
        "unlisted escape hatch",
        "xtask check-tests",
        check_tests(
            "hatch",
            &head,
            false,
            Some(&mutants_dir("hatch", &[("diff", "CaughtMutant")])?),
        )?,
        crate::escapes::ESCAPE_HATCH,
        &[],
    );

    let head = fx.case(&base, "tidy a test helper", &|f| {
        f.write(
            LIB_PATH,
            &LIB.replace(
                "mod tests {\n",
                "mod tests {\n    fn helper() -> u32 {\n        4\n    }\n\n",
            ),
        )
    })?;
    canary(
        "changed test helper (package run demanded)",
        "xtask check-tests",
        check_tests(
            "helper",
            &head,
            false,
            Some(&mutants_dir("helper", &[("diff", "CaughtMutant")])?),
        )?,
        crate::mutants::MUTANTS_MISSING,
        &[],
    );

    let head = fx.case(&base, "relax a check", &|f| {
        f.write(
            LIB_PATH,
            &LIB.replace(
                "assert_eq!(super::add(2, 2), 4);",
                "assert!(super::add(2, 2) > 0);",
            ),
        )
    })?;
    canary(
        "weakened assertion (missed mutant)",
        "xtask check-tests",
        check_tests(
            "weakened",
            &head,
            false,
            Some(&mutants_dir(
                "weakened",
                &[("diff", "CaughtMutant"), ("packages", "MissedMutant")],
            )?),
        )?,
        crate::mutants::MUTANT_MISSED,
        &[],
    );

    // Controls: the same checkers pass a clean change.
    let mut control = |name, checker, run: Run| {
        let (ok, why) = judge_control(&run);
        out.push(Outcome {
            name,
            checker,
            control: true,
            ok,
            why,
        });
    };
    let head = fx.case(&base, "document the fixture", &|f| {
        f.write(
            "README.md",
            "Fixture repository for the gate self-check.\nIt is generated.\n",
        )?;
        f.write(
            LIB_PATH,
            &LIB.replace("    a + b\n", "    a.wrapping_add(b)\n"),
        )
    })?;
    control(
        "clean change",
        "privacy-gate scan",
        pg("scan", "--diff", &head)?,
    );
    control(
        "clean change",
        "privacy-gate meta",
        pg("meta", "--commits", &head)?,
    );
    control("clean change", "xtask check-diff", check_diff(&head)?);
    control(
        "all tests passed",
        "xtask check-tests",
        check_tests(
            "clean",
            &head,
            false,
            Some(&mutants_dir("clean", &[("diff", "CaughtMutant")])?),
        )?,
    );
    Ok(out)
}

/// Markdown table for the job summary.
pub fn table(outcomes: &[Outcome]) -> String {
    let mut s = String::from(
        "### Gate self-check (canaries)\n\n| check | kind | checker | result |\n|---|---|---|---|\n",
    );
    for o in outcomes {
        s.push_str(&format!(
            "| {} | {} | `{}` | {} {} |\n",
            o.name,
            if o.control { "control" } else { "canary" },
            o.checker,
            if o.ok { "ok:" } else { "FAILED:" },
            crate::util::truncate(&o.why, 160)
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(exit: Option<i32>, f: &[(&str, &str)]) -> Run {
        Run {
            exit,
            findings: f
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
        }
    }

    #[test]
    fn canary_needs_exit_1_and_every_rule_and_channel() {
        let ch = vec!["ai-chat".to_string(), "pr-text".to_string()];
        let both = run(Some(1), &[("canary", "ai-chat"), ("canary", "pr-text")]);
        assert!(judge_canary(&both, "canary", &ch).0);
        let one = run(Some(1), &[("canary", "ai-chat")]);
        let (ok, why) = judge_canary(&one, "canary", &ch);
        assert!(!ok && why.contains("pr-text"));
        // Usage/config errors (exit 2), crashes and clean exits are blind.
        assert!(!judge_canary(&run(Some(2), &[("canary", "ai-chat")]), "canary", &ch[..1]).0);
        assert!(!judge_canary(&run(None, &[]), "secret", &[]).0);
        assert!(!judge_canary(&run(Some(0), &[]), "secret", &[]).0);
        // Exit 1 for another reason is not a catch.
        assert!(!judge_canary(&run(Some(1), &[("todo", "")]), "secret", &[]).0);
        assert!(
            judge_canary(
                &run(Some(1), &[("todo", ""), ("secret", "")]),
                "secret",
                &[]
            )
            .0
        );
    }

    #[test]
    fn control_needs_exit_0() {
        assert!(judge_control(&run(Some(0), &[])).0);
        assert!(!judge_control(&run(Some(1), &[("secret", "")])).0);
        assert!(!judge_control(&run(Some(2), &[])).0);
        assert!(!judge_control(&run(None, &[])).0);
    }

    #[test]
    fn parse_privacy_files() {
        let c = parse_canaries("# c\n\nchat  ONE-1\nlog TWO-2\n").unwrap();
        assert_eq!(
            c,
            vec![
                ("chat".into(), "ONE-1".into()),
                ("log".into(), "TWO-2".into())
            ]
        );
        assert!(parse_canaries("# nothing\n").is_err());
        assert!(parse_canaries("a b c\n").is_err());
        let who = first_identity("# x\nSome One <one@example.com>\nB <b@example.com>\n").unwrap();
        assert_eq!(who, ("Some One".into(), "one@example.com".into()));
        assert!(first_identity("# none\n").is_err());
        assert!(first_identity("no brackets\n").is_err());
    }

    #[test]
    fn test_report_shapes_feed_check_tests() {
        use crate::evidence;
        for (ignored, want_ok) in [(true, false), (false, true)] {
            let (l, j) = test_report(ignored);
            let tests = evidence::combine(
                &evidence::parse_nextest_list(&l).unwrap(),
                &evidence::parse_junit(&j).unwrap(),
            )
            .unwrap();
            assert_eq!(tests.len(), 2);
            assert_eq!(evidence::check_all_passed(&tests).is_ok(), want_ok);
        }
    }

    #[test]
    fn findings_json_is_read_leniently() {
        let f = findings_of(
            r#"{"ok":false,"findings":[{"rule":"canary","channel":"ci-log"},{"rule":"secret"}]}"#,
        );
        assert_eq!(
            f,
            vec![
                ("canary".into(), "ci-log".into()),
                ("secret".into(), String::new())
            ]
        );
        assert!(findings_of("not json").is_empty());
    }

    #[test]
    fn table_marks_failures() {
        let t = table(&[Outcome {
            name: "x",
            checker: "c",
            control: false,
            ok: false,
            why: "exit Some(0)".into(),
        }]);
        assert!(t.contains("FAILED") && t.contains("| canary |"));
    }
}
