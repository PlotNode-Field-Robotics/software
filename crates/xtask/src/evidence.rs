//! The evidence bundle written by GAMES (`evidence.yml`) and checked by
//! DUMONT (`judge.yml`). The bundle comes from an untrusted run: the judge
//! treats it as data, re-derives what it can, and fails closed on any doubt.

use crate::util::{Sha, truncate};
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const SCHEMA: &str = "tower.evidence.v1";
/// Upper bound on a bundle we are willing to parse (bytes).
pub const MAX_BUNDLE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TestStatus {
    Passed,
    Failed,
    Skipped,
    NotRun,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResult {
    pub binary: String,
    pub name: String,
    pub status: TestStatus,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub total: u64,
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
    pub not_run: u64,
}

/// Output of one privacy-gate invocation. `report` is its `--json` stdout.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyRun {
    pub exit_code: i32,
    pub report: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "status", rename_all = "kebab-case")]
pub enum Privacy {
    /// privacy-gate ran: `scan` over the diff, `meta` over the commits.
    Ran { scan: PrivacyRun, meta: PrivacyRun },
    /// `crates/privacy-gate` was not present in the tree that was tested.
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub schema: String,
    pub head_sha: String,
    pub tests: Vec<TestResult>,
    pub summary: Summary,
    pub privacy: Privacy,
    /// D-056: the seed the tests ran with (`seed::derive`, 64 hex). Optional
    /// so schema v1 bundles stay valid. `make-evidence` no longer writes it
    /// (the seed goes to its own file, `--seed-out`: main's verifier refuses
    /// unknown fields, so a bundle carrying it could never pass main's judge);
    /// when a bundle does carry one (RINZLER's synthesized bundles), the
    /// judge requires it to match its own derived value (`verify-evidence
    /// --seed`), like the seed file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_seed: Option<String>,
}

pub fn summarize(tests: &[TestResult]) -> Summary {
    let n = |s: TestStatus| tests.iter().filter(|t| t.status == s).count() as u64;
    Summary {
        total: tests.len() as u64,
        passed: n(TestStatus::Passed),
        failed: n(TestStatus::Failed),
        skipped: n(TestStatus::Skipped),
        not_run: n(TestStatus::NotRun),
    }
}

/// From `cargo nextest list --message-format json --run-ignored all`:
/// map (binary-id, test name) -> skipped? (ignored, filtered out, or binary not listed).
pub fn parse_nextest_list(json: &str) -> Result<BTreeMap<(String, String), bool>, String> {
    let v: Value =
        serde_json::from_str(json).map_err(|e| format!("nextest list: bad JSON: {e}"))?;
    let suites = v
        .get("rust-suites")
        .and_then(Value::as_object)
        .ok_or("nextest list: no rust-suites")?;
    let mut out = BTreeMap::new();
    for (binary, suite) in suites {
        let listed = suite.get("status").and_then(Value::as_str) == Some("listed");
        let Some(cases) = suite.get("testcases").and_then(Value::as_object) else {
            if listed {
                return Err(format!("nextest list: suite {binary} has no testcases map"));
            }
            continue;
        };
        for (name, case) in cases {
            let ignored = case
                .get("ignored")
                .and_then(Value::as_bool)
                .ok_or("nextest list: testcase without `ignored`")?;
            let matches = case
                .get("filter-match")
                .and_then(|f| f.get("status"))
                .and_then(Value::as_str)
                == Some("matches");
            out.insert(
                (binary.clone(), name.clone()),
                ignored || !matches || !listed,
            );
        }
    }
    Ok(out)
}

/// From nextest JUnit XML: map (classname = binary-id, name) -> passed?
/// Any `<failure>`, `<error>`, `<flakyFailure>`, `<rerunFailure>` (or similar) or
/// `<skipped>` child marks the case as not passed.
pub fn parse_junit(xml: &str) -> Result<BTreeMap<(String, String), bool>, String> {
    let mut reader = Reader::from_str(xml);
    let mut out = BTreeMap::new();
    let mut current: Option<(String, String)> = None;
    let mut current_ok = true;
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| format!("junit: bad XML: {e}"))?;
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let is_empty = matches!(ev, Event::Empty(_));
                let tag = e.local_name().as_ref().to_string();
                if tag == "testcase" {
                    if current.is_some() {
                        return Err("junit: nested testcase".into());
                    }
                    let mut name = None;
                    let mut class = None;
                    for a in e.attributes() {
                        let a = a.map_err(|e| format!("junit: bad attribute: {e}"))?;
                        let val = a
                            .normalized_value(XmlVersion::Implicit1_0)
                            .map_err(|e| format!("junit: bad attribute value: {e}"))?
                            .into_owned();
                        match a.key.local_name().as_ref() {
                            "name" => name = Some(val),
                            "classname" => class = Some(val),
                            _ => {}
                        }
                    }
                    let k = (
                        class.ok_or("junit: testcase without classname")?,
                        name.ok_or("junit: testcase without name")?,
                    );
                    if is_empty {
                        insert_case(&mut out, k, true)?;
                    } else {
                        current = Some(k);
                        current_ok = true;
                    }
                } else if current.is_some()
                    && !matches!(
                        tag.as_str(),
                        "system-out" | "system-err" | "properties" | "property"
                    )
                {
                    // failure, error, skipped, flakyFailure, rerunFailure, ...
                    current_ok = false;
                }
            }
            Event::End(ref e) if e.local_name().as_ref() == "testcase" => {
                let k = current.take().ok_or("junit: unbalanced testcase")?;
                insert_case(&mut out, k, current_ok)?;
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if current.is_some() {
        return Err("junit: unterminated testcase".into());
    }
    Ok(out)
}

fn insert_case(
    out: &mut BTreeMap<(String, String), bool>,
    k: (String, String),
    ok: bool,
) -> Result<(), String> {
    if out.insert(k.clone(), ok).is_some() {
        return Err(format!("junit: duplicate testcase {} {}", k.0, k.1));
    }
    Ok(())
}

/// Combine the test list and the JUnit results into per-test results.
pub fn combine(
    list: &BTreeMap<(String, String), bool>,
    junit: &BTreeMap<(String, String), bool>,
) -> Result<Vec<TestResult>, String> {
    for k in junit.keys() {
        if !list.contains_key(k) {
            return Err(format!(
                "junit reports a test that was not listed: {} {}",
                k.0, k.1
            ));
        }
    }
    Ok(list
        .iter()
        .map(|((binary, name), skipped)| {
            let status = if *skipped {
                TestStatus::Skipped
            } else {
                match junit.get(&(binary.clone(), name.clone())) {
                    Some(true) => TestStatus::Passed,
                    Some(false) => TestStatus::Failed,
                    None => TestStatus::NotRun,
                }
            };
            TestResult {
                binary: binary.clone(),
                name: name.clone(),
                status,
            }
        })
        .collect())
}

pub fn make_bundle(head: &Sha, tests: Vec<TestResult>, privacy: Privacy) -> Bundle {
    let summary = summarize(&tests);
    Bundle {
        schema: SCHEMA.into(),
        head_sha: head.to_string(),
        tests,
        summary,
        privacy,
        test_seed: None,
    }
}

pub fn parse_bundle(text: &str) -> Result<Bundle, String> {
    if text.len() > MAX_BUNDLE_BYTES {
        return Err(format!("evidence bundle too large ({} bytes)", text.len()));
    }
    serde_json::from_str(text).map_err(|e| {
        format!(
            "evidence bundle does not parse: {}",
            truncate(&e.to_string(), 200)
        )
    })
}

/// At least one test, and every listed test passed (none failed, skipped or
/// not run). Used on the bundle and on the judge's own test run.
pub fn check_all_passed(tests: &[TestResult]) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    if tests.is_empty() {
        errs.push("no tests".to_string());
    }
    let bad: Vec<_> = tests
        .iter()
        .filter(|t| t.status != TestStatus::Passed)
        .collect();
    for t in bad.iter().take(20) {
        errs.push(format!(
            "test not passed ({:?}): {} {}",
            t.status,
            truncate(&t.binary, 80),
            truncate(&t.name, 120)
        ));
    }
    if bad.len() > 20 {
        errs.push(format!("... and {} more tests not passed", bad.len() - 20));
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// The judge's own privacy-gate results over the PR diff and commits.
pub struct JudgePrivacy {
    pub scan: PrivacyRun,
    pub meta: PrivacyRun,
}

/// Fail-closed verification of an untrusted bundle against what the judge knows:
/// the head SHA resolved from the API and the judge's own privacy-gate run.
pub fn verify(bundle: &Bundle, expected: &Sha, judge: &JudgePrivacy) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    if bundle.schema != SCHEMA {
        errs.push(format!(
            "schema is {:?}, want {SCHEMA:?}",
            truncate(&bundle.schema, 40)
        ));
    }
    if bundle.head_sha != expected.as_str() {
        errs.push(format!(
            "bundle head_sha {:?} != judged head {expected}",
            truncate(&bundle.head_sha, 50)
        ));
    }
    let mut seen = BTreeSet::new();
    for t in &bundle.tests {
        if !seen.insert((&t.binary, &t.name)) {
            errs.push(format!(
                "duplicate test {} {}",
                truncate(&t.binary, 80),
                truncate(&t.name, 120)
            ));
        }
    }
    if summarize(&bundle.tests) != bundle.summary {
        errs.push("summary does not match the test list".into());
    }
    if let Err(e) = check_all_passed(&bundle.tests) {
        errs.extend(e);
    }
    if judge.scan.exit_code != 0 {
        errs.push(format!(
            "judge privacy-gate scan failed (exit {})",
            judge.scan.exit_code
        ));
    }
    if judge.meta.exit_code != 0 {
        errs.push(format!(
            "judge privacy-gate meta failed (exit {})",
            judge.meta.exit_code
        ));
    }
    match &bundle.privacy {
        Privacy::Unavailable => errs.push("evidence says privacy-gate was unavailable".into()),
        Privacy::Ran { scan, meta } => {
            if scan != &judge.scan {
                errs.push("evidence privacy scan differs from the judge's own scan".into());
            }
            if meta != &judge.meta {
                errs.push("evidence privacy meta differs from the judge's own meta check".into());
            }
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const H: &str = "0123456789abcdef0123456789abcdef01234567";

    fn clean() -> PrivacyRun {
        PrivacyRun {
            exit_code: 0,
            report: json!({"findings": []}),
        }
    }

    fn judge() -> JudgePrivacy {
        JudgePrivacy {
            scan: clean(),
            meta: clean(),
        }
    }

    fn passing_bundle() -> Bundle {
        let tests = vec![
            TestResult {
                binary: "a::bin/a".into(),
                name: "t::one".into(),
                status: TestStatus::Passed,
            },
            TestResult {
                binary: "a::bin/a".into(),
                name: "t::two".into(),
                status: TestStatus::Passed,
            },
        ];
        make_bundle(
            &Sha::parse(H).unwrap(),
            tests,
            Privacy::Ran {
                scan: clean(),
                meta: clean(),
            },
        )
    }

    fn errs(b: &Bundle) -> Vec<String> {
        verify(b, &Sha::parse(H).unwrap(), &judge())
            .err()
            .unwrap_or_default()
    }

    #[test]
    fn test_seed_is_optional_and_round_trips() {
        let mut b = passing_bundle();
        // Absent: not written, and a v1 bundle without the field still parses.
        let text = serde_json::to_string(&b).unwrap();
        assert!(!text.contains("test_seed"), "{text}");
        assert_eq!(parse_bundle(&text).unwrap().test_seed, None);
        // Present: written and read back exactly.
        b.test_seed = Some("a".repeat(64));
        let text = serde_json::to_string(&b).unwrap();
        assert!(text.contains("\"test_seed\":\"aaaa"), "{text}");
        assert_eq!(parse_bundle(&text).unwrap(), b);
    }

    #[test]
    fn passing_bundle_verifies_and_round_trips() {
        let b = passing_bundle();
        assert!(errs(&b).is_empty());
        let text = serde_json::to_string(&b).unwrap();
        assert_eq!(parse_bundle(&text).unwrap(), b);
    }

    #[test]
    fn sha_mismatch_fails() {
        let mut b = passing_bundle();
        b.head_sha = "1123456789abcdef0123456789abcdef01234567".into();
        assert!(errs(&b).iter().any(|e| e.contains("judged head")));
    }

    #[test]
    fn wrong_schema_fails() {
        let mut b = passing_bundle();
        b.schema = "other".into();
        assert!(errs(&b).iter().any(|e| e.contains("schema")));
    }

    #[test]
    fn empty_tests_fail() {
        let b = make_bundle(
            &Sha::parse(H).unwrap(),
            vec![],
            Privacy::Ran {
                scan: clean(),
                meta: clean(),
            },
        );
        assert!(errs(&b).iter().any(|e| e.contains("no tests")));
        assert!(check_all_passed(&[]).is_err());
    }

    #[test]
    fn failed_skipped_and_not_run_fail() {
        for s in [TestStatus::Failed, TestStatus::Skipped, TestStatus::NotRun] {
            let mut b = passing_bundle();
            b.tests[1].status = s;
            b.summary = summarize(&b.tests);
            assert!(errs(&b).iter().any(|e| e.contains("not passed")), "{s:?}");
        }
    }

    #[test]
    fn forged_summary_fails() {
        let mut b = passing_bundle();
        b.tests[1].status = TestStatus::Failed;
        assert!(errs(&b).iter().any(|e| e.contains("summary")));
    }

    #[test]
    fn duplicate_tests_fail() {
        let mut b = passing_bundle();
        b.tests[1].name = "t::one".into();
        b.summary = summarize(&b.tests);
        assert!(errs(&b).iter().any(|e| e.contains("duplicate")));
    }

    #[test]
    fn privacy_unavailable_fails() {
        let mut b = passing_bundle();
        b.privacy = Privacy::Unavailable;
        assert!(errs(&b).iter().any(|e| e.contains("unavailable")));
    }

    #[test]
    fn privacy_mismatch_fails() {
        let mut b = passing_bundle();
        b.privacy = Privacy::Ran {
            scan: PrivacyRun {
                exit_code: 0,
                report: json!({"findings": [1]}),
            },
            meta: clean(),
        };
        assert!(errs(&b).iter().any(|e| e.contains("differs")));
    }

    #[test]
    fn judge_privacy_failure_fails_even_if_bundle_agrees() {
        let bad = PrivacyRun {
            exit_code: 1,
            report: json!({"findings": ["x"]}),
        };
        let mut b = passing_bundle();
        b.privacy = Privacy::Ran {
            scan: bad.clone(),
            meta: clean(),
        };
        let j = JudgePrivacy {
            scan: bad,
            meta: clean(),
        };
        let e = verify(&b, &Sha::parse(H).unwrap(), &j).unwrap_err();
        assert!(
            e.iter()
                .any(|m| m.contains("judge privacy-gate scan failed"))
        );
    }

    #[test]
    fn unknown_fields_and_oversize_rejected() {
        let mut v = serde_json::to_value(passing_bundle()).unwrap();
        v["extra"] = json!(true);
        assert!(parse_bundle(&v.to_string()).is_err());
        assert!(parse_bundle(&" ".repeat(MAX_BUNDLE_BYTES + 1)).is_err());
    }

    const LIST: &str = r#"{"test-count":4,"rust-suites":{
      "a::bin/a":{"status":"listed","testcases":{
        "t::one":{"kind":"test","ignored":false,"filter-match":{"status":"matches"}},
        "t::ign":{"kind":"test","ignored":true,"filter-match":{"status":"matches"}},
        "t::filt":{"kind":"test","ignored":false,"filter-match":{"status":"mismatch","reason":"expression"}},
        "t::bad":{"kind":"test","ignored":false,"filter-match":{"status":"matches"}},
        "t::gone":{"kind":"test","ignored":false,"filter-match":{"status":"matches"}}}}}}"#;

    const JUNIT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="2"><testsuite name="a::bin/a">
<testcase name="t::one" classname="a::bin/a" time="0.1"/>
<testcase name="t::bad" classname="a::bin/a"><failure message="boom">x</failure><system-out>out</system-out></testcase>
</testsuite></testsuites>"#;

    #[test]
    fn list_and_junit_combine() {
        let list = parse_nextest_list(LIST).unwrap();
        let junit = parse_junit(JUNIT).unwrap();
        let tests = combine(&list, &junit).unwrap();
        let get = |n: &str| tests.iter().find(|t| t.name == n).unwrap().status;
        assert_eq!(get("t::one"), TestStatus::Passed);
        assert_eq!(get("t::bad"), TestStatus::Failed);
        assert_eq!(get("t::ign"), TestStatus::Skipped);
        assert_eq!(get("t::filt"), TestStatus::Skipped);
        assert_eq!(get("t::gone"), TestStatus::NotRun);
        let s = summarize(&tests);
        assert_eq!(
            (s.total, s.passed, s.failed, s.skipped, s.not_run),
            (5, 1, 1, 2, 1)
        );
    }

    #[test]
    fn junit_case_not_in_list_is_rejected() {
        let list = parse_nextest_list(LIST).unwrap();
        let junit =
            parse_junit(r#"<testsuites><testcase name="zzz" classname="a::bin/a"/></testsuites>"#)
                .unwrap();
        assert!(combine(&list, &junit).is_err());
    }

    #[test]
    fn junit_skipped_child_is_not_passed_and_duplicates_rejected() {
        let j = parse_junit(
            r#"<testsuites><testcase name="x" classname="c"><skipped/></testcase></testsuites>"#,
        )
        .unwrap();
        assert_eq!(j.get(&("c".into(), "x".into())), Some(&false));
        assert!(parse_junit(r#"<testsuites><testcase name="x" classname="c"/><testcase name="x" classname="c"/></testsuites>"#).is_err());
        assert!(parse_junit(r#"<testsuites><testcase name="x" classname="c">"#).is_err());
    }

    #[test]
    fn junit_unescapes_names() {
        let j =
            parse_junit(r#"<testsuites><testcase name="a&lt;b&gt;" classname="c"/></testsuites>"#)
                .unwrap();
        assert!(j.contains_key(&("c".to_string(), "a<b>".to_string())));
    }
}
