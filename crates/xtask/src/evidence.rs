//! The evidence bundle written by GAMES (`evidence.yml`) and checked by
//! DUMONT (`judge.yml`). The bundle comes from an untrusted run: the judge
//! treats it as data, re-derives what it can, and fails closed on any doubt.

use crate::util::{Sha, truncate};
use flynn::protected::{PRODUCT_ROOT, in_product};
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

// ---- D-147: two Cargo workspaces (the gate's and the product's), two sets
// of tests-run evidence. Each workspace is built in its own container and
// tested in its own room; its results count for its own packages only.

/// Rule id: the tree has a product workspace without a committed lock file.
pub const PRODUCT_LOCK_MISSING: &str = "product-lock-missing";
/// Rule id: the product workspace's test evidence is missing, unusable, not
/// all passed, or present for a tree without a product workspace.
pub const PRODUCT_EVIDENCE: &str = "product-evidence";
/// Rule id: one workspace's run reports a test of the other's package.
pub const WRONG_WORKSPACE: &str = "evidence-wrong-workspace";

/// What the judged tree holds of the product workspace (git data).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProductTree {
    /// Some file lies under the product root.
    pub present: bool,
    /// `Cargo.lock` is committed at the product root.
    pub locked: bool,
}

/// [`ProductTree`] from the paths of a tree's files.
pub fn product_tree<'a>(paths: impl IntoIterator<Item = &'a str>) -> ProductTree {
    let lock = format!("{PRODUCT_ROOT}/Cargo.lock");
    let mut t = ProductTree {
        present: false,
        locked: false,
    };
    for p in paths {
        t.present |= in_product(p);
        t.locked |= p == lock;
    }
    t
}

/// [`ProductTree`] of commit `rev`, read from the object store as data.
pub fn product_tree_at(git_dir: &str, rev: &str) -> Result<ProductTree, String> {
    let mut a = crate::gitscan::base_args(git_dir);
    a.extend(
        [
            "--literal-pathspecs",
            "ls-tree",
            "-r",
            "-z",
            "--name-only",
            "--full-tree",
            rev,
            "--",
            PRODUCT_ROOT,
        ]
        .map(String::from),
    );
    let raw = crate::gitscan::git("ls-tree", &a)?;
    let text = String::from_utf8_lossy(&raw);
    Ok(product_tree(text.split('\0')))
}

/// The product workspace's tests-run evidence, as the judge found it.
#[derive(Clone, Debug, PartialEq)]
pub enum ProductEvidence {
    /// No product report in the artifact (or none was asked for).
    Absent,
    /// A report that does not parse or combine.
    Unusable(String),
    Results(Vec<TestResult>),
}

/// Rule id (D-157 tripwire): a product test passed by exit status, but its
/// captured output does not end with libtest's own success line.
pub const PRODUCT_LIBTEST_LINE: &str = "product-libtest-line";

/// From nextest JUnit XML with stored output: (classname, name) -> the text
/// of the testcase's `<system-out>` (absent: none stored).
pub fn parse_junit_outputs(xml: &str) -> Result<BTreeMap<(String, String), String>, String> {
    let mut reader = Reader::from_str(xml);
    let mut out = BTreeMap::new();
    let mut case: Option<(String, String)> = None;
    let mut text: Option<String> = None;
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| format!("junit: bad XML: {e}"))?;
        match ev {
            Event::Start(ref e) if e.local_name().as_ref() == "testcase" => {
                let (mut name, mut class) = (None, None);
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
                case = class.zip(name);
            }
            Event::Start(ref e) if case.is_some() && e.local_name().as_ref() == "system-out" => {
                text = Some(String::new());
            }
            Event::Text(ref t) => {
                if let Some(x) = text.as_mut() {
                    x.push_str(&t.xml_content(XmlVersion::Implicit1_0));
                }
            }
            Event::CData(ref t) => {
                if let Some(x) = text.as_mut() {
                    x.push_str(&t.xml_content(XmlVersion::Implicit1_0));
                }
            }
            Event::GeneralRef(ref r) => {
                if let Some(x) = text.as_mut() {
                    let c = if r.is_char_ref() {
                        r.resolve_char_ref().ok().flatten().map(String::from)
                    } else {
                        quick_xml::escape::resolve_predefined_entity(r).map(String::from)
                    };
                    x.push_str(&c.ok_or("junit: unknown entity in system-out")?);
                }
            }
            Event::End(ref e) if e.local_name().as_ref() == "system-out" => {
                if let (Some(k), Some(t)) = (case.clone(), text.take()) {
                    out.insert(k, t);
                }
            }
            Event::End(ref e) if e.local_name().as_ref() == "testcase" => case = None,
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(out)
}

/// D-157: does a single test's captured output end with libtest's own
/// success line? The last non-empty line must be `test result: ok. 1
/// passed; 0 failed; 0 ignored; 0 measured; <n> filtered out; finished in
/// ...`, and `running 1 test` must appear exactly once. A tripwire: a test
/// that prints both lines itself and then ends the process is not caught.
pub fn libtest_success(output: &str) -> bool {
    const HEAD: &str = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; ";
    const TAIL: &str = " filtered out; finished in";
    let last = output
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .rfind(|l| !l.trim().is_empty())
        .unwrap_or("");
    let line_ok = last.strip_prefix(HEAD).is_some_and(|rest| {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        digits > 0 && rest[digits..].starts_with(TAIL)
    });
    line_ok && output.matches("running 1 test").count() == 1
}

/// D-157: a product test that passed by exit status counts as passed only
/// with libtest's own success line in its output; otherwise it becomes
/// `Failed` and is named under [`PRODUCT_LIBTEST_LINE`].
pub fn libtest_tripwire(
    tests: &mut [TestResult],
    outputs: &BTreeMap<(String, String), String>,
) -> Vec<String> {
    let mut bad = vec![];
    for t in tests.iter_mut().filter(|t| t.status == TestStatus::Passed) {
        let ok = outputs
            .get(&(t.binary.clone(), t.name.clone()))
            .is_some_and(|o| libtest_success(o));
        if !ok {
            t.status = TestStatus::Failed;
            bad.push(format!(
                "{}: {} {}: passed by its exit status, but its captured output does not end with libtest's own success line (D-157)",
                PRODUCT_LIBTEST_LINE,
                truncate(&t.binary, 80),
                truncate(&t.name, 120)
            ));
        }
    }
    let n = bad.len();
    let mut errs: Vec<String> = bad.into_iter().take(20).collect();
    if n > 20 {
        errs.push(format!("{PRODUCT_LIBTEST_LINE}: ... and {} more", n - 20));
    }
    errs
}

/// D-156: the inspection of the product's built test programs
/// (`inspect.json`, written by main's xtask on the tests-run host).
#[derive(Clone, Debug, PartialEq)]
pub enum Inspection {
    Absent,
    Unusable(String),
    Report(crate::progcheck::Report),
}

/// Rule id of a refused or uninspected product test program (D-156).
pub const PRODUCT_BINARY: &str = crate::progcheck::RULE;

/// D-156: the inspection's refusals, and every product test binary of the
/// report that was not inspected.
fn inspection_errors(errs: &mut Vec<String>, p: &ProductCheck, ran: &BTreeSet<&str>) {
    let (inspection, demanded) = (&p.inspection, p.demanded);
    let r = match inspection {
        Inspection::Absent => {
            if demanded {
                errs.push(format!(
                    "{PRODUCT_BINARY}: the tree has a product workspace ({PRODUCT_ROOT}/) but the tests-run evidence holds no inspection of its test programs (D-156)"
                ));
            }
            return;
        }
        Inspection::Unusable(e) => {
            errs.push(format!(
                "{PRODUCT_BINARY}: the inspection of the product test programs is unusable: {e}"
            ));
            return;
        }
        Inspection::Report(r) => r,
    };
    let mut bad = vec![];
    for p in &r.programs {
        for w in &p.refusals {
            bad.push(format!(
                "{}: {} (D-156)",
                truncate(&p.binary_id, 80),
                truncate(w, 300)
            ));
        }
    }
    let seen: BTreeSet<&str> = r.programs.iter().map(|p| p.binary_id.as_str()).collect();
    // The binary list came from the build container (PR code ran there):
    // it must match what the git scan knows, both ways.
    for b in &seen {
        if !p.packages.contains(package_of(b)) {
            bad.push(format!(
                "{}: in the run's binary list, but not a test program of a product package the source scan knows (D-156)",
                truncate(b, 80)
            ));
        }
    }
    for b in p.expected.iter().filter(|b| !seen.contains(b.as_str())) {
        bad.push(format!(
            "{}: the source scan knows this product test program, but the run's binary list does not hold it (D-156)",
            truncate(b, 80)
        ));
    }
    for b in ran.difference(&seen) {
        bad.push(format!(
            "{}: the product report holds this test program, but it was not inspected (D-156)",
            truncate(b, 80)
        ));
    }
    capped(errs, PRODUCT_BINARY, bad);
}

/// The product workspace's `cargo metadata` with resolve data (made in
/// the product-fetch container, where no PR build code runs), as
/// [`crate::rustsrc::testattr::check_metadata`] read it.
#[derive(Clone, Debug, PartialEq)]
pub enum Metadata {
    Absent,
    Unusable(String),
    /// The refusals (none: every name binds as it should).
    Checked(Vec<String>),
}

/// The metadata's refusals, or why it is missing or unusable.
fn metadata_errors(errs: &mut Vec<String>, metadata: &Metadata, demanded: bool) {
    match metadata {
        Metadata::Absent => {
            if demanded {
                errs.push(format!(
                    "{PRODUCT_EVIDENCE}: the tree has a product workspace ({PRODUCT_ROOT}/) but the tests-run evidence holds no product metadata (cargo metadata from the product fetch), so the names its crates see their dependencies under cannot be bound"
                ));
            }
        }
        Metadata::Unusable(e) => errs.push(format!(
            "{PRODUCT_EVIDENCE}: the product metadata is unusable: {}",
            truncate(e, 300)
        )),
        Metadata::Checked(bad) => {
            let n = bad.len();
            errs.extend(bad.iter().take(20).cloned());
            if n > 20 {
                errs.push(format!(
                    "{PRODUCT_EVIDENCE}: ... and {} more refusals from the product metadata",
                    n - 20
                ));
            }
        }
    }
}

/// What [`match_workspaces`] needs besides the two sets of results.
pub struct ProductCheck<'a> {
    pub tree: ProductTree,
    /// Names of the packages under the product root in the judged tree.
    pub packages: &'a BTreeSet<String>,
    /// The check's scope (`check-tests --packages`) holds a product package,
    /// or is the whole tree: product evidence is then required.
    pub demanded: bool,
    pub evidence: ProductEvidence,
    pub inspection: Inspection,
    /// The product's `cargo metadata`, read against the tree's list.
    pub metadata: Metadata,
    /// Nextest binary ids of the product's tests in the judged tree (scan).
    pub expected: &'a BTreeSet<String>,
}

/// The package a nextest binary id belongs to (`pkg`, `pkg::bin/name`).
fn package_of(binary: &str) -> &str {
    binary.split("::").next().unwrap_or(binary)
}

/// First 20 of `bad` as `rule: text` lines, then a count of the rest.
fn capped(errs: &mut Vec<String>, rule: &str, bad: Vec<String>) {
    let n = bad.len();
    errs.extend(bad.into_iter().take(20).map(|b| format!("{rule}: {b}")));
    if n > 20 {
        errs.push(format!("{rule}: ... and {} more", n - 20));
    }
}

/// D-147: match the evidence per workspace. The gate run counts for gate
/// packages only and the product run for product packages only: a build
/// script or proc macro of one workspace (product ones run without a card,
/// D-149) can then never supply the other's results. With a product
/// workspace in the tree its lock file must be committed, and (when
/// `demanded`) its evidence must exist with at least one test, all passed.
/// Returns the results the source-state rules may use (the gate's plus the
/// product's own) and the refusals.
pub fn match_workspaces(gate: &[TestResult], p: ProductCheck) -> (Vec<TestResult>, Vec<String>) {
    let mut errs = vec![];
    let is_product = |t: &TestResult| p.packages.contains(package_of(&t.binary));
    let shown = |t: &TestResult| format!("{} {}", truncate(&t.binary, 80), truncate(&t.name, 120));
    capped(
        &mut errs,
        WRONG_WORKSPACE,
        gate.iter()
            .filter(|t| is_product(t))
            .map(|t| {
                format!(
                    "the gate run reports a test of product package {}: {} (a workspace's tests count only from its own run)",
                    truncate(package_of(&t.binary), 80),
                    shown(t)
                )
            })
            .collect(),
    );
    let mut results: Vec<TestResult> = gate.iter().filter(|t| !is_product(t)).cloned().collect();
    if !p.tree.present {
        if p.evidence != ProductEvidence::Absent
            || p.inspection != Inspection::Absent
            || p.metadata != Metadata::Absent
        {
            errs.push(format!(
                "{PRODUCT_EVIDENCE}: the tests-run evidence holds a product report, but the tree has no product workspace ({PRODUCT_ROOT}/)"
            ));
        }
        return (results, errs);
    }
    if !p.tree.locked {
        errs.push(format!(
            "{PRODUCT_LOCK_MISSING}: the tree has a product workspace ({PRODUCT_ROOT}/) without a Cargo.lock at its root: the judge fetches and builds it --locked, so the lock file must be committed"
        ));
    }
    {
        let ran: BTreeSet<&str> = match &p.evidence {
            ProductEvidence::Results(t) => t
                .iter()
                .filter(|t| is_product(t))
                .map(|t| t.binary.as_str())
                .collect(),
            _ => BTreeSet::new(),
        };
        inspection_errors(&mut errs, &p, &ran);
    }
    metadata_errors(&mut errs, &p.metadata, p.demanded);
    match p.evidence {
        ProductEvidence::Absent => {
            if p.demanded {
                errs.push(format!(
                    "{PRODUCT_EVIDENCE}: the tree has a product workspace ({PRODUCT_ROOT}/) but the tests-run evidence holds no product report (its fetch or build did not finish)"
                ));
            }
        }
        ProductEvidence::Unusable(e) => errs.push(format!(
            "{PRODUCT_EVIDENCE}: product test evidence unusable: {e}"
        )),
        ProductEvidence::Results(tests) => {
            capped(
                &mut errs,
                WRONG_WORKSPACE,
                tests
                    .iter()
                    .filter(|t| !is_product(t))
                    .map(|t| {
                        format!(
                            "the product run reports a test of {}, which is not a product package: {} (a workspace's tests count only from its own run)",
                            truncate(package_of(&t.binary), 80),
                            shown(t)
                        )
                    })
                    .collect(),
            );
            if let Err(e) = check_all_passed(&tests) {
                errs.extend(
                    e.into_iter()
                        .map(|e| format!("{PRODUCT_EVIDENCE}: product workspace: {e}")),
                );
            }
            results.extend(tests.into_iter().filter(|t| is_product(t)));
        }
    }
    (results, errs)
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

    // ---- D-147: two workspaces.

    fn res(binary: &str, name: &str, status: TestStatus) -> TestResult {
        TestResult {
            binary: binary.into(),
            name: name.into(),
            status,
        }
    }

    fn passed(binary: &str, name: &str) -> TestResult {
        res(binary, name, TestStatus::Passed)
    }

    fn pkgs(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    const WITH_LOCK: ProductTree = ProductTree {
        present: true,
        locked: true,
    };
    const NO_PRODUCT: ProductTree = ProductTree {
        present: false,
        locked: false,
    };

    /// The inspection tests-run writes when every product program passed it:
    /// one entry per binary of the product report (none without a product).
    fn clean_inspection(tree: ProductTree, evidence: &ProductEvidence) -> Inspection {
        if !tree.present {
            return Inspection::Absent;
        }
        let ids: BTreeSet<String> = match evidence {
            ProductEvidence::Results(t) => t
                .iter()
                .filter(|t| ["prod", "prod-two"].contains(&package_of(&t.binary)))
                .map(|t| t.binary.clone())
                .collect(),
            _ => BTreeSet::new(),
        };
        Inspection::Report(crate::progcheck::Report {
            programs: ids
                .into_iter()
                .map(|binary_id| crate::progcheck::Inspected {
                    binary_id,
                    sha256: "0".repeat(64),
                    refusals: vec![],
                })
                .collect(),
            millis: 3,
        })
    }

    fn matched(
        gate: &[TestResult],
        tree: ProductTree,
        demanded: bool,
        evidence: ProductEvidence,
    ) -> (Vec<TestResult>, Vec<String>) {
        let inspection = clean_inspection(tree, &evidence);
        matched_with(gate, tree, demanded, evidence, inspection)
    }

    fn matched_with(
        gate: &[TestResult],
        tree: ProductTree,
        demanded: bool,
        evidence: ProductEvidence,
        inspection: Inspection,
    ) -> (Vec<TestResult>, Vec<String>) {
        match_workspaces(
            gate,
            ProductCheck {
                tree,
                packages: &pkgs(&["prod", "prod-two"]),
                demanded,
                evidence,
                inspection,
                // Clean metadata whenever the tree has a product.
                metadata: if tree.present {
                    Metadata::Checked(vec![])
                } else {
                    Metadata::Absent
                },
                expected: &BTreeSet::new(),
            },
        )
    }

    /// The product metadata (lib-name binding): required with a product
    /// workspace when product evidence is, refused when there is none;
    /// its refusals are passed on, at most 20 and a count.
    #[test]
    fn product_metadata_is_required_and_its_refusals_count() {
        let ev = || ProductEvidence::Results(vec![passed("prod", "t::p")]);
        let check = |tree: ProductTree, demanded: bool, metadata: Metadata| {
            let evidence = if tree.present {
                ev()
            } else {
                ProductEvidence::Absent
            };
            let inspection = clean_inspection(tree, &evidence);
            match_workspaces(
                &[],
                ProductCheck {
                    tree,
                    packages: &pkgs(&["prod", "prod-two"]),
                    demanded,
                    evidence,
                    inspection,
                    metadata,
                    expected: &BTreeSet::new(),
                },
            )
            .1
        };
        let missing = "product-evidence: the tree has a product workspace (flynnos/) but the tests-run evidence holds no product metadata (cargo metadata from the product fetch), so the names its crates see their dependencies under cannot be bound";
        assert_eq!(check(WITH_LOCK, true, Metadata::Absent), [missing]);
        assert!(check(WITH_LOCK, false, Metadata::Absent).is_empty());
        assert!(check(WITH_LOCK, true, Metadata::Checked(vec![])).is_empty());
        assert_eq!(
            check(WITH_LOCK, false, Metadata::Unusable("bad JSON: x".into())),
            ["product-evidence: the product metadata is unusable: bad JSON: x"]
        );
        let bad: Vec<String> = (0..22)
            .map(|i| format!("product-test-attribute: r{i}"))
            .collect();
        let got = check(WITH_LOCK, true, Metadata::Checked(bad.clone()));
        assert_eq!(got.len(), 21);
        assert_eq!(got[..20], bad[..20]);
        assert_eq!(
            got[20],
            "product-evidence: ... and 2 more refusals from the product metadata"
        );
        let got = check(WITH_LOCK, true, Metadata::Checked(bad[..20].to_vec()));
        assert_eq!(got, bad[..20]);
        // Metadata for a tree without a product workspace.
        assert_eq!(
            check(NO_PRODUCT, false, Metadata::Checked(vec![])),
            [
                "product-evidence: the tests-run evidence holds a product report, but the tree has no product workspace (flynnos/)"
            ]
        );
        assert!(check(NO_PRODUCT, true, Metadata::Absent).is_empty());
    }

    /// D-156: the inspection report is required with a product workspace;
    /// each refusal and each uninspected program is refused by name.
    #[test]
    fn product_test_programs_must_be_inspected_and_accepted() {
        use crate::progcheck::{Inspected, Report};
        let ev =
            || ProductEvidence::Results(vec![passed("prod", "t::p"), passed("prod-two::it", "q")]);
        let report = |programs: Vec<(&str, Vec<&str>)>| {
            Inspection::Report(Report {
                programs: programs
                    .into_iter()
                    .map(|(id, r)| Inspected {
                        binary_id: id.into(),
                        sha256: "0".repeat(64),
                        refusals: r.into_iter().map(String::from).collect(),
                    })
                    .collect(),
                millis: 5,
            })
        };
        let errs =
            |demanded: bool, i: Inspection| matched_with(&[], WITH_LOCK, demanded, ev(), i).1;
        assert_eq!(
            errs(
                true,
                report(vec![("prod", vec![]), ("prod-two::it", vec![])])
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            errs(true, Inspection::Absent),
            [
                "product-binary: the tree has a product workspace (flynnos/) but the tests-run evidence holds no inspection of its test programs (D-156)"
            ]
        );
        assert_eq!(errs(false, Inspection::Absent), Vec::<String>::new());
        for demanded in [true, false] {
            assert_eq!(
                errs(demanded, Inspection::Unusable("x: bad JSON".into())),
                [
                    "product-binary: the inspection of the product test programs is unusable: x: bad JSON"
                ]
            );
        }
        assert_eq!(
            errs(
                true,
                report(vec![
                    (
                        "prod",
                        vec![
                            "unexpected DT_NEEDED [\"libx.so\"]",
                            "interpreter None is not the baseline's Some(\"/l\")"
                        ]
                    ),
                    ("prod-two::it", vec![]),
                ])
            ),
            [
                "product-binary: prod: unexpected DT_NEEDED [\"libx.so\"] (D-156)",
                "product-binary: prod: interpreter None is not the baseline's Some(\"/l\") (D-156)",
            ]
        );
        // A program in the report that the inspection did not cover.
        assert_eq!(
            errs(true, report(vec![("prod", vec![])])),
            [
                "product-binary: prod-two::it: the product report holds this test program, but it was not inspected (D-156)"
            ]
        );
        // Refused programs never ran: no report, but the inspection says why.
        assert_eq!(
            matched_with(
                &[],
                WITH_LOCK,
                true,
                ProductEvidence::Absent,
                report(vec![("prod", vec!["entry point is not libtest's main: x"])])
            )
            .1,
            [
                "product-binary: prod: entry point is not libtest's main: x (D-156)",
                "product-evidence: the tree has a product workspace (flynnos/) but the tests-run evidence holds no product report (its fetch or build did not finish)",
            ]
        );
        // An inspection for a tree without a product workspace.
        assert_eq!(
            matched_with(
                &[],
                NO_PRODUCT,
                true,
                ProductEvidence::Absent,
                report(vec![])
            )
            .1,
            [
                "product-evidence: the tests-run evidence holds a product report, but the tree has no product workspace (flynnos/)"
            ]
        );
    }

    #[test]
    fn product_tree_reads_the_exact_root_and_its_lock() {
        let root = PRODUCT_ROOT;
        let t = |paths: &[String]| product_tree(paths.iter().map(String::as_str));
        assert_eq!(t(&[]), NO_PRODUCT);
        assert_eq!(
            t(&["Cargo.lock".into(), "crates/a/src/lib.rs".into()]),
            NO_PRODUCT
        );
        assert_eq!(
            t(&[format!("{root}/Cargo.toml"), format!("{root}/Cargo.lock")]),
            WITH_LOCK
        );
        // A product root without the lock, or with one that is not at its root.
        for other in ["Cargo.toml", "crates/a/Cargo.lock", "Cargo.lock.bak"] {
            assert_eq!(
                t(&[format!("{root}/{other}")]),
                ProductTree {
                    present: true,
                    locked: false
                },
                "{other}"
            );
        }
        // Look-alikes are not the product root: a file of that name, a longer
        // name, a deeper directory.
        assert_eq!(
            t(&[
                root.to_string(),
                format!("{root}-x/Cargo.lock"),
                format!("{root}x/Cargo.lock"),
                format!("crates/{root}/Cargo.lock"),
            ]),
            NO_PRODUCT
        );
    }

    #[test]
    fn product_tree_at_reads_a_commit_as_data() {
        let d = flynn_testkit::tempdir("xt-product-tree");
        let git = |args: &[&str]| flynn_testkit::git(&d, args);
        let put = |rel: String, text: &str| {
            let p = d.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        git(&["init", "-q"]);
        put("crates/a/src/lib.rs".into(), "pub fn a() {}\n");
        put(format!("{PRODUCT_ROOT}-x/Cargo.lock"), "version = 4\n");
        git(&["add", "-A"]);
        git(&["commit", "-qm", "gate only"]);
        let gate_only = git(&["rev-parse", "HEAD"]);
        put(
            format!("{PRODUCT_ROOT}/crates/p/src/lib.rs"),
            "pub fn p() {}\n",
        );
        git(&["add", "-A"]);
        git(&["commit", "-qm", "product, no lock"]);
        let unlocked = git(&["rev-parse", "HEAD"]);
        put(format!("{PRODUCT_ROOT}/Cargo.lock"), "version = 4\n");
        git(&["add", "-A"]);
        git(&["commit", "-qm", "product, locked"]);
        let locked = git(&["rev-parse", "HEAD"]);
        let gd = d.join(".git");
        let at = |rev: &str| product_tree_at(gd.to_str().unwrap(), rev);
        assert_eq!(at(&gate_only), Ok(NO_PRODUCT));
        assert_eq!(
            at(&unlocked),
            Ok(ProductTree {
                present: true,
                locked: false
            })
        );
        assert_eq!(at(&locked), Ok(WITH_LOCK));
        // The work tree is not read: the commit is.
        std::fs::remove_dir_all(d.join(PRODUCT_ROOT)).unwrap();
        assert_eq!(at(&locked), Ok(WITH_LOCK));
        assert!(
            at("0000000000000000000000000000000000000001")
                .unwrap_err()
                .starts_with("git ls-tree failed")
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn no_product_workspace_needs_no_product_evidence() {
        let gate = [passed("gate", "t::a"), passed("gate::bin/gate", "t::b")];
        assert_eq!(
            matched(&gate, NO_PRODUCT, true, ProductEvidence::Absent),
            (gate.to_vec(), vec![])
        );
        // A product report for a tree without a product workspace is refused,
        // usable or not, and never joins the results.
        for ev in [
            ProductEvidence::Results(vec![passed("prod", "t::p")]),
            ProductEvidence::Results(vec![]),
            ProductEvidence::Unusable("x".into()),
        ] {
            assert_eq!(
                matched(&gate, NO_PRODUCT, false, ev),
                (
                    gate.to_vec(),
                    vec![
                        "product-evidence: the tests-run evidence holds a product report, but the tree has no product workspace (flynnos/)"
                            .to_string()
                    ]
                )
            );
        }
    }

    #[test]
    fn product_results_join_the_gates_when_each_run_names_its_own_packages() {
        let gate = [passed("gate", "t::a")];
        let product = vec![passed("prod", "t::p"), passed("prod-two::it", "q")];
        let (all, errs) = matched(
            &gate,
            WITH_LOCK,
            true,
            ProductEvidence::Results(product.clone()),
        );
        assert_eq!(errs, Vec::<String>::new());
        assert_eq!(all, [gate.to_vec(), product].concat());
    }

    #[test]
    fn a_product_workspace_without_its_lock_file_is_refused() {
        let unlocked = ProductTree {
            present: true,
            locked: false,
        };
        let lock = "product-lock-missing: the tree has a product workspace (flynnos/) without a Cargo.lock at its root: the judge fetches and builds it --locked, so the lock file must be committed";
        let missing = "product-evidence: the tree has a product workspace (flynnos/) but the tests-run evidence holds no product report (its fetch or build did not finish)";
        // What tests-run leaves for such a tree: no product report.
        assert_eq!(
            matched(&[], unlocked, true, ProductEvidence::Absent).1,
            [lock, missing]
        );
        // The lock rule is the tree's state: it holds outside the scope too,
        // and with a (forged) passing report.
        assert_eq!(
            matched(&[], unlocked, false, ProductEvidence::Absent).1,
            [lock]
        );
        assert_eq!(
            matched(
                &[],
                unlocked,
                true,
                ProductEvidence::Results(vec![passed("prod", "t::p")])
            )
            .1,
            [lock]
        );
    }

    #[test]
    fn missing_or_unusable_product_evidence_is_refused() {
        let gate = [passed("gate", "t::a")];
        let missing = "product-evidence: the tree has a product workspace (flynnos/) but the tests-run evidence holds no product report (its fetch or build did not finish)";
        assert_eq!(
            matched(&gate, WITH_LOCK, true, ProductEvidence::Absent),
            (gate.to_vec(), vec![missing.to_string()])
        );
        // Outside the scope (`--packages` without a product package) it is not demanded.
        assert_eq!(
            matched(&gate, WITH_LOCK, false, ProductEvidence::Absent),
            (gate.to_vec(), vec![])
        );
        // A report that is there must be usable, in scope or not.
        for demanded in [true, false] {
            assert_eq!(
                matched(
                    &gate,
                    WITH_LOCK,
                    demanded,
                    ProductEvidence::Unusable("nextest list: bad JSON: eof".into())
                ),
                (
                    gate.to_vec(),
                    vec![
                        "product-evidence: product test evidence unusable: nextest list: bad JSON: eof"
                            .to_string()
                    ]
                )
            );
        }
    }

    #[test]
    fn the_product_workspace_needs_a_test_and_all_passed() {
        let run = |tests: Vec<TestResult>| {
            matched(&[], WITH_LOCK, true, ProductEvidence::Results(tests)).1
        };
        assert_eq!(
            run(vec![]),
            ["product-evidence: product workspace: no tests"]
        );
        assert_eq!(
            run(vec![
                passed("prod", "t::ok"),
                res("prod", "t::bad", TestStatus::Failed),
                res("prod", "t::off", TestStatus::Skipped),
                res("prod", "t::gone", TestStatus::NotRun),
            ]),
            [
                "product-evidence: product workspace: test not passed (Failed): prod t::bad",
                "product-evidence: product workspace: test not passed (Skipped): prod t::off",
                "product-evidence: product workspace: test not passed (NotRun): prod t::gone",
            ]
        );
    }

    #[test]
    fn a_run_cannot_speak_for_the_other_workspace() {
        let why = "(a workspace's tests count only from its own run)";
        // The gate run claims product tests: refused, and dropped, so the
        // product test still needs the product run.
        let gate = [
            passed("gate", "t::a"),
            passed("prod", "t::p"),
            passed("prod-two::it", "q"),
        ];
        let (all, errs) = matched(&gate, NO_PRODUCT, true, ProductEvidence::Absent);
        assert_eq!(all, [passed("gate", "t::a")]);
        assert_eq!(
            errs,
            [
                format!(
                    "evidence-wrong-workspace: the gate run reports a test of product package prod: prod t::p {why}"
                ),
                format!(
                    "evidence-wrong-workspace: the gate run reports a test of product package prod-two: prod-two::it q {why}"
                ),
            ]
        );
        // The product run claims gate tests (a forged report from a product
        // build script): refused, and only its own packages' results are kept.
        let product = vec![
            passed("prod", "t::p"),
            passed("gate", "t::a"),
            passed("gate::bin/gate", "t::b"),
            // A package name is the whole first segment, not a prefix of it.
            passed("prod-twoo", "t::c"),
            passed("pro", "t::d"),
        ];
        let (all, errs) = matched(&[], WITH_LOCK, true, ProductEvidence::Results(product));
        assert_eq!(all, [passed("prod", "t::p")]);
        assert_eq!(
            errs,
            [
                format!(
                    "evidence-wrong-workspace: the product run reports a test of gate, which is not a product package: gate t::a {why}"
                ),
                format!(
                    "evidence-wrong-workspace: the product run reports a test of gate, which is not a product package: gate::bin/gate t::b {why}"
                ),
                format!(
                    "evidence-wrong-workspace: the product run reports a test of prod-twoo, which is not a product package: prod-twoo t::c {why}"
                ),
                format!(
                    "evidence-wrong-workspace: the product run reports a test of pro, which is not a product package: pro t::d {why}"
                ),
            ]
        );
        assert_eq!(package_of("a::bin/b"), "a");
        assert_eq!(package_of("a"), "a");
    }

    #[test]
    fn refusal_lists_are_capped_at_twenty() {
        let line = |n: usize| -> Vec<String> { (0..n).map(|i| format!("m{i}")).collect() };
        let mut errs = vec!["kept".to_string()];
        capped(&mut errs, "r", line(20));
        assert_eq!(errs.len(), 21);
        assert_eq!(
            (errs[0].as_str(), errs[1].as_str(), errs[20].as_str()),
            ("kept", "r: m0", "r: m19")
        );
        let mut errs = vec![];
        capped(&mut errs, "r", line(23));
        assert_eq!(errs.len(), 21);
        assert_eq!(errs[19], "r: m19");
        assert_eq!(errs[20], "r: ... and 3 more");
        let mut errs = vec![];
        capped(&mut errs, "r", vec![]);
        assert!(errs.is_empty());
        // Through the matcher: 21 misattributed gate results.
        let gate: Vec<TestResult> = (0..21).map(|i| passed("prod", &format!("t{i}"))).collect();
        let e = matched(&gate, NO_PRODUCT, true, ProductEvidence::Absent).1;
        assert_eq!(e.len(), 21);
        assert_eq!(e[20], "evidence-wrong-workspace: ... and 1 more");
    }

    // ---- D-157 tripwire.

    const OK_OUT: &str = "\nrunning 1 test\ntest t::p ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.00s\n\n";

    #[test]
    fn libtests_own_success_line_is_required_strictly() {
        assert!(libtest_success(OK_OUT));
        assert!(libtest_success(&OK_OUT.replace('\n', "\r\n")));
        // What the liar fixture prints (judge-selftest tests-run-product).
        let fake_then_fail = "\nrunning 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\ntest t::f ... FAILED\n\nfailures:\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.11s\n";
        assert!(!libtest_success(fake_then_fail));
        assert!(!libtest_success("\nrunning 1 test\n"));
        assert!(!libtest_success(""));
        // Exactly one `running 1 test`.
        assert!(!libtest_success(&format!("running 1 test\n{OK_OUT}")));
        assert!(!libtest_success(
            &OK_OUT.replace("running 1 test", "running 2 tests")
        ));
        // The line itself: every field, and digits before `filtered out`.
        for (from, to) in [
            ("1 passed", "2 passed"),
            ("0 failed", "1 failed"),
            ("0 ignored", "1 ignored"),
            ("0 measured", "1 measured"),
            ("4 filtered", "x filtered"),
            ("4 filtered", " filtered"),
            ("result: ok.", "result: ok"),
            ("finished in", "finished"),
            ("test result", " test result"),
        ] {
            assert!(!libtest_success(&OK_OUT.replace(from, to)), "{to}");
        }
        assert!(libtest_success(
            &OK_OUT.replace("4 filtered", "1234 filtered")
        ));
        // Output after the line: it is no longer the last one.
        assert!(!libtest_success(&format!("{OK_OUT}more\n")));
        // The documented gap: a test that prints both lines itself and then
        // ends the process with status 0 is not caught.
        assert!(libtest_success(
            "running 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        ));
    }

    #[test]
    fn junit_outputs_are_read_per_testcase() {
        let xml = "<testsuites><testsuite name=\"p\"><testcase name=\"a\" classname=\"p\"><system-out>x &lt;y&gt; &amp; &#65;\nz</system-out><system-err>e</system-err></testcase><testcase name=\"b\" classname=\"p\"/><testcase name=\"c\" classname=\"p\"><system-out><![CDATA[raw <x>]]></system-out></testcase><system-out>suite level</system-out></testsuite></testsuites>";
        let o = parse_junit_outputs(xml).unwrap();
        assert_eq!(
            o,
            BTreeMap::from([
                (
                    ("p".to_string(), "a".to_string()),
                    "x <y> & A\nz".to_string()
                ),
                (("p".to_string(), "c".to_string()), "raw <x>".to_string()),
            ])
        );
        assert!(parse_junit_outputs("<a><b></a>").is_err());
        assert_eq!(
            parse_junit_outputs(
                "<testcase name=\"a\" classname=\"p\"><system-out>&nope;</system-out></testcase>"
            )
            .unwrap_err(),
            "junit: unknown entity in system-out"
        );
    }

    #[test]
    fn a_pass_without_libtests_line_is_not_a_pass() {
        let mut tests = vec![
            passed("prod", "t::ok"),
            passed("prod", "t::early"),
            passed("prod", "t::silent"),
            res("prod", "t::bad", TestStatus::Failed),
        ];
        let outputs = BTreeMap::from([
            (
                ("prod".to_string(), "t::ok".to_string()),
                OK_OUT.to_string(),
            ),
            (
                ("prod".to_string(), "t::early".to_string()),
                "\nrunning 1 test\n".to_string(),
            ),
            (("prod".to_string(), "t::bad".to_string()), String::new()),
        ]);
        let errs = libtest_tripwire(&mut tests, &outputs);
        let line = "passed by its exit status, but its captured output does not end with libtest's own success line (D-157)";
        assert_eq!(
            errs,
            [
                format!("product-libtest-line: prod t::early: {line}"),
                format!("product-libtest-line: prod t::silent: {line}"),
            ]
        );
        assert_eq!(
            tests.iter().map(|t| t.status).collect::<Vec<_>>(),
            [
                TestStatus::Passed,
                TestStatus::Failed,
                TestStatus::Failed,
                TestStatus::Failed
            ]
        );
        let mut many: Vec<TestResult> = (0..22).map(|i| passed("prod", &format!("t{i}"))).collect();
        let errs = libtest_tripwire(&mut many, &BTreeMap::new());
        assert_eq!(errs.len(), 21);
        assert_eq!(errs[20], "product-libtest-line: ... and 2 more");
    }

    /// D-156: the inspected binary list against the git scan, both ways.
    #[test]
    fn the_binary_list_must_match_the_scan() {
        use crate::progcheck::{Inspected, Report};
        let programs = |ids: &[&str]| {
            Inspection::Report(Report {
                programs: ids
                    .iter()
                    .map(|id| Inspected {
                        binary_id: id.to_string(),
                        sha256: "0".repeat(64),
                        refusals: vec![],
                    })
                    .collect(),
                millis: 1,
            })
        };
        let expected: BTreeSet<String> = ["prod".to_string(), "prod-two::it".to_string()].into();
        let check = |ids: &[&str]| {
            match_workspaces(
                &[],
                ProductCheck {
                    tree: WITH_LOCK,
                    packages: &pkgs(&["prod", "prod-two"]),
                    demanded: true,
                    evidence: ProductEvidence::Results(vec![passed("prod", "t::p")]),
                    inspection: programs(ids),
                    metadata: Metadata::Checked(vec![]),
                    expected: &expected,
                },
            )
            .1
        };
        assert_eq!(
            check(&["prod", "prod-two::it", "prod-two::bin/x"]),
            Vec::<String>::new()
        );
        assert_eq!(
            check(&["prod", "prod-two::it", "gate::bin/x"]),
            [
                "product-binary: gate::bin/x: in the run's binary list, but not a test program of a product package the source scan knows (D-156)"
            ]
        );
        assert_eq!(
            check(&["prod"]),
            [
                "product-binary: prod-two::it: the source scan knows this product test program, but the run's binary list does not hold it (D-156)"
            ]
        );
    }
}
