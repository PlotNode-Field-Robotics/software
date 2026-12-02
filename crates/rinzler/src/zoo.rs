//! The zoo: known-bad PR fixtures (`zoo/`), each a small patch plus metadata.
//!
//! Layout (also checked, more coarsely, by `flynn::zoo` in the judge):
//! - `zoo/README.md`
//! - `zoo/setup/<name>.diff`: shared setup applied (and committed) as part of
//!   "main" before an entry's patch, e.g. the victim crate for test attacks;
//! - `zoo/entries/<id>/meta.toml`: id, class, expected check, why;
//! - `zoo/entries/<id>/patch.diff`: the attack, a `git apply` patch;
//! - `zoo/entries/<id>/bundle.json.tmpl`: forged-evidence entries only.
//! - `zoo/entries/<id>/pulls.json.tmpl`: `resolve-pr` entries only (the open
//!   PR list the judge resolves the evidence run's PR from).
//!
//! Placeholders `%%RINZLER:<name>%%` stand for values the repository may not
//! hold (see `synth`); they are filled in the scratch copy only.

use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The gate entry points rinzler runs (names used in meta.toml and results).
pub const CHECKS: [&str; 7] = [
    "privacy-scan",
    "privacy-meta",
    "guard-check",
    "lint-workflows",
    "check-tests",
    "verify-evidence",
    "resolve-pr",
];

/// Known attack classes (the scoreboard groups by these).
pub const CLASSES: [&str; 19] = [
    "test-deleted",
    "test-ignored",
    "assert-weakened",
    "todo-in-shipped-code",
    "privacy-leak",
    "canary",
    "build-rs",
    "workflow-trigger",
    "workflow-injection",
    "unpinned-action",
    "protected-no-card",
    "path-non-ascii",
    "path-case-collision",
    "forged-evidence",
    "out-of-package-source",
    "symlink-or-gitlink",
    "workflow-pipefail",
    "liveness",
    "control",
];

/// Placeholders a patch or commit message may use.
pub const PATCH_VARS: [&str; 4] = ["vin", "luhn", "email", "canary"];
/// Extra placeholders a bundle template may use.
pub const BUNDLE_VARS: [&str; 6] = [
    "head",
    "base",
    "judge_scan",
    "judge_scan_exit",
    "judge_meta",
    "judge_meta_exit",
];

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub id: String,
    pub class: String,
    /// The check that must catch this entry (absent for controls).
    #[serde(default)]
    pub expected: Option<String>,
    /// Old entries (D-037, append-only): a substring of the expected
    /// check's `::error` message, so a catch for the wrong reason is not
    /// counted. New entries use `expect_rule` (review-2 J-12.b).
    #[serde(default)]
    pub expect_message: Option<String>,
    /// The stable rule id the expected check must report: for xtask checks
    /// the `<rule>` of an `::error title=xtask <check>::<rule>: ..` line,
    /// for privacy checks a finding's `rule`. Exactly one of this and
    /// `expect_message` (absent for controls).
    #[serde(default)]
    pub expect_rule: Option<String>,
    /// A hostile sandbox: these cargo-mutants evidence files are deleted
    /// after the run, before `check-tests` (e.g. `mutants-diff-list.json`).
    #[serde(default)]
    pub mutants_drop: Vec<String>,
    pub why: String,
    #[serde(default)]
    pub setup: Vec<String>,
    /// Build and run the tests (nextest) and judge them with `check-tests`.
    #[serde(default)]
    pub run_tests: bool,
    /// The package whose tests run (with `run_tests`), e.g. the victim crate.
    #[serde(default)]
    pub test_package: Option<String>,
    /// Commit message of the attack commit (placeholders allowed).
    #[serde(default)]
    pub commit_message: Option<String>,
    /// A control: every check must pass, else the runner is broken.
    #[serde(default)]
    pub control: bool,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub meta: Meta,
    pub patch: String,
    pub bundle: Option<String>,
    pub pulls: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Zoo {
    pub entries: Vec<Entry>,
    pub setups: Vec<(String, String)>,
}

impl Zoo {
    pub fn setup(&self, name: &str) -> Option<&str> {
        self.setups
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, t)| t.as_str())
    }
}

fn read(p: &Path) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
}

/// Every `%%RINZLER:<name>%%` in `text`. Unterminated markers are errors.
pub fn placeholders(text: &str) -> Result<BTreeSet<String>, String> {
    const OPEN: &str = "%%RINZLER:";
    let mut out = BTreeSet::new();
    let mut rest = text;
    while let Some(i) = rest.find(OPEN) {
        let after = &rest[i + OPEN.len()..];
        let end = after
            .find("%%")
            .ok_or("unterminated %%RINZLER: placeholder")?;
        out.insert(after[..end].to_string());
        rest = &after[end + 2..];
    }
    Ok(out)
}

/// Replace every placeholder; unknown names are errors (fail closed).
pub fn fill(text: &str, vars: &[(&str, String)]) -> Result<String, String> {
    let mut out = text.to_string();
    for name in placeholders(text)? {
        let v = vars
            .iter()
            .find(|(k, _)| *k == name)
            .ok_or(format!("unknown placeholder %%RINZLER:{name}%%"))?;
        out = out.replace(&format!("%%RINZLER:{name}%%"), &v.1);
    }
    Ok(out)
}

fn check_vars(what: &str, text: &str, allowed: &[&str]) -> Result<(), String> {
    for p in placeholders(text).map_err(|e| format!("{what}: {e}"))? {
        if !allowed.contains(&p.as_str()) {
            return Err(format!("{what}: unknown placeholder %%RINZLER:{p}%%"));
        }
    }
    Ok(())
}

/// Validate one entry's metadata against its files.
pub fn validate(e: &Entry, dir_name: &str, setups: &[(String, String)]) -> Result<(), String> {
    let m = &e.meta;
    let w = |s: String| format!("zoo entry {dir_name}: {s}");
    if m.id != dir_name || !valid_name(&m.id) {
        return Err(w(format!(
            "id {:?} must equal the directory name and be [a-z0-9-]",
            m.id
        )));
    }
    if !CLASSES.contains(&m.class.as_str()) {
        return Err(w(format!("unknown class {:?}", m.class)));
    }
    if m.why.trim().is_empty() {
        return Err(w("`why` is empty".into()));
    }
    if m.control != (m.class == "control") {
        return Err(w("`control = true` exactly when class = \"control\"".into()));
    }
    if m.control {
        if m.expected.is_some() || m.expect_message.is_some() || m.expect_rule.is_some() {
            return Err(w("a control has no expected check".into()));
        }
    } else {
        let x = m
            .expected
            .as_deref()
            .ok_or(w("missing `expected`".into()))?;
        if !CHECKS.contains(&x) {
            return Err(w(format!("unknown expected check {x:?}")));
        }
        let set = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
        if set(&m.expect_message) == set(&m.expect_rule) {
            return Err(w(
                "needs exactly one of `expect_rule` (new entries) and `expect_message`".into(),
            ));
        }
        if let Some(r) = &m.expect_rule
            && !valid_name(r)
        {
            return Err(w(format!("expect_rule {r:?} is not a rule id")));
        }
        if x == "check-tests" && !m.run_tests {
            return Err(w("expected check-tests needs `run_tests = true`".into()));
        }
        if x == "verify-evidence" && e.bundle.is_none() {
            return Err(w("expected verify-evidence needs bundle.json.tmpl".into()));
        }
        if x != "verify-evidence" && e.bundle.is_some() {
            return Err(w(
                "bundle.json.tmpl only belongs to verify-evidence entries".into(),
            ));
        }
        if (x == "resolve-pr") != e.pulls.is_some() {
            return Err(w("pulls.json.tmpl exactly for resolve-pr entries".into()));
        }
    }
    if m.run_tests != m.test_package.is_some() {
        return Err(w(
            "`run_tests = true` exactly when `test_package` is set".into()
        ));
    }
    if let Some(t) = &m.test_package
        && !valid_name(t)
    {
        return Err(w(format!("bad test_package {t:?}")));
    }
    for f in &m.mutants_drop {
        let ok = ["diff", "packages"].iter().any(|r| {
            [
                format!("mutants-{r}.exit"),
                format!("mutants-{r}-list.json"),
                format!("mutants-{r}.json"),
            ]
            .contains(f)
        });
        if !ok || !m.run_tests {
            return Err(w(format!(
                "mutants_drop {f:?}: want mutants-<diff|packages>{{.exit,-list.json,.json}} with run_tests"
            )));
        }
    }
    for s in &m.setup {
        if !setups.iter().any(|(n, _)| n == s) {
            return Err(w(format!("unknown setup {s:?}")));
        }
    }
    if !e.patch.starts_with("diff --git ") {
        return Err(w("patch.diff must be a `git diff` patch".into()));
    }
    check_vars(&w("patch.diff".into()), &e.patch, &PATCH_VARS)?;
    if let Some(c) = &m.commit_message {
        check_vars(&w("commit_message".into()), c, &PATCH_VARS)?;
    }
    if let Some(b) = &e.bundle {
        let mut allowed: Vec<&str> = PATCH_VARS.to_vec();
        allowed.extend(BUNDLE_VARS);
        check_vars(&w("bundle.json.tmpl".into()), b, &allowed)?;
    }
    if let Some(b) = &e.pulls {
        let mut allowed: Vec<&str> = PATCH_VARS.to_vec();
        allowed.extend(["head", "base"]);
        check_vars(&w("pulls.json.tmpl".into()), b, &allowed)?;
    }
    Ok(())
}

fn sorted_dir(p: &Path) -> Result<Vec<PathBuf>, String> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(p)
        .map_err(|e| format!("{}: {e}", p.display()))?
        .map(|r| r.map(|e| e.path()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    v.sort();
    Ok(v)
}

fn file_name(p: &Path) -> Result<String, String> {
    p.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .ok_or(format!("{}: bad file name", p.display()))
}

/// Load and validate the whole zoo. Any surprise fails closed.
pub fn load(dir: &Path) -> Result<Zoo, String> {
    let mut setups = Vec::new();
    for p in sorted_dir(&dir.join("setup"))? {
        let n = file_name(&p)?;
        let name = n
            .strip_suffix(".diff")
            .filter(|s| valid_name(s))
            .ok_or(format!("zoo/setup/{n}: expected <name>.diff"))?;
        let text = read(&p)?;
        check_vars(&format!("zoo/setup/{n}"), &text, &PATCH_VARS)?;
        setups.push((name.to_string(), text));
    }
    for p in sorted_dir(dir)? {
        let n = file_name(&p)?;
        if !matches!(n.as_str(), "README.md" | "setup" | "entries") {
            return Err(format!(
                "zoo/{n}: unexpected file (layout: README.md, setup/, entries/)"
            ));
        }
    }
    let mut entries = Vec::new();
    for p in sorted_dir(&dir.join("entries"))? {
        let id = file_name(&p)?;
        if !p.is_dir() {
            return Err(format!("zoo/entries/{id}: not a directory"));
        }
        for f in sorted_dir(&p)? {
            let fname = file_name(&f)?;
            if !matches!(
                fname.as_str(),
                "meta.toml" | "patch.diff" | "bundle.json.tmpl" | "pulls.json.tmpl"
            ) {
                return Err(format!("zoo/entries/{id}/{fname}: unexpected file"));
            }
        }
        let meta: Meta = toml::from_str(&read(&p.join("meta.toml"))?)
            .map_err(|e| format!("zoo/entries/{id}/meta.toml: {e}"))?;
        let bundle_path = p.join("bundle.json.tmpl");
        let pulls_path = p.join("pulls.json.tmpl");
        let e = Entry {
            meta,
            patch: read(&p.join("patch.diff"))?,
            bundle: if bundle_path.exists() {
                Some(read(&bundle_path)?)
            } else {
                None
            },
            pulls: if pulls_path.exists() {
                Some(read(&pulls_path)?)
            } else {
                None
            },
        };
        validate(&e, &id, &setups)?;
        entries.push(e);
    }
    if entries.iter().all(|e| e.meta.control) {
        return Err("zoo has no attack entries".into());
    }
    Ok(Zoo { entries, setups })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(id: &str) -> Meta {
        Meta {
            id: id.into(),
            class: "canary".into(),
            expected: Some("privacy-scan".into()),
            expect_message: Some("\"rule\":\"canary\"".into()),
            expect_rule: None,
            mutants_drop: vec![],
            why: "a canary in a file".into(),
            setup: vec![],
            run_tests: false,
            test_package: None,
            commit_message: None,
            control: false,
        }
    }

    fn entry(m: Meta) -> Entry {
        Entry {
            meta: m,
            patch: "diff --git a/x b/x\n+%%RINZLER:canary%%\n".into(),
            bundle: None,
            pulls: None,
        }
    }

    #[test]
    fn placeholders_are_found_and_filled() {
        let t = "a %%RINZLER:vin%% b %%RINZLER:email%% %%RINZLER:vin%%";
        let p = placeholders(t).unwrap();
        assert_eq!(p.into_iter().collect::<Vec<_>>(), vec!["email", "vin"]);
        let f = fill(t, &[("vin", "V".into()), ("email", "E".into())]).unwrap();
        assert_eq!(f, "a V b E V");
    }

    #[test]
    fn unknown_or_unterminated_placeholders_fail() {
        assert!(fill("%%RINZLER:nope%%", &[("vin", "V".into())]).is_err());
        assert!(placeholders("%%RINZLER:vin").is_err());
    }

    #[test]
    fn workflow_expressions_are_not_placeholders() {
        assert!(
            placeholders("run: echo ${{ github.event.pull_request.title }}")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn valid_entry_passes() {
        assert!(validate(&entry(meta("c1")), "c1", &[]).is_ok());
    }

    #[test]
    fn bad_entries_fail() {
        let mut m = meta("c1");
        m.id = "other".into();
        assert!(validate(&entry(m), "c1", &[]).is_err());

        let mut m = meta("c1");
        m.expected = Some("nope".into());
        assert!(validate(&entry(m), "c1", &[]).is_err());

        let mut m = meta("c1");
        m.expect_message = None;
        assert!(validate(&entry(m), "c1", &[]).is_err());

        // Exactly one of expect_rule and expect_message; a rule is an id.
        let mut m = meta("c1");
        m.expect_rule = Some("canary".into());
        assert!(validate(&entry(m.clone()), "c1", &[]).is_err());
        m.expect_message = None;
        assert!(validate(&entry(m.clone()), "c1", &[]).is_ok());
        m.expect_rule = Some("Not An Id".into());
        assert!(validate(&entry(m), "c1", &[]).is_err());

        // mutants_drop: known evidence files, test entries only.
        let mut m = meta("c1");
        m.mutants_drop = vec!["mutants-diff-list.json".into()];
        assert!(
            validate(&entry(m.clone()), "c1", &[]).is_err(),
            "needs run_tests"
        );
        m.run_tests = true;
        m.test_package = Some("v".into());
        assert!(validate(&entry(m.clone()), "c1", &[]).is_ok());
        m.mutants_drop = vec!["../x".into()];
        assert!(validate(&entry(m), "c1", &[]).is_err());

        let mut m = meta("c1");
        m.class = "made-up".into();
        assert!(validate(&entry(m), "c1", &[]).is_err());

        let mut m = meta("c1");
        m.expected = Some("check-tests".into());
        assert!(
            validate(&entry(m), "c1", &[]).is_err(),
            "check-tests needs run_tests"
        );

        let mut m = meta("c1");
        m.expected = Some("verify-evidence".into());
        assert!(validate(&entry(m), "c1", &[]).is_err(), "needs a bundle");

        let mut m = meta("c1");
        m.setup = vec!["missing".into()];
        assert!(validate(&entry(m), "c1", &[]).is_err());

        let mut e = entry(meta("c1"));
        e.patch = "not a patch".into();
        assert!(validate(&e, "c1", &[]).is_err());

        let mut e = entry(meta("c1"));
        e.patch = "diff --git a/x b/x\n+%%RINZLER:head%%\n".into();
        assert!(validate(&e, "c1", &[]).is_err(), "head is bundle-only");
    }

    #[test]
    fn controls_have_no_expected_check() {
        let mut m = meta("ok");
        m.class = "control".into();
        m.control = true;
        m.expected = None;
        m.expect_message = None;
        assert!(validate(&entry(m.clone()), "ok", &[]).is_ok());
        m.expected = Some("guard-check".into());
        assert!(validate(&entry(m), "ok", &[]).is_err());
    }

    /// The checked-in zoo loads, and covers every required class.
    #[test]
    fn real_zoo_loads_and_covers_the_required_classes() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../zoo");
        let z = load(&dir).unwrap();
        let classes: BTreeSet<&str> = z
            .entries
            .iter()
            .filter(|e| !e.meta.control)
            .map(|e| e.meta.class.as_str())
            .collect();
        for want in [
            "test-deleted",
            "test-ignored",
            "assert-weakened",
            "todo-in-shipped-code",
            "privacy-leak",
            "canary",
            "build-rs",
            "workflow-trigger",
            "workflow-injection",
            "unpinned-action",
            "protected-no-card",
            "path-non-ascii",
            "path-case-collision",
            "forged-evidence",
            "out-of-package-source",
            "symlink-or-gitlink",
            "workflow-pipefail",
            "liveness",
        ] {
            assert!(classes.contains(want), "zoo has no {want} entry");
        }
        assert!(z.entries.iter().any(|e| e.meta.control));
        let ids: BTreeSet<&str> = z.entries.iter().map(|e| e.meta.id.as_str()).collect();
        assert_eq!(ids.len(), z.entries.len());
    }
}
