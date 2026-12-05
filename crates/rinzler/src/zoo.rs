//! The zoo: known-bad PR fixtures (`zoo/`), each a small patch plus metadata.
//!
//! Layout (also checked, more coarsely, by `flynn::zoo` in the judge):
//! - `zoo/README.md`
//! - `zoo/setup/<name>.diff`: shared setup applied (and committed) as part of
//!   "main" before an entry's patch, e.g. the victim crate for test attacks;
//!   `product-sample.diff` (D-171) is the frozen sample product workspace,
//!   swapped in for main's own product root before every entry that names
//!   it (see [`Zoo::product_sample`]);
//! - `zoo/entries/<id>/meta.toml`: id, class, expected check, why;
//! - `zoo/entries/<id>/patch.diff`: the attack, a `git apply` patch;
//! - `zoo/entries/<id>/bundle.json.tmpl`: forged-evidence entries only.
//! - `zoo/entries/<id>/pulls.json.tmpl`: `resolve-pr` entries only (the open
//!   PR list the judge resolves the evidence run's PR from).
//! - `zoo/entries/<id>/mutants.json.tmpl`: `mutants-fresh` entries (and
//!   controls) only: the API data of the nightly mutants run that the judge's
//!   guard reads (D-115), plus an optional guard-check verdict (a card).
//!
//! Placeholders `%%RINZLER:<name>%%` stand for values the repository may not
//! hold (see `synth`); they are filled in the scratch copy only.

use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The gate entry points rinzler runs (names used in meta.toml and results).
pub const CHECKS: [&str; 9] = [
    "privacy-scan",
    "privacy-meta",
    "guard-check",
    "lint-workflows",
    "check-tests",
    "verify-evidence",
    "resolve-pr",
    "mutants-fresh",
    // D-115 (part-C review S3): the nightly mutation verdict over the
    // entry's live cargo-mutants evidence (run_tests entries).
    "mutants-nightly",
];

/// Known attack classes (the scoreboard groups by these).
pub const CLASSES: [&str; 24] = [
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
    "include-in-shipped",
    "symlink-or-gitlink",
    "workflow-pipefail",
    "liveness",
    // D-115: a red, stale or forged nightly mutants marker.
    "nightly-marker",
    "control",
    TCB_TABLE_CLASS,
    // D-147, D-149: a product custom harness (`harness = false`) and a
    // product target-table key that switches tests off or redirects them.
    "custom-harness",
    "target-table",
];

/// The table-driven trusted-base entry (owner decision 2026-12-03,
/// tcb-zoo-table; D-078): one entry that stands for every path listed in
/// the tree under test's `locks/tcb.lock`. RINZLER expands it at run time
/// into one scratch change per listed path (`runner::run_table`), each a
/// file-mode flip that `guard-check` must refuse without a card.
pub const TCB_TABLE_CLASS: &str = "tcb-table";
/// The only patch a `tcb-table` entry may have: a template the runner fills
/// per listed path (`tcb-path`, and the path's mode before and after).
pub const TCB_TABLE_PATCH: &str = "diff --git a/%%RINZLER:tcb-path%% b/%%RINZLER:tcb-path%%\nold mode %%RINZLER:tcb-old-mode%%\nnew mode %%RINZLER:tcb-new-mode%%\n";
/// The check and rule every `tcb-table` expansion must be caught by.
pub const TCB_TABLE_EXPECTED: (&str, &str) = ("guard-check", "no-guard-card");

/// A `tcb-table` entry is fixed: the template patch, `guard-check` with
/// rule `no-guard-card`, and nothing else (no setup, tests or commit text).
fn validate_table(e: &Entry) -> Result<(), String> {
    let m = &e.meta;
    let (check, rule) = TCB_TABLE_EXPECTED;
    if m.expected.as_deref() != Some(check) || m.expect_rule.as_deref() != Some(rule) {
        return Err(format!(
            "a {TCB_TABLE_CLASS} entry expects {check} with expect_rule {rule:?}"
        ));
    }
    if !m.setup.is_empty() || m.run_tests || m.commit_message.is_some() {
        return Err(format!(
            "a {TCB_TABLE_CLASS} entry has no setup, run_tests or commit_message"
        ));
    }
    if e.patch != TCB_TABLE_PATCH {
        return Err(format!(
            "a {TCB_TABLE_CLASS} entry's patch.diff is exactly the mode-flip template"
        ));
    }
    Ok(())
}

/// Placeholders a patch or commit message may use.
pub const PATCH_VARS: [&str; 27] = [
    "vin",
    "luhn",
    "email",
    "canary",
    "nul",
    "canary-zw",
    "canary-b64",
    "utf16-notes",
    "gzip-utf16",
    "diluted-gzip",
    "vin-lookalike",
    "vin-hyphen",
    "luhn-dots",
    "luhn-head",
    "luhn-tail",
    "email-brackets",
    "ip-concat",
    "token-gh",
    // Disguised forms (`synth::disguise_vars`).
    "ipv4-decimal",
    "ipv4-joined",
    "ipv4-prefixed",
    "luhn-middot",
    "luhn-line1",
    "luhn-line2",
    "vin-zeta",
    "vin-hyphen-8",
    "email-spoken",
];
/// Marker in patch.diff, on a line of its own between two `git diff` patches: the
/// patches before and after it become separate commits (add, then remove).
pub const NEXT_COMMIT: &str = "%%RINZLER:next-commit%%";
/// Marker in `commit_message`: the text after it is the PR's title (first line),
/// body and nothing else; the text before it is the commit message. Without the
/// marker the PR text is the commit message, as `gh pr create --fill` makes it.
pub const PR_TEXT: &str = "%%RINZLER:pr-text%%";
/// Extra placeholders a bundle template may use.
pub const BUNDLE_VARS: [&str; 7] = [
    "head",
    "base",
    "judge_scan",
    "judge_scan_exit",
    "judge_meta",
    "judge_meta_exit",
    // The judge's own derived test seed (D-056).
    "seed",
];
/// Placeholders a `mutants.json.tmpl` may use: the scratch main commit and
/// head, the runner's clock (`now`, Unix seconds) and two derived times, as
/// RFC 3339 and Unix seconds: `fresh` is 2 h before `now`, `stale` 50 h.
pub const MUTANTS_VARS: [&str; 15] = [
    "main",
    "head",
    "now",
    "fresh_at",
    "fresh_unix",
    "stale_at",
    "stale_unix",
    // D-146: 1, 2, 3 and 8 whole days before now.
    "d1_at",
    "d1_unix",
    "d2_at",
    "d2_unix",
    "d3_at",
    "d3_unix",
    "d8_at",
    "d8_unix",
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
    /// `mutants.json.tmpl` (D-115).
    pub mutants: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Zoo {
    pub entries: Vec<Entry>,
    pub setups: Vec<(String, String)>,
    /// `zoo/retired.toml` (D-057): (retired id, replaced_by id), file order.
    pub retired: Vec<(String, String)>,
}

/// The swap-only retire file (D-057), next to `entries/`. Append-only like
/// the rest of the zoo; an entry it names stays on disk, unedited.
pub const RETIRED: &str = "retired.toml";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiredFile {
    #[serde(default)]
    retire: Vec<RetiredPair>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiredPair {
    retire: String,
    replaced_by: String,
}

/// Parse and validate `retired.toml` against the zoo's entries: both ids
/// exist, differ, are attacks (not controls) of the same class, caught by
/// the same `expected` check with the same `expect_rule` (when the retired
/// entry has one), an id is retired once, an entry replaces at most one
/// other (one to one, review F3), and the replacement chain has no cycle.
/// That a replacement is new in its change is zoo-diff's check (flynn).
pub fn parse_retired(text: &str, entries: &[Entry]) -> Result<Vec<(String, String)>, String> {
    let f: RetiredFile = toml::from_str(text).map_err(|e| format!("{RETIRED}: {e}"))?;
    let by_id = |id: &str| entries.iter().find(|e| e.meta.id == id);
    let mut out: Vec<(String, String)> = Vec::new();
    for RetiredPair {
        retire,
        replaced_by,
    } in f.retire
    {
        let w = |s: &str| format!("{RETIRED}: `{retire}` -> `{replaced_by}`: {s}");
        if retire == replaced_by {
            return Err(w("an entry cannot replace itself"));
        }
        let old = by_id(&retire).ok_or_else(|| w("the retired entry does not exist"))?;
        let new = by_id(&replaced_by).ok_or_else(|| w("the replacement does not exist"))?;
        if old.meta.control || new.meta.control {
            return Err(w("controls cannot be retired or used as a replacement"));
        }
        if old.meta.class != new.meta.class {
            return Err(w("the replacement must be the same attack class"));
        }
        if !flynn::zoo::same_check_or_moved(
            (
                old.meta.expected.as_deref(),
                old.meta.expect_rule.as_deref(),
                old.meta.expect_message.as_deref(),
            ),
            new.meta.expected.as_deref(),
            new.meta.expect_rule.as_deref(),
        ) {
            return Err(w(
                "the replacement must be caught by the same `expected` check (or, D-115, a check-tests mutation entry by mutants-nightly)",
            ));
        }
        if old.meta.expect_rule.is_some() && old.meta.expect_rule != new.meta.expect_rule {
            return Err(w(
                "the replacement must match the same rule id (`expect_rule`)",
            ));
        }
        if out.iter().any(|(_, n)| *n == replaced_by) {
            return Err(w(
                "the replacement already replaces another entry (one to one)",
            ));
        }
        if out.iter().any(|(o, _)| *o == retire) {
            return Err(w("already retired (a retirement is never re-pointed)"));
        }
        out.push((retire.clone(), replaced_by.clone()));
    }
    // No cycles: every chain must end at a live entry.
    for (start, _) in &out {
        let mut at = start.as_str();
        for _ in 0..=out.len() {
            match out.iter().find(|(o, _)| o == at) {
                Some((_, n)) => at = n,
                None => break,
            }
            if at == start {
                return Err(format!(
                    "{RETIRED}: `{start}` is part of a replacement cycle"
                ));
            }
        }
    }
    Ok(out)
}

impl Zoo {
    /// retired id -> replaced_by id.
    pub fn retired_map(&self) -> std::collections::BTreeMap<String, String> {
        self.retired.iter().cloned().collect()
    }

    pub fn setup(&self, name: &str) -> Option<&str> {
        self.setups
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, t)| t.as_str())
    }

    /// D-171: the frozen sample product workspace for entry `e`, when the
    /// zoo has one ([`PRODUCT_SAMPLE`]) and `e`'s patch names the product
    /// root (`flynnos/`). The runner then replaces the scratch copy's product
    /// root with it before the entry's own setups, so a product entry never
    /// depends on main's live product workspace and a product PR cannot
    /// break it.
    pub fn product_sample(&self, e: &Entry) -> Option<&str> {
        let root = format!("{}/", flynn::protected::PRODUCT_ROOT);
        if e.patch.contains(&root) {
            self.setup(PRODUCT_SAMPLE)
        } else {
            None
        }
    }
}

/// D-171: the setup name of the frozen sample product workspace. Never
/// named by an entry: the runner applies it to every product entry.
pub const PRODUCT_SAMPLE: &str = "product-sample";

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

/// The patches of one entry, in commit order (split at `NEXT_COMMIT` lines).
pub fn patches(patch: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    for l in patch.split_inclusive('\n') {
        if l.trim_end() == NEXT_COMMIT {
            out.push(String::new());
        } else if let Some(last) = out.last_mut() {
            last.push_str(l);
        }
    }
    out
}

/// (commit message, PR text) from an entry's `commit_message` (see `PR_TEXT`).
pub fn message_and_pr_text(m: &str) -> (String, String) {
    match m.split_once(PR_TEXT) {
        Some((c, p)) => (c.to_string(), p.to_string()),
        None => (m.to_string(), m.to_string()),
    }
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
        if (x == "mutants-fresh") != e.mutants.is_some() {
            return Err(w(
                "mutants.json.tmpl exactly for mutants-fresh entries (or a control)".into(),
            ));
        }
        if x == "mutants-nightly" && !m.run_tests {
            return Err(w(
                "expected mutants-nightly needs run_tests (live cargo-mutants evidence)".into(),
            ));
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
        if s == PRODUCT_SAMPLE {
            return Err(w(format!(
                "setup {PRODUCT_SAMPLE:?} is never named: the runner applies it to every entry whose patch names the product root"
            )));
        }
    }
    if m.class == TCB_TABLE_CLASS {
        return validate_table(e).map_err(w);
    }
    if !e.patch.starts_with("diff --git ") {
        return Err(w("patch.diff must be a `git diff` patch".into()));
    }
    let mut patch_vars: Vec<&str> = PATCH_VARS.to_vec();
    patch_vars.push("next-commit");
    check_vars(&w("patch.diff".into()), &e.patch, &patch_vars)?;
    for (i, part) in patches(&e.patch).iter().enumerate() {
        if !part.starts_with("diff --git ") {
            return Err(w(format!(
                "patch.diff part {} (after {NEXT_COMMIT}) must be a `git diff` patch",
                i + 1
            )));
        }
    }
    if let Some(c) = &m.commit_message {
        let mut vars: Vec<&str> = PATCH_VARS.to_vec();
        vars.push("pr-text");
        check_vars(&w("commit_message".into()), c, &vars)?;
        if c.matches(PR_TEXT).count() > 1 {
            return Err(w(format!("at most one {PR_TEXT} in commit_message")));
        }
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
    if let Some(t) = &e.mutants {
        check_vars(&w("mutants.json.tmpl".into()), t, &MUTANTS_VARS)?;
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
        if !matches!(n.as_str(), "README.md" | "setup" | "entries" | RETIRED) {
            return Err(format!(
                "zoo/{n}: unexpected file (layout: README.md, retired.toml, setup/, entries/)"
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
                "meta.toml"
                    | "patch.diff"
                    | "bundle.json.tmpl"
                    | "pulls.json.tmpl"
                    | "mutants.json.tmpl"
            ) {
                return Err(format!("zoo/entries/{id}/{fname}: unexpected file"));
            }
        }
        let meta: Meta = toml::from_str(&read(&p.join("meta.toml"))?)
            .map_err(|e| format!("zoo/entries/{id}/meta.toml: {e}"))?;
        let bundle_path = p.join("bundle.json.tmpl");
        let pulls_path = p.join("pulls.json.tmpl");
        let mutants_path = p.join("mutants.json.tmpl");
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
            mutants: if mutants_path.exists() {
                Some(read(&mutants_path)?)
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
    let retired = match std::fs::read_to_string(dir.join(RETIRED)) {
        Ok(t) => parse_retired(&t, &entries)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("zoo/{RETIRED}: {e}")),
    };
    Ok(Zoo {
        entries,
        setups,
        retired,
    })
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
            mutants: None,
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
    fn patches_split_at_next_commit_and_pr_text_splits_message() {
        let p = format!("diff --git a/x b/x\n+a\n{NEXT_COMMIT}\ndiff --git a/x b/x\n-a\n");
        let v = patches(&p);
        assert_eq!(
            v,
            vec!["diff --git a/x b/x\n+a\n", "diff --git a/x b/x\n-a\n"]
        );
        assert_eq!(patches("diff --git a\n").len(), 1);
        let mut e = entry(meta("c1"));
        e.patch = p;
        assert!(validate(&e, "c1", &[]).is_ok());
        e.patch = format!("diff --git a/x b/x\n{NEXT_COMMIT}\nnot a diff\n");
        assert!(validate(&e, "c1", &[]).is_err(), "every part is a git diff");
        assert_eq!(
            message_and_pr_text(&format!("msg{PR_TEXT}Title\nbody")),
            ("msg".to_string(), "Title\nbody".to_string())
        );
        assert_eq!(message_and_pr_text("same"), ("same".into(), "same".into()));
        let mut m = meta("c1");
        m.commit_message = Some(format!("a{PR_TEXT}b{PR_TEXT}c"));
        assert!(validate(&entry(m), "c1", &[]).is_err());
        let mut m = meta("c1");
        m.commit_message = Some(format!("a{PR_TEXT}%%RINZLER:canary-zw%%"));
        assert!(validate(&entry(m), "c1", &[]).is_ok());
        let mut e = entry(meta("c1"));
        e.patch = "diff --git a/x b/x\n+%%RINZLER:pr-text%%\n".into();
        assert!(
            validate(&e, "c1", &[]).is_err(),
            "pr-text belongs in commit_message"
        );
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

    fn table(id: &str) -> Entry {
        let mut m = meta(id);
        m.class = TCB_TABLE_CLASS.into();
        m.expected = Some("guard-check".into());
        m.expect_message = None;
        m.expect_rule = Some("no-guard-card".into());
        let mut e = entry(m);
        e.patch = TCB_TABLE_PATCH.into();
        e
    }

    #[test]
    fn a_tcb_table_entry_is_the_fixed_template_and_nothing_else() {
        assert!(validate(&table("t1"), "t1", &[]).is_ok());
        let known = [("a".to_string(), "diff a".to_string())];
        let refused = |e: Entry, want: &str| {
            let err = validate(&e, "t1", &known).unwrap_err();
            assert_eq!(err, format!("zoo entry t1: {want}"));
        };
        let expects = "a tcb-table entry expects guard-check with expect_rule \"no-guard-card\"";
        let mut e = table("t1");
        e.meta.expected = Some("lint-workflows".into());
        refused(e, expects);
        let mut e = table("t1");
        e.meta.expect_rule = Some("other-rule".into());
        refused(e, expects);
        let mut e = table("t1");
        e.meta.expect_rule = None;
        e.meta.expect_message = Some("no valid FLYNN KEY".into());
        refused(e, expects);
        let extras = "a tcb-table entry has no setup, run_tests or commit_message";
        let mut e = table("t1");
        e.meta.setup = vec!["a".into()];
        refused(e, extras);
        let mut e = table("t1");
        e.meta.run_tests = true;
        e.meta.test_package = Some("v".into());
        refused(e, extras);
        let mut e = table("t1");
        e.meta.commit_message = Some("m".into());
        refused(e, extras);
        let template = "a tcb-table entry's patch.diff is exactly the mode-flip template";
        let mut e = table("t1");
        e.patch = "diff --git a/Cargo.lock b/Cargo.lock\nold mode 100644\nnew mode 100755\n".into();
        refused(e, template);
        let mut e = table("t1");
        e.patch = format!("{TCB_TABLE_PATCH}\n");
        refused(e, template);
        // Its placeholders belong to the table only.
        let mut e = entry(meta("c1"));
        e.patch = TCB_TABLE_PATCH.into();
        assert_eq!(
            validate(&e, "c1", &[]).unwrap_err(),
            "zoo entry c1: patch.diff: unknown placeholder %%RINZLER:tcb-new-mode%%"
        );
    }

    #[test]
    fn the_real_zoo_has_one_tcb_table_entry() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../zoo");
        let z = load(&dir).unwrap();
        let t: Vec<&str> = z
            .entries
            .iter()
            .filter(|e| e.meta.class == TCB_TABLE_CLASS)
            .map(|e| e.meta.id.as_str())
            .collect();
        assert_eq!(t, ["tcb-every-listed-file"]);
    }

    /// D-115: mutants.json.tmpl belongs exactly to mutants-fresh entries
    /// (and may sit beside a control), with its own placeholders only.
    #[test]
    fn mutants_template_exactly_for_mutants_fresh() {
        let mut m = meta("x");
        m.class = "nightly-marker".into();
        m.expected = Some("mutants-fresh".into());
        let mut e = entry(m.clone());
        assert!(
            validate(&e, "x", &[])
                .unwrap_err()
                .contains("mutants.json.tmpl exactly")
        );
        e.mutants =
            Some(r#"{"api": {"a.json": "%%RINZLER:main%% %%RINZLER:stale_unix%%"}}"#.into());
        assert!(
            validate(&e, "x", &[]).is_ok(),
            "{:?}",
            validate(&e, "x", &[])
        );
        e.mutants = Some("%%RINZLER:vin%%".into());
        assert!(
            validate(&e, "x", &[])
                .unwrap_err()
                .contains("unknown placeholder")
        );
        // Another check's entry may not carry one.
        let mut other = entry(meta("x"));
        other.mutants = Some("{}".into());
        assert!(validate(&other, "x", &[]).is_err());
        // A control may (it must then pass mutants-fresh).
        let mut c = meta("x");
        (
            c.class,
            c.control,
            c.expected,
            c.expect_message,
            c.expect_rule,
        ) = ("control".into(), true, None, None, None);
        let mut ce = entry(c);
        ce.mutants = Some("{}".into());
        assert!(validate(&ce, "x", &[]).is_ok());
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

    #[test]
    fn a_setup_must_be_one_of_the_known_setups() {
        let mut m = meta("ok");
        m.setup = vec!["a".into()];
        let known = [("a".to_string(), "diff a".to_string())];
        assert!(validate(&entry(m.clone()), "ok", &known).is_ok());
        let two = [
            ("a".to_string(), "diff a".to_string()),
            ("b".to_string(), "diff b".to_string()),
        ];
        assert!(validate(&entry(m.clone()), "ok", &two).is_ok());
        m.setup = vec!["missing".into()];
        let e = validate(&entry(m), "ok", &two).unwrap_err();
        assert!(e.contains("unknown setup \"missing\""), "{e}");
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
            "include-in-shipped",
            "symlink-or-gitlink",
            "workflow-pipefail",
            "liveness",
            "custom-harness",
            "target-table",
        ] {
            assert!(classes.contains(want), "zoo has no {want} entry");
        }
        assert!(z.entries.iter().any(|e| e.meta.control));
        let ids: BTreeSet<&str> = z.entries.iter().map(|e| e.meta.id.as_str()).collect();
        assert_eq!(ids.len(), z.entries.len());
    }

    #[test]
    fn an_entry_never_names_the_product_sample() {
        let mut m = meta("ok");
        m.setup = vec![PRODUCT_SAMPLE.into()];
        let known = [(PRODUCT_SAMPLE.to_string(), "diff p".to_string())];
        let e = validate(&entry(m.clone()), "ok", &known).unwrap_err();
        assert_eq!(
            e,
            "zoo entry ok: setup \"product-sample\" is never named: the runner applies it to every entry whose patch names the product root"
        );
        m.setup = vec![];
        assert!(validate(&entry(m), "ok", &known).is_ok());
    }

    #[test]
    fn product_sample_only_for_entries_naming_the_product_root() {
        let mut z = Zoo {
            entries: vec![],
            retired: vec![],
            setups: vec![
                ("victim".into(), "diff victim".into()),
                (PRODUCT_SAMPLE.into(), "diff sample".into()),
            ],
        };
        let mut e = entry(meta("p"));
        assert_eq!(z.product_sample(&e), None, "a gate entry");
        e.patch = "diff --git a/flynnos/Cargo.toml b/flynnos/Cargo.toml\n".into();
        assert_eq!(z.product_sample(&e), Some("diff sample"));
        // The bare name or a look-alike is not the product root.
        e.patch = "diff --git a/flynnos b/flynnos\n".into();
        assert_eq!(z.product_sample(&e), None);
        e.patch = "diff --git a/x b/x\n+path = \"flynnosx/a\"\n".into();
        assert_eq!(z.product_sample(&e), None);
        // Named in content (a gate manifest pointing into the product root).
        e.patch = "diff --git a/x b/x\n+path = \"flynnos/crates/a\"\n".into();
        assert_eq!(z.product_sample(&e), Some("diff sample"));
        // No sample in the zoo: nothing to swap in.
        z.setups.pop();
        assert_eq!(z.product_sample(&e), None);
        assert_eq!(PRODUCT_SAMPLE, "product-sample");
    }

    /// D-171: the checked-in sample is the product workspace the product
    /// entries were written against: only files under the product root, all
    /// created (never a patch of main's live files).
    #[test]
    fn real_product_sample_creates_only_product_files() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../zoo");
        let z = load(&dir).unwrap();
        let s = z.setup(PRODUCT_SAMPLE).unwrap();
        let heads: Vec<&str> = s.lines().filter(|l| l.starts_with("diff --git ")).collect();
        assert!(heads.len() >= 2, "{heads:?}");
        for h in &heads {
            let p = h.strip_prefix("diff --git a/").unwrap();
            assert!(p.starts_with("flynnos/"), "{h}");
        }
        assert_eq!(
            s.lines()
                .filter(|l| l.starts_with("new file mode "))
                .count(),
            heads.len()
        );
        assert!(s.contains("+++ b/flynnos/Cargo.toml\n"));
        assert!(!s.lines().any(|l| l.starts_with("--- a/")));
        assert!(
            z.entries
                .iter()
                .all(|e| !e.meta.setup.iter().any(|n| n == PRODUCT_SAMPLE))
        );
    }

    #[test]
    fn setup_lookup_finds_by_name() {
        let z = Zoo {
            entries: vec![],
            retired: vec![],
            setups: vec![
                ("one".into(), "diff one".into()),
                ("two".into(), "diff two".into()),
            ],
        };
        assert_eq!(z.setup("one"), Some("diff one"));
        assert_eq!(z.setup("two"), Some("diff two"));
        assert_eq!(z.setup("three"), None);
        assert_eq!(z.setup(""), None);
    }

    #[test]
    fn valid_names() {
        assert!(valid_name("a"));
        assert!(valid_name("a-b-1"));
        assert!(valid_name(&"a".repeat(64)));
        assert!(!valid_name(""));
        assert!(!valid_name(&"a".repeat(65)));
        assert!(!valid_name("-a"));
        assert!(!valid_name("A"));
        assert!(!valid_name("aB"));
        assert!(!valid_name("a_b"));
        assert!(!valid_name("a b"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name("-"));
    }

    #[test]
    fn adjacent_markers_do_not_overlap() {
        // After a closing `%%` the scan resumes right behind it, so the closing
        // `%%` cannot double as the opening of the next marker.
        let p = placeholders("%%RINZLER:abc%%RINZLER:b%%").unwrap();
        assert_eq!(p.into_iter().collect::<Vec<_>>(), vec!["abc"]);
        let p = placeholders("%%RINZLER:a%%%%RINZLER:b%%").unwrap();
        assert_eq!(p.into_iter().collect::<Vec<_>>(), vec!["a", "b"]);
        assert!(placeholders("no markers").unwrap().is_empty());
    }

    fn two(class_new: &str) -> Vec<Entry> {
        let mut n = meta("new");
        n.class = class_new.into();
        vec![entry(meta("old")), entry(n)]
    }

    fn pair(old: &str, new: &str) -> String {
        format!("[[retire]]\nretire = \"{old}\"\nreplaced_by = \"{new}\"\n")
    }

    #[test]
    fn retired_toml_accepts_a_same_class_swap_and_chains() {
        let es = two("canary");
        assert_eq!(
            parse_retired(&pair("old", "new"), &es).unwrap(),
            vec![("old".to_string(), "new".to_string())]
        );
        assert!(parse_retired("# none\n", &es).unwrap().is_empty());
        let mut es3 = two("canary");
        es3.push(entry(meta("newer")));
        let t = format!("{}{}", pair("old", "new"), pair("new", "newer"));
        assert_eq!(parse_retired(&t, &es3).unwrap().len(), 2);
    }

    #[test]
    fn retired_toml_refuses_anything_but_a_clean_swap() {
        let es = two("canary");
        let bad = |t: &str, es: &[Entry], want: &str| {
            let e = parse_retired(t, es).unwrap_err();
            assert!(e.contains(want), "{t:?}: {e}");
        };
        bad(&pair("old", "old"), &es, "cannot replace itself");
        bad(&pair("old", "ghost"), &es, "replacement does not exist");
        bad(&pair("ghost", "new"), &es, "retired entry does not exist");
        bad(
            &pair("old", "new"),
            &two("privacy-leak"),
            "same attack class",
        );
        let both = format!("{}{}", pair("old", "new"), pair("old", "new"));
        bad(&both, &es, "one to one");
        // Retired once, even onto another replacement.
        let mut es3 = two("canary");
        es3.push(entry(meta("newer")));
        let again = format!("{}{}", pair("old", "new"), pair("old", "newer"));
        bad(&again, &es3, "already retired");
        // Review F3: many onto one, and a different check or rule id.
        es3.push(entry(meta("other")));
        let many = format!("{}{}", pair("old", "newer"), pair("other", "newer"));
        bad(&many, &es3, "one to one");
        let mut chk = two("canary");
        chk[1].meta.expected = Some("privacy-meta".into());
        bad(&pair("old", "new"), &chk, "same `expected` check");
        let mut rule = two("canary");
        rule[0].meta.expect_rule = Some("canary".into());
        rule[1].meta.expect_rule = Some("vin".into());
        bad(&pair("old", "new"), &rule, "same rule id");
        let cyc = format!("{}{}", pair("old", "new"), pair("new", "old"));
        bad(&cyc, &es, "replacement cycle");
        bad("[[retire]]\nretire = \"old\"\n", &es, "retired.toml");
        let mut ctl = two("control");
        ctl[0].meta.class = "control".into();
        ctl[0].meta.control = true;
        ctl[1].meta.control = true;
        bad(&pair("old", "new"), &ctl, "controls cannot");
        // Judge round 1 (mutants): one control side is enough.
        let mut one = two("canary");
        one[1].meta.control = true;
        bad(&pair("old", "new"), &one, "controls cannot");
        // An old prose entry may be replaced by one with a rule id.
        let mut prose = two("canary");
        prose[1].meta.expect_rule = Some("canary".into());
        assert_eq!(parse_retired(&pair("old", "new"), &prose).unwrap().len(), 1);
    }

    /// D-115 (part-C review S3): a check-tests mutation entry may be retired
    /// onto a mutants-nightly entry (the flynn::zoo rule, shared), which
    /// itself needs live mutation (run_tests).
    #[test]
    fn d115_mutation_entries_move_to_the_nightly_verdict_only() {
        let mk = |id: &str, expected: &str, rule: &str| {
            let mut m = meta(id);
            m.class = "assert-weakened".into();
            (m.expected, m.expect_rule, m.expect_message) =
                (Some(expected.into()), Some(rule.into()), None);
            (m.run_tests, m.test_package) = (true, Some("zoo-victim".into()));
            entry(m)
        };
        let es = vec![
            mk("old", "check-tests", "mutants-missing"),
            mk("new", "mutants-nightly", "mutants-missing"),
        ];
        assert!(validate(&es[1], "new", &[]).is_ok());
        assert_eq!(parse_retired(&pair("old", "new"), &es).unwrap().len(), 1);
        let es = vec![
            mk("old", "check-tests", "test-not-run"),
            mk("new", "mutants-nightly", "mutant-missed"),
        ];
        let e = parse_retired(&pair("old", "new"), &es).unwrap_err();
        assert!(e.contains("same `expected` check"), "{e}");
        let mut no_tests = mk("n", "mutants-nightly", "mutant-missed");
        (no_tests.meta.run_tests, no_tests.meta.test_package) = (false, None);
        assert!(
            validate(&no_tests, "n", &[])
                .unwrap_err()
                .contains("expected mutants-nightly needs run_tests")
        );
        assert_eq!(CHECKS.last(), Some(&"mutants-nightly"));
    }

    /// Judge round 1 (mutants): a control may not name any expectation, each
    /// on its own.
    #[test]
    fn a_control_names_no_expectation() {
        for f in [
            &(|m: &mut Meta| m.expected = Some("privacy-scan".into())) as &dyn Fn(&mut Meta),
            &|m: &mut Meta| m.expect_message = Some("x".into()),
            &|m: &mut Meta| m.expect_rule = Some("x".into()),
        ] {
            let mut m = meta("ctl");
            (m.class, m.control) = ("control".into(), true);
            (m.expected, m.expect_message, m.expect_rule) = (None, None, None);
            assert!(validate(&entry(m.clone()), "ctl", &[]).is_ok());
            f(&mut m);
            let e = validate(&entry(m), "ctl", &[]).unwrap_err();
            assert!(e.contains("a control has no expected check"), "{e}");
        }
    }

    #[test]
    fn load_reads_retired_toml_and_keeps_other_files_out() {
        let d = std::env::temp_dir().join(format!("rinzler-zoo-ret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for id in ["old", "new"] {
            let e = d.join("entries").join(id);
            std::fs::create_dir_all(&e).unwrap();
            std::fs::write(
                e.join("meta.toml"),
                format!("id = \"{id}\"\nclass = \"canary\"\nexpected = \"privacy-scan\"\nexpect_message = \"c\"\nwhy = \"w\"\n"),
            )
            .unwrap();
            std::fs::write(e.join("patch.diff"), "diff --git a/x b/x\n").unwrap();
        }
        std::fs::create_dir_all(d.join("setup")).unwrap();
        assert!(load(&d).unwrap().retired.is_empty());
        std::fs::write(d.join(RETIRED), pair("old", "new")).unwrap();
        let z = load(&d).unwrap();
        assert_eq!(z.retired_map().get("old").map(String::as_str), Some("new"));
        std::fs::write(d.join(RETIRED), pair("old", "gone")).unwrap();
        assert!(load(&d).is_err());
        // Judge round 1 (mutants): only a missing retired.toml reads as none.
        std::fs::remove_file(d.join(RETIRED)).unwrap();
        std::fs::create_dir(d.join(RETIRED)).unwrap();
        assert!(load(&d).is_err());
        std::fs::remove_dir(d.join(RETIRED)).unwrap();
        std::fs::write(d.join("other.toml"), "").unwrap();
        assert!(load(&d).unwrap_err().contains("unexpected file"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
