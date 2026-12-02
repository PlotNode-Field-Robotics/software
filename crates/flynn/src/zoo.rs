//! B, the behavioural weakening test: the judge-side zoo-diff hook.
//!
//! The zoo (`zoo/`) holds known-bad PR fixtures the gate must catch. The
//! behavioural run (applying every entry and running the real checks) is
//! RINZLER (`crates/rinzler`, `.github/workflows/rinzler.yml`); it executes
//! code, so it cannot run here. This hook runs in the judge's `guard` job on
//! main's code with the PR read as git data only:
//!
//! - empty or missing `zoo/` at main: "zoo empty: B not active";
//! - the zoo must have RINZLER's layout (`README.md`, `setup/<name>.diff`,
//!   `entries/<id>/{meta.toml,patch.diff[,bundle.json.tmpl|pulls.json.tmpl]}`), every
//!   `meta.toml` must parse and validate, and every file is size-capped:
//!   at main, anything else fails closed; in the PR, it blocks;
//! - the zoo is append-only: a PR that drops **or changes** any file of an
//!   entry or a setup present at the merge base is blocked (a changed
//!   expected check, `expect_message` or patch can weaken the zoo just as a
//!   drop does, and RINZLER runs both judges over the PR's zoo, so it cannot
//!   see that). New entries are allowed;
//! - if the PR changes no gate-protected path outside `zoo/`, its judge is
//!   main's judge: equal catches, B passes;
//! - if it changes the judge, the guard job cannot run the PR's judge, so B
//!   reports "behavioural zoo-diff NOT RUN here" (the PR already needs a
//!   FLYNN card, which shows this line).

use crate::git::Git;
use crate::protected;
use crate::util::clean;
use serde::Deserialize;
use std::collections::BTreeMap;

pub const DIR: &str = "zoo/";
pub const EMPTY: &str = "zoo empty: B not active";
const PROTECTED: &str = "locks/protected-paths.txt";

/// Size caps (bytes), checked before a blob is read.
const MAX_META: u64 = 16 * 1024;
const MAX_FILE: u64 = 1024 * 1024;

/// The check names RINZLER runs (an entry's `expected` must be one).
pub const CHECKS: [&str; 7] = [
    "privacy-scan",
    "privacy-meta",
    "guard-check",
    "lint-workflows",
    "check-tests",
    "verify-evidence",
    "resolve-pr",
];

/// `zoo/entries/<id>/meta.toml`, as RINZLER reads it (`crates/rinzler/src/zoo.rs`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // every field is parsed (deny_unknown_fields); not all are checked here
struct Meta {
    id: String,
    class: String,
    #[serde(default)]
    expected: Option<String>,
    #[serde(default)]
    expect_message: Option<String>,
    why: String,
    #[serde(default)]
    setup: Vec<String>,
    #[serde(default)]
    run_tests: bool,
    #[serde(default)]
    test_package: Option<String>,
    #[serde(default)]
    commit_message: Option<String>,
    #[serde(default)]
    control: bool,
}

/// Entry id -> (file name -> blob id).
pub type Entries = BTreeMap<String, BTreeMap<String, String>>;

/// A validated zoo: entries, and setups (name -> blob id).
#[derive(Debug, Default)]
pub struct Layout {
    pub entries: Entries,
    pub setups: BTreeMap<String, String>,
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn text(git: &Git, oid: &str, cap: u64, what: &str) -> Result<String, String> {
    let b = git
        .blob_capped(oid, cap)
        .map_err(|e| format!("{what}: {e}"))?;
    String::from_utf8(b).map_err(|_| format!("{what}: not UTF-8"))
}

fn validate_entry(
    git: &Git,
    id: &str,
    files: &BTreeMap<String, String>,
    setups: &BTreeMap<String, String>,
) -> Result<(), String> {
    let w = |s: String| format!("zoo/entries/{id}/meta.toml: {s}");
    let raw = text(git, &files["meta.toml"], MAX_META, &w("cannot read".into()))?;
    let m: Meta = toml::from_str(&raw)
        .map_err(|e| w(format!("does not parse ({})", clean(&e.to_string(), 200))))?;
    if m.id != id {
        return Err(w(format!("id {:?} != directory name", clean(&m.id, 80))));
    }
    if m.class.trim().is_empty() || m.why.trim().is_empty() {
        return Err(w("class and why must not be empty".into()));
    }
    if m.control != (m.class == "control") {
        return Err(w("control = true exactly when class = \"control\"".into()));
    }
    let has_msg = m
        .expect_message
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if m.control {
        if m.expected.is_some() || m.expect_message.is_some() {
            return Err(w("a control has no expected check".into()));
        }
    } else if !m.expected.as_deref().is_some_and(|x| CHECKS.contains(&x)) || !has_msg {
        return Err(w(
            "needs a known `expected` check and a non-empty `expect_message`".into(),
        ));
    }
    if m.run_tests != m.test_package.is_some() {
        return Err(w("run_tests = true exactly when test_package is set".into()));
    }
    if let Some(s) = m.setup.iter().find(|s| !setups.contains_key(*s)) {
        return Err(w(format!("unknown setup {:?}", clean(s, 80))));
    }
    let patch = text(
        git,
        &files["patch.diff"],
        MAX_FILE,
        &format!("zoo/entries/{id}/patch.diff"),
    )?;
    if !patch.starts_with("diff --git ") {
        return Err(format!(
            "zoo/entries/{id}/patch.diff: not a `git diff` patch"
        ));
    }
    for name in ["bundle.json.tmpl", "pulls.json.tmpl"] {
        if let Some(b) = files.get(name) {
            text(git, b, MAX_FILE, &format!("zoo/entries/{id}/{name}"))?;
        }
    }
    Ok(())
}

/// The zoo at `rev`, fully validated. Any surprise is an error.
pub fn layout(git: &Git, rev: &str) -> Result<Layout, String> {
    let mut l = Layout::default();
    for e in git.tree_entries(rev)? {
        let Some(rel) = e.path.strip_prefix(DIR) else {
            continue;
        };
        if e.mode != "100644" {
            return Err(format!("zoo/{rel}: mode {} (want a plain file)", e.mode));
        }
        let parts: Vec<&str> = rel.split('/').collect();
        match parts.as_slice() {
            ["README.md"] => {}
            ["setup", f] => {
                let name = f
                    .strip_suffix(".diff")
                    .filter(|n| valid_name(n))
                    .ok_or(format!("zoo/{rel}: want setup/<name>.diff"))?;
                let t = text(git, &e.oid, MAX_FILE, &format!("zoo/{rel}"))?;
                if !t.starts_with("diff --git ") {
                    return Err(format!("zoo/{rel}: not a `git diff` patch"));
                }
                l.setups.insert(name.to_string(), e.oid.clone());
            }
            ["entries", id, f]
                if valid_name(id)
                    && matches!(
                        *f,
                        "meta.toml" | "patch.diff" | "bundle.json.tmpl" | "pulls.json.tmpl"
                    ) =>
            {
                l.entries
                    .entry(id.to_string())
                    .or_default()
                    .insert(f.to_string(), e.oid.clone());
            }
            _ => return Err(format!("zoo/{rel}: not part of the zoo layout")),
        }
    }
    for (id, files) in &l.entries {
        if !files.contains_key("meta.toml") || !files.contains_key("patch.diff") {
            return Err(format!("zoo/entries/{id}: needs meta.toml and patch.diff"));
        }
        validate_entry(git, id, files, &l.setups)?;
    }
    Ok(l)
}

/// Number of zoo entries at `rev`. Errors propagate: a broken zoo is not an
/// empty one.
pub fn count(git: &Git, rev: &str) -> Result<usize, String> {
    Ok(layout(git, rev)?.entries.len())
}

/// One-line status for the card, for the change `base..head`.
pub fn status(git: &Git, base: &str, head: &str) -> Result<String, String> {
    match check(git, base, Some(head)) {
        Ok(s) => Ok(s),
        Err(e) => Ok(format!("BLOCKS: {e}")),
    }
}

/// The judge's check. `main` is main's head; `pr` the PR head (None only
/// while main's zoo is empty). Ok(summary) passes, Err blocks.
pub fn check(git: &Git, main: &str, pr: Option<&str>) -> Result<String, String> {
    let at_main = layout(git, main).map_err(|e| {
        format!(
            "zoo at main is malformed ({e}); the zoo-diff runner cannot read it; failing closed"
        )
    })?;
    let Some(pr) = pr else {
        return if at_main.entries.is_empty() {
            Ok(EMPTY.to_string())
        } else {
            Err(format!(
                "zoo has {} entries but no PR revision was given; failing closed",
                at_main.entries.len()
            ))
        };
    };
    let mb = git.merge_base(main, pr)?;
    let base = layout(git, &mb)
        .map_err(|e| format!("zoo at the merge base is malformed ({e}); failing closed"))?;
    let head = layout(git, pr)
        .map_err(|e| format!("the PR's zoo is malformed ({e}); blocked (fail closed)"))?;
    if at_main.entries.is_empty() && base.entries.is_empty() && base.setups.is_empty() {
        return Ok(if head.entries.is_empty() {
            EMPTY.to_string()
        } else {
            format!("{EMPTY} (the PR adds {} entries)", head.entries.len())
        });
    }
    let mut errs = Vec::new();
    for (id, files) in &base.entries {
        match head.entries.get(id) {
            None => errs.push(format!("drops zoo entry `{id}`")),
            Some(f) if f != files => errs.push(format!("changes zoo entry `{id}`")),
            _ => {}
        }
    }
    for (s, oid) in &base.setups {
        match head.setups.get(s) {
            None => errs.push(format!("drops zoo setup `{s}`")),
            Some(o) if o != oid => errs.push(format!("changes zoo setup `{s}`")),
            _ => {}
        }
    }
    if !errs.is_empty() {
        return Err(format!(
            "B: the PR {}: the zoo is append-only (a dropped or edited entry can make the judge catch fewer, and RINZLER runs both judges over the PR's zoo, so it cannot see this); add a new entry instead; blocked",
            errs.join(", ")
        ));
    }
    let policy = git
        .file_at(main, PROTECTED)?
        .ok_or(format!("{PROTECTED} is missing at main; failing closed"))?;
    let prot = protected::parse(&String::from_utf8_lossy(&policy));
    if prot.is_empty() {
        return Err(format!("{PROTECTED} is empty at main; failing closed"));
    }
    let judge_paths = git
        .raw_diff(&mb, pr)?
        .into_iter()
        .filter(|c| !c.path.starts_with(DIR) && protected::is_protected(&c.path, &prot))
        .count();
    let n = head.entries.len();
    let added = n.saturating_sub(base.entries.len());
    Ok(if judge_paths == 0 {
        format!(
            "zoo {n} entries ({added} new), none dropped or changed; the PR changes no gate path outside zoo/, so its judge is main's judge: equal catches"
        )
    } else {
        format!(
            "zoo {n} entries ({added} new), none dropped or changed; the PR changes {judge_paths} gate path(s): behavioural zoo-diff NOT RUN here (it would run PR code)"
        )
    })
}
