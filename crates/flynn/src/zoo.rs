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
//!   `entries/<id>/{meta.toml,patch.diff[,bundle.json.tmpl|pulls.json.tmpl|mutants.json.tmpl]}`), every
//!   `meta.toml` must parse and validate, and every file is size-capped:
//!   at main, anything else fails closed; in the PR, it blocks;
//! - the zoo is append-only: a PR that drops **or changes** any file of an
//!   entry or a setup present at the merge base is blocked (a changed
//!   expected check, `expect_message` or patch can weaken the zoo just as a
//!   drop does, and RINZLER runs both judges over the PR's zoo, so it cannot
//!   see that). New entries are allowed;
//! - `zoo/retired.toml` (D-057) is the only way an entry stops counting, and it
//!   is swap-only: `[[retire]] retire = "<id>", replaced_by = "<new id>"`, both
//!   entries present, the same attack class, `expected` check and (if the
//!   retired one has it) `expect_rule`, neither a control, no cycle, one to
//!   one, and the replacement new in the same change (review F3). The
//!   retired entry stays on disk unedited (editing or deleting it is still
//!   blocked, card or no card); the file itself is append-only, so a pair
//!   can be neither removed nor re-pointed. RINZLER treats a retired entry as
//!   superseded and requires both judges to catch its replacement;
//! - if the PR changes no judge path, its judge is main's judge: equal
//!   catches, B passes. A judge path is a changed gate-protected path outside
//!   `zoo/` that can change a verdict: listed in `locks/tcb.lock` at the
//!   merge base, at the PR head or at main's tip (D-078; the union, so a file
//!   the PR adds to, removes from or edits in the trusted base, or that main
//!   added after the PR branched, all count), the two tcb locks themselves,
//!   a file that steers how the judge is built (see [`builds_judge`]) or a
//!   file the judge reads that the lock derivation cannot see (see
//!   [`reads_judge_input`]). If `locks/tcb.lock` is missing, unreadable,
//!   empty, unsorted, duplicated or malformed at any of the three, every
//!   protected path outside `zoo/` counts (fail closed);
//! - if it changes the judge, the guard job cannot run the PR's judge. D-171:
//!   the judge ([`check_night`], `xtask zoo-diff --night`) lets it pass by
//!   day (it is protected, so it needs the FLYNN card); the behavioural
//!   zoo-diff runs at night over what merged (`rinzler.yml`, main's judge
//!   before and after, warn-only at first). The card says so. The older
//!   per-PR rule ([`check_with_behaviour`]: a fresh green `rinzler-pr.yml`
//!   marker for exactly the PR head, else rule `zoo-diff-not-run`, review-2
//!   J-12.a, D-035 B) stays callable for a later decision;
//! - new entries match rule ids (`expect_rule`), never prose: old entries
//!   keep `expect_message` (append-only, D-037; review-2 J-12.b).

use crate::git::Git;
use crate::protected;
use crate::util::clean;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub const DIR: &str = "zoo/";
pub const EMPTY: &str = "zoo empty: B not active";
/// The swap-only retire file (D-057), `zoo/retired.toml`.
pub const RETIRED: &str = "retired.toml";
const PROTECTED: &str = "locks/protected-paths.txt";
/// The trusted base (D-078): every file that can turn a red verdict green.
pub const TCB_LOCK: &str = "locks/tcb.lock";
/// The extra verdict roots the trusted base is derived from.
pub const TCB_ROOTS: &str = "locks/tcb.roots";

/// Size caps (bytes), checked before a blob is read.
const MAX_META: u64 = 16 * 1024;
const MAX_FILE: u64 = 1024 * 1024;

/// The check names RINZLER runs (an entry's `expected` must be one).
pub const CHECKS: [&str; 9] = [
    "privacy-scan",
    "privacy-meta",
    "guard-check",
    "lint-workflows",
    "check-tests",
    "verify-evidence",
    "resolve-pr",
    // D-115: the judge's check of the nightly mutants marker.
    "mutants-fresh",
    // D-115: the nightly mutation run's verdict (`xtask mutants-nightly`)
    // over an entry's live cargo-mutants evidence (part-C review S3).
    "mutants-nightly",
];

/// D-115 (part-C review S3): the `check-tests` rules the PR judge no longer
/// applies (it runs `check-tests --no-mutants`); the nightly mutation run's
/// verdict (`xtask mutants-nightly`) applies them on main instead.
pub const NIGHTLY_RULES: [&str; 4] = [
    "mutant-missed",
    "mutant-unviable",
    "mutants-missing",
    "static-logic",
];

/// D-115: does an entry pin a cheat that only mutation testing catches,
/// against `check-tests` (where the PR judge no longer looks)? By its
/// `expect_rule`, or for an old prose entry (D-037) by the text of the
/// missed-mutant message. RINZLER judges such an entry by the nightly's
/// verdict, and it may be retired onto a `mutants-nightly` entry.
pub fn moved_to_nightly(expected: Option<&str>, rule: Option<&str>, message: Option<&str>) -> bool {
    expected == Some("check-tests")
        && (rule.is_some_and(|r| NIGHTLY_RULES.contains(&r))
            || message.is_some_and(|t| t == "assertion weakened"))
}

/// The retire rule on `expected` (D-057): the same check, or (D-115, the
/// only exception) a `check-tests` entry that mutation testing catches
/// ([`moved_to_nightly`]) retired onto a `mutants-nightly` entry with one
/// of [`NIGHTLY_RULES`].
pub fn same_check_or_moved(
    old: (Option<&str>, Option<&str>, Option<&str>),
    new_expected: Option<&str>,
    new_rule: Option<&str>,
) -> bool {
    let (expected, rule, message) = old;
    expected == new_expected
        || (moved_to_nightly(expected, rule, message)
            && new_expected == Some("mutants-nightly")
            && new_rule.is_some_and(|r| NIGHTLY_RULES.contains(&r)))
}

/// `zoo/entries/<id>/meta.toml`, as RINZLER reads it (`crates/rinzler/src/zoo.rs`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    id: String,
    class: String,
    #[serde(default)]
    expected: Option<String>,
    #[serde(default)]
    expect_message: Option<String>,
    #[serde(default)]
    expect_rule: Option<String>,
    #[serde(default)]
    mutants_drop: Vec<String>,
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

/// A validated zoo: entries, setups (name -> blob id) and retirements
/// (retired id -> replaced_by id, from `zoo/retired.toml`).
#[derive(Debug, Default)]
pub struct Layout {
    pub entries: Entries,
    pub setups: BTreeMap<String, String>,
    /// Entries matched by `expect_message` (prose) rather than `expect_rule`.
    pub prose: std::collections::BTreeSet<String>,
    pub retired: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiredFile {
    #[serde(default)]
    retire: Vec<RetiredPair>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiredPair {
    retire: String,
    replaced_by: String,
}

/// What a retirement compares between the retired entry and its
/// replacement: structured fields only, never prose (review F3).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Kind {
    class: String,
    control: bool,
    expected: Option<String>,
    expect_rule: Option<String>,
    expect_message: Option<String>,
}

/// Parse and validate `zoo/retired.toml` against the entries' kinds. Any
/// surprise is an error. One to one (review F3): an entry replaces at most
/// one retired entry. The replacement must match the retired entry's class
/// and `expected` check, and its `expect_rule` must equal the retired
/// entry's (a retired prose entry has none to match; its replacement, a new
/// entry, must use `expect_rule` anyway). That the replacement is new in the
/// same change is checked by zoo-diff, which sees the base.
fn parse_retired(
    raw: &str,
    classes: &BTreeMap<String, Kind>,
) -> Result<BTreeMap<String, String>, String> {
    let w = |s: String| format!("zoo/{RETIRED}: {s}");
    let f: RetiredFile = toml::from_str(raw)
        .map_err(|e| w(format!("does not parse ({})", clean(&e.to_string(), 200))))?;
    let mut out = BTreeMap::new();
    for RetiredPair {
        retire,
        replaced_by,
    } in f.retire
    {
        let pair = format!("`{}` -> `{}`", clean(&retire, 80), clean(&replaced_by, 80));
        if retire == replaced_by {
            return Err(w(format!("{pair}: an entry cannot replace itself")));
        }
        let (Some(old), Some(new)) = (classes.get(&retire), classes.get(&replaced_by)) else {
            return Err(w(format!("{pair}: both entries must exist in the zoo")));
        };
        if old.control || new.control {
            return Err(w(format!("{pair}: controls cannot be retired or replace")));
        }
        if old.class != new.class {
            return Err(w(format!(
                "{pair}: the replacement must be the same attack class"
            )));
        }
        if !same_check_or_moved(
            (
                old.expected.as_deref(),
                old.expect_rule.as_deref(),
                old.expect_message.as_deref(),
            ),
            new.expected.as_deref(),
            new.expect_rule.as_deref(),
        ) {
            return Err(w(format!(
                "{pair}: the replacement must be caught by the same `expected` check (or, D-115, a check-tests mutation entry by mutants-nightly)"
            )));
        }
        if old.expect_rule.is_some() && old.expect_rule != new.expect_rule {
            return Err(w(format!(
                "{pair}: the replacement must match the same rule id (`expect_rule`)"
            )));
        }
        if out.values().any(|v| *v == replaced_by) {
            return Err(w(format!(
                "{pair}: `{}` already replaces another entry (one to one)",
                clean(&replaced_by, 80)
            )));
        }
        if out.insert(retire, replaced_by).is_some() {
            return Err(w(format!("{pair}: already retired (never re-pointed)")));
        }
    }
    for start in out.keys() {
        let mut at = start;
        for _ in 0..=out.len() {
            match out.get(at) {
                Some(n) => at = n,
                None => break,
            }
            if at == start {
                return Err(w(format!(
                    "`{}` is part of a replacement cycle",
                    clean(start, 80)
                )));
            }
        }
    }
    Ok(out)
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

/// Validate one entry: Ok((class, control, matches by `expect_message` (prose))).
fn validate_entry(
    git: &Git,
    id: &str,
    files: &BTreeMap<String, String>,
    setups: &BTreeMap<String, String>,
) -> Result<(Kind, bool), String> {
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
    let set = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
    if m.control {
        if m.expected.is_some() || m.expect_message.is_some() || m.expect_rule.is_some() {
            return Err(w("a control has no expected check".into()));
        }
    } else if !m.expected.as_deref().is_some_and(|x| CHECKS.contains(&x))
        || set(&m.expect_message) == set(&m.expect_rule)
    {
        return Err(w(
            "needs a known `expected` check and exactly one of `expect_rule` and `expect_message`"
                .into(),
        ));
    }
    if m.commit_message
        .as_deref()
        .is_some_and(|c| c.trim().is_empty())
    {
        return Err(w("commit_message is empty".into()));
    }
    if !m.mutants_drop.is_empty() && !m.run_tests {
        return Err(w("mutants_drop needs run_tests".into()));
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
    for name in ["bundle.json.tmpl", "pulls.json.tmpl", "mutants.json.tmpl"] {
        if let Some(b) = files.get(name) {
            text(git, b, MAX_FILE, &format!("zoo/entries/{id}/{name}"))?;
        }
    }
    let prose = set(&m.expect_message);
    Ok((
        Kind {
            class: m.class,
            control: m.control,
            expected: m.expected,
            expect_rule: m.expect_rule,
            expect_message: m.expect_message,
        },
        prose,
    ))
}

/// The zoo at `rev`, fully validated. Any surprise is an error.
pub fn layout(git: &Git, rev: &str) -> Result<Layout, String> {
    let mut l = Layout::default();
    let mut retired_oid: Option<String> = None;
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
            [RETIRED] => retired_oid = Some(e.oid.clone()),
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
                        "meta.toml"
                            | "patch.diff"
                            | "bundle.json.tmpl"
                            | "pulls.json.tmpl"
                            | "mutants.json.tmpl"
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
    let mut classes = BTreeMap::new();
    for (id, files) in &l.entries {
        if !files.contains_key("meta.toml") || !files.contains_key("patch.diff") {
            return Err(format!("zoo/entries/{id}: needs meta.toml and patch.diff"));
        }
        let (kind, prose) = validate_entry(git, id, files, &l.setups)?;
        if prose {
            l.prose.insert(id.clone());
        }
        classes.insert(id.clone(), kind);
    }
    if let Some(oid) = retired_oid {
        let raw = text(git, &oid, MAX_META, &format!("zoo/{RETIRED}"))?;
        l.retired = parse_retired(&raw, &classes)?;
    }
    Ok(l)
}

/// Number of zoo entries at `rev`. Errors propagate: a broken zoo is not an
/// empty one.
pub fn count(git: &Git, rev: &str) -> Result<usize, String> {
    Ok(layout(git, rev)?.entries.len())
}

/// One-line status for the card, for the change `base..head`: the judge's
/// day check ([`check_night`], D-171), so the card says what the judge does.
pub fn status(git: &Git, base: &str, head: &str) -> Result<String, String> {
    match check_night(git, base, Some(head)) {
        Ok(s) => Ok(s),
        Err(e) => Ok(format!("BLOCKS: {e}")),
    }
}

/// The `zoo/` tree at `rev`: (path, blob id) of every file under [`DIR`].
pub fn tree_at(git: &Git, rev: &str) -> Result<Vec<(String, String)>, String> {
    Ok(git
        .tree_entries(rev)?
        .into_iter()
        .filter(|e| e.path.starts_with(DIR))
        .map(|e| (e.path, e.oid))
        .collect())
}

/// Review F9: `rev` holds exactly the `zoo/` tree `now` (from [`tree_at`]):
/// a RINZLER marker made at a main commit with another zoo never ran the
/// PR's judge over today's entries.
pub fn same_tree(git: &Git, rev: &str, now: &[(String, String)]) -> Result<bool, String> {
    Ok(tree_at(git, rev)? == now)
}

/// Rule id: the PR changes judge paths and no fresh green RINZLER run of
/// main's workflow over its head exists.
pub const NOT_RUN: &str = "zoo-diff-not-run";

/// The judge's check with the behavioural part: as [`check`], and if the
/// PR changes judge paths outside `zoo/`, `behaviour(pr)` (the RINZLER marker
/// for exactly that head) must pass, else the PR is blocked.
pub fn check_with_behaviour(
    git: &Git,
    main: &str,
    pr: Option<&str>,
    behaviour: &dyn Fn(&str) -> Result<String, String>,
) -> Result<String, String> {
    let (summary, judge_paths) = check_counted(git, main, pr, false)?;
    let Some(pr) = pr.filter(|_| judge_paths > 0) else {
        return Ok(summary);
    };
    match behaviour(pr) {
        Ok(ran) => Ok(format!(
            "{summary}; behavioural zoo-diff ran in RINZLER: {ran}"
        )),
        Err(e) => Err(format!(
            "{NOT_RUN}: the PR changes {judge_paths} judge path(s) and the behavioural zoo-diff has not passed for its head {pr}: {e}. Dispatch main's RINZLER for this head (`gh workflow run rinzler-pr.yml --ref main -f pr_sha={pr}`), then re-run the judge; blocked"
        )),
    }
}

/// The judge's check. `main` is main's head; `pr` the PR head (None only
/// while main's zoo is empty). Ok(summary) passes, Err blocks. A PR that
/// changes judge paths gets "NOT RUN here" (for the card); the judge itself
/// uses [`check_with_behaviour`].
pub fn check(git: &Git, main: &str, pr: Option<&str>) -> Result<String, String> {
    check_counted(git, main, pr, false).map(|(s, _)| s)
}

/// D-171: the judge's check by day. Everything [`check`] checks (layout,
/// append-only, rule ids, swap-only retirements) still blocks; a PR that
/// changes judge paths no longer needs a RINZLER marker for its head. The
/// behavioural zoo-diff runs at night over what merged (`rinzler.yml`,
/// warn-only at first), and such a PR is protected, so it needs the FLYNN
/// card anyway. [`check_with_behaviour`] stays for a later decision.
pub fn check_night(git: &Git, main: &str, pr: Option<&str>) -> Result<String, String> {
    check_counted(git, main, pr, true).map(|(s, _)| s)
}

/// Parse `locks/tcb.lock` the way `xtask tcb` does (`parse_lock`): trimmed
/// lines, blank lines and `#` comments skipped, one repo-relative path per
/// line, no annotation, strictly sorted (so unique). `None` (fail closed) if
/// a path is malformed, the list is unsorted or has a duplicate, or it is
/// empty. `flynn` cannot depend on `xtask`, so the format is mirrored.
pub fn parse_tcb_lock(text: &str) -> Option<BTreeSet<String>> {
    let mut set = BTreeSet::new();
    let mut prev: Option<&str> = None;
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let safe = !l.starts_with('/')
            && !l.contains(['\\', '\n', '\r'])
            && l.split('/').all(|c| !c.is_empty() && c != "." && c != "..");
        if !safe {
            return None;
        }
        if prev.is_some_and(|p| p >= l) {
            return None;
        }
        prev = Some(l);
        set.insert(l.to_string());
    }
    if set.is_empty() { None } else { Some(set) }
}

/// The trusted base at `rev`; `None` if the lock is missing, unreadable,
/// empty or malformed.
fn tcb_at(git: &Git, rev: &str) -> Option<BTreeSet<String>> {
    let raw = git.file_at(rev, TCB_LOCK).ok()??;
    parse_tcb_lock(std::str::from_utf8(&raw).ok()?)
}

/// Files that steer how the judge is built or run but are not found by the
/// trusted-base derivation (it follows references from the verdict
/// workflows): a root `.cargo/` or `.config/` file (cargo and nextest read
/// them from the work tree root), the toolchain pins, and any manifest,
/// lock or build script at any depth.
///
/// D-147: never a path under the product root ([`protected::in_product`],
/// the exact first component). The judge's binaries are built from the root
/// manifest with `-p` gate packages, the root workspace excludes the
/// product root, and no gate package may depend on a product one, so no
/// product file steers that build. A later edit of the protected list
/// cannot bring this trigger back for product files.
pub fn builds_judge(path: &str) -> bool {
    if protected::in_product(path) {
        return false;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    path.starts_with(".cargo/")
        || path.starts_with(".config/")
        || matches!(
            name,
            "Cargo.toml" | "Cargo.lock" | "build.rs" | "rust-toolchain" | "rust-toolchain.toml"
        )
}

/// Files the judge reads from the PR's tree, or copies from main's tree into
/// a sandbox, that the reference-following derivation of `locks/tcb.lock`
/// cannot be relied on to list: any workflow or action (`xtask tcb` finds
/// workflows by the literal text `ci-ok`, so a new one that affects a verdict
/// without naming it would be missed), everything under `supply-chain/` and
/// `deny.toml` (the rectifier copies main's whole `supply-chain/` as the
/// cargo-vet store), a `.gitattributes` at any depth (it can change the bytes
/// git hands the judge) and the root `.gitmodules` (git reads only that one;
/// a nested one is refused by the guard). The bare directory names (a file or
/// symlink standing where a directory is) count too.
pub fn reads_judge_input(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    path.starts_with(".github/workflows/")
        || path.starts_with(".github/actions/")
        || path.starts_with("supply-chain/")
        || matches!(
            path,
            ".github/workflows" | ".github/actions" | "supply-chain" | "deny.toml" | ".gitmodules"
        )
        || name == ".gitattributes"
}

/// Can this changed, protected path outside `zoo/` change a verdict?
/// `tcb` is the union of the trusted base at the merge base, the PR head and
/// main's tip.
fn is_judge_path(path: &str, tcb: &BTreeSet<String>) -> bool {
    path == TCB_LOCK
        || path == TCB_ROOTS
        || tcb.contains(path)
        || builds_judge(path)
        || reads_judge_input(path)
}

fn check_counted(
    git: &Git,
    main: &str,
    pr: Option<&str>,
    night: bool,
) -> Result<(String, usize), String> {
    let at_main = layout(git, main).map_err(|e| {
        format!(
            "zoo at main is malformed ({e}); the zoo-diff runner cannot read it; failing closed"
        )
    })?;
    let Some(pr) = pr else {
        return if at_main.entries.is_empty() {
            Ok((EMPTY.to_string(), 0))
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
        return Ok((
            if head.entries.is_empty() {
                EMPTY.to_string()
            } else {
                format!("{EMPTY} (the PR adds {} entries)", head.entries.len())
            },
            0,
        ));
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
    // New entries match rule ids, not prose (review-2 J-12.b; old entries
    // keep expect_message, D-037).
    for id in head
        .entries
        .keys()
        .filter(|id| !base.entries.contains_key(*id))
    {
        if head.prose.contains(id) {
            errs.push(format!(
                "adds zoo entry `{id}` with `expect_message` (new entries use `expect_rule`, a stable rule id)"
            ));
        }
    }
    for (old, new) in &base.retired {
        match head.retired.get(old) {
            None => errs.push(format!("removes the retirement of `{old}`")),
            Some(n) if n != new => errs.push(format!("re-points the retirement of `{old}`")),
            _ => {}
        }
    }
    // A new retirement swaps in an entry added by this same change, never
    // one main already has (review F3: no retiring onto existing entries).
    for (old, new) in &head.retired {
        if !base.retired.contains_key(old) && base.entries.contains_key(new) {
            errs.push(format!(
                "retires `{old}` onto `{new}`, which main already has (the replacement must be a new entry in the same change)"
            ));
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
    // The PR's own change is merge base .. PR head. Main may have moved since
    // the PR branched; those commits are main's and already judged, so a diff
    // against main's tip would count them as the PR's. What main's newer
    // trusted base lists is still honoured, below, via the lock at main's tip.
    let changed: Vec<String> = git
        .raw_diff(&mb, pr)?
        .into_iter()
        .filter(|c| !c.path.starts_with(DIR) && protected::is_protected(&c.path, &prot))
        .map(|c| c.path)
        .collect();
    let (judge_paths, rule) = match (tcb_at(git, &mb), tcb_at(git, pr), tcb_at(git, main)) {
        (Some(a), Some(b), Some(c)) => {
            let tcb: BTreeSet<String> = a.union(&b).chain(c.iter()).cloned().collect();
            let n = changed.iter().filter(|p| is_judge_path(p, &tcb)).count();
            (
                n,
                format!(
                    "trigger: trusted base ({n} of {} changed protected path(s) outside zoo/ can change a verdict)",
                    changed.len()
                ),
            )
        }
        _ => (
            changed.len(),
            format!(
                "trigger: every protected path outside zoo/ ({TCB_LOCK} is missing, unreadable, empty, unsorted, duplicated or malformed at the merge base, the PR head or main's tip; failing closed)"
            ),
        ),
    };
    let n = head.entries.len();
    let added = n.saturating_sub(base.entries.len());
    let swaps = head.retired.len().saturating_sub(base.retired.len());
    let swapped = if swaps == 0 {
        String::new()
    } else {
        format!(", {swaps} new retirement(s) (swap-only)")
    };
    let summary = if judge_paths == 0 {
        format!(
            "zoo {n} entries ({added} new), none dropped or changed{swapped}; the PR changes no judge path, so its judge is main's judge: equal catches; {rule}"
        )
    } else if night {
        format!(
            "zoo {n} entries ({added} new), none dropped or changed{swapped}; the PR changes {judge_paths} judge path(s): behavioural zoo-diff runs at night (D-171: no RINZLER run by day; the FLYNN card guards this PR, and the next night compares main's judge before and after it, warn-only); {rule}"
        )
    } else {
        format!(
            "zoo {n} entries ({added} new), none dropped or changed{swapped}; the PR changes {judge_paths} judge path(s): behavioural zoo-diff NOT RUN here (it would run PR code; the judge needs RINZLER's marker for this head); {rule}"
        )
    };
    Ok((summary, judge_paths))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D-147, section 5: no file under the product root steers the judge's
    /// build; every look-alike of the root still does.
    #[test]
    fn builds_judge_is_false_under_the_product_root_only() {
        let root = protected::PRODUCT_ROOT;
        let names = [
            "Cargo.toml",
            "Cargo.lock",
            "build.rs",
            "rust-toolchain",
            "rust-toolchain.toml",
            "crates/a/Cargo.toml",
            "crates/a/build.rs",
            ".cargo/config.toml",
            ".config/nextest.toml",
        ];
        for name in names {
            let p = format!("{root}/{name}");
            assert!(!builds_judge(&p), "{p}");
        }
        // The same file names anywhere else, as before.
        for name in &names[..7] {
            assert!(builds_judge(name), "{name}");
            for other in [
                format!("{root}-evil"),
                format!("{root}x"),
                format!("crates/{root}"),
                format!("crates/xtask/tests/fixtures/ws/{root}"),
                root.to_ascii_uppercase(),
                format!("F{}", &root[1..]),
                "crates".to_string(),
            ] {
                let p = format!("{other}/{name}");
                assert!(builds_judge(&p), "{p}");
            }
        }
        assert!(builds_judge(".cargo/config.toml"));
        assert!(builds_judge(".config/nextest.toml"));
        // The bare root name is not under the root.
        assert!(!builds_judge(root));
        assert!(!builds_judge(&format!("{root}/crates/a/src/lib.rs")));
    }

    /// What the judge reads from the PR's tree is not narrowed by D-147: a
    /// product `.gitattributes` can change the bytes git hands the judge.
    #[test]
    fn product_files_the_judge_reads_stay_judge_paths() {
        let root = protected::PRODUCT_ROOT;
        let none = BTreeSet::new();
        for name in [".gitattributes", "crates/a/.gitattributes"] {
            let p = format!("{root}/{name}");
            assert!(reads_judge_input(&p), "{p}");
            assert!(is_judge_path(&p, &none), "{p}");
        }
        // A carded product toolchain or `.cargo` file is no judge path
        // (unless the trusted base lists it).
        for name in [
            "rust-toolchain.toml",
            "rust-toolchain",
            ".cargo/config.toml",
            "Cargo.toml",
        ] {
            let p = format!("{root}/{name}");
            assert!(!is_judge_path(&p, &none), "{p}");
            assert!(is_judge_path(&p, &BTreeSet::from([p.clone()])), "{p}");
        }
        assert!(is_judge_path("rust-toolchain.toml", &none));
        assert!(is_judge_path(
            &format!("{root}x/rust-toolchain.toml"),
            &none
        ));
    }
}
