//! B, the behavioural weakening test: the judge-side zoo-diff hook.
//!
//! The zoo (`zoo/`) holds known-bad PR fixtures the gate must catch. The
//! behavioural run (main's judge vs a candidate judge, applying every entry
//! and running the real checks) is RINZLER (`crates/rinzler`,
//! `.github/workflows/rinzler.yml`): it executes the candidate's code, so it
//! cannot run here. This hook runs in the judge's `guard` job on main's code
//! with the PR read as git data only, and decides what that allows:
//!
//! - empty or missing `zoo/` at main: "zoo empty: B not active";
//! - main's zoo must have the layout RINZLER reads (`README.md`,
//!   `setup/<name>.diff`, `entries/<id>/{meta.toml,patch.diff[,bundle.json.tmpl]}`);
//!   anything else fails closed (the runner could not read it);
//! - the PR may not delete an entry or a setup that exists at the merge
//!   base: a judge with fewer entries catches fewer, so that blocks;
//! - the PR's zoo must have the same layout (else block);
//! - if the PR changes no gate-protected path outside `zoo/`, its judge is
//!   main's judge: equal catches, B passes;
//! - if it changes the judge, the guard job cannot run the PR's judge, so B
//!   reports "behavioural zoo-diff NOT RUN here" (the PR already needs a
//!   FLYNN card, which shows this line) and RINZLER's main-vs-head diff is
//!   the behavioural evidence. Wiring that result into the judge is a later
//!   step (it needs a sandboxed job like `tests-run`).

use crate::git::Git;
use crate::protected;
use std::collections::BTreeMap;

pub const DIR: &str = "zoo/";
pub const EMPTY: &str = "zoo empty: B not active";
const PROTECTED: &str = "locks/protected-paths.txt";

/// One zoo entry: its files (name -> blob id).
pub type Entries = BTreeMap<String, BTreeMap<String, String>>;

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The zoo at `rev`: (entries, setups). Fails on any file outside the layout.
pub fn layout(git: &Git, rev: &str) -> Result<(Entries, BTreeMap<String, String>), String> {
    let mut entries: Entries = BTreeMap::new();
    let mut setups = BTreeMap::new();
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
                setups.insert(name.to_string(), e.oid.clone());
            }
            ["entries", id, f]
                if valid_name(id)
                    && matches!(*f, "meta.toml" | "patch.diff" | "bundle.json.tmpl") =>
            {
                entries
                    .entry(id.to_string())
                    .or_default()
                    .insert(f.to_string(), e.oid.clone());
            }
            _ => return Err(format!("zoo/{rel}: not part of the zoo layout")),
        }
    }
    for (id, files) in &entries {
        if !files.contains_key("meta.toml") || !files.contains_key("patch.diff") {
            return Err(format!("zoo/entries/{id}: needs meta.toml and patch.diff"));
        }
    }
    Ok((entries, setups))
}

/// Number of zoo entries at `rev` (0 if the layout is broken).
pub fn count(git: &Git, rev: &str) -> Result<usize, String> {
    Ok(layout(git, rev).map(|(e, _)| e.len()).unwrap_or(0))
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
    let (main_entries, _) = layout(git, main).map_err(|e| {
        format!(
            "zoo at main is malformed ({e}); the zoo-diff runner cannot read it; failing closed"
        )
    })?;
    let Some(pr) = pr else {
        return if main_entries.is_empty() {
            Ok(EMPTY.to_string())
        } else {
            Err(format!(
                "zoo has {} entries but no PR revision was given; failing closed",
                main_entries.len()
            ))
        };
    };
    let mb = git.merge_base(main, pr)?;
    let (base_entries, base_setups) = layout(git, &mb)
        .map_err(|e| format!("zoo at the merge base is malformed ({e}); failing closed"))?;
    let (pr_entries, pr_setups) = layout(git, pr)
        .map_err(|e| format!("the PR's zoo is malformed ({e}): RINZLER could not read it"))?;
    if main_entries.is_empty() && base_entries.is_empty() {
        return Ok(if pr_entries.is_empty() {
            EMPTY.to_string()
        } else {
            format!("{EMPTY} (the PR adds {} entries)", pr_entries.len())
        });
    }
    let mut errs = Vec::new();
    for id in base_entries.keys() {
        if !pr_entries.contains_key(id) {
            errs.push(format!("drops zoo entry `{id}`"));
        }
    }
    for s in base_setups.keys() {
        if !pr_setups.contains_key(s) {
            errs.push(format!("drops zoo setup `{s}`"));
        }
    }
    if !errs.is_empty() {
        return Err(format!(
            "B: the PR {}: its judge would catch fewer zoo entries than main's; blocked",
            errs.join(", ")
        ));
    }
    let changed_entries = base_entries
        .iter()
        .filter(|(id, files)| pr_entries.get(*id) != Some(*files))
        .count();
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
    let n = pr_entries.len();
    let note = if changed_entries > 0 {
        format!("; {changed_entries} existing entries changed (see RINZLER)")
    } else {
        String::new()
    };
    Ok(if judge_paths == 0 {
        format!(
            "zoo {n} entries ({} at main), none dropped{note}; the PR changes no gate path outside zoo/, so its judge is main's judge: equal catches",
            base_entries.len()
        )
    } else {
        format!(
            "zoo {n} entries, none dropped{note}; the PR changes {judge_paths} gate path(s): behavioural zoo-diff NOT RUN here (it would run PR code); RINZLER's main-vs-head run is the evidence"
        )
    })
}
