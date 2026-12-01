//! B, the behavioural weakening test (hook only; the zoo is not built yet).
//!
//! The zoo (`zoo/` at the repository root) will hold known-bad fixtures the
//! gate must catch. `zoo-diff` will run main's judge and the PR's judge over
//! them and block if the new judge catches fewer. Stage 0:
//! - empty or missing `zoo/`: "zoo empty: B not active" (recorded on the card
//!   and in the judge summary; nothing is blocked);
//! - any entry in `zoo/`: the runner does not exist yet, so the judge fails
//!   closed rather than silently skipping B.

use crate::git::Git;

pub const DIR: &str = "zoo/";
pub const EMPTY: &str = "zoo empty: B not active";

/// Number of zoo entries (files under `zoo/`) at commit `rev`.
pub fn count(git: &Git, rev: &str) -> Result<usize, String> {
    Ok(git
        .tree_entries(rev)?
        .iter()
        .filter(|e| e.path.starts_with(DIR))
        .count())
}

/// One-line status for the card.
pub fn status(git: &Git, rev: &str) -> Result<String, String> {
    Ok(match count(git, rev)? {
        0 => EMPTY.to_string(),
        n => format!(
            "zoo has {n} entries but the zoo-diff runner is not built; the judge fails closed"
        ),
    })
}

/// The judge's check: Ok(summary) when B is inactive, Err when the zoo has
/// entries (fail closed until the runner exists).
pub fn check(git: &Git, rev: &str) -> Result<String, String> {
    match count(git, rev)? {
        0 => Ok(EMPTY.to_string()),
        n => Err(format!(
            "zoo has {n} entries but the zoo-diff runner (main's judge vs the PR's judge) is not built; failing closed"
        )),
    }
}
