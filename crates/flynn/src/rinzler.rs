//! RINZLER's last-run marker and the judge's fail-closed check of it
//! (D-035 B, review-2 J-12.a).
//!
//! RINZLER (`crates/rinzler`, `.github/workflows/rinzler.yml`) writes a
//! marker (`last-run.json`) at the end of every run, as an artifact kept 3
//! days:
//! - `rinzler-last-run`: a run of main's judge on main (push, nightly, or
//!   dispatched on main). The judge requires the newest one to be green and
//!   to speak for main's tip ([`verify_main`]: nothing its verdict depends
//!   on changed since its commit; D-127), else every PR
//!   is blocked: a dead or red run cannot age silently.
//! - `rinzler-pr-marker`: main's `rinzler-pr.yml`, dispatched on main with
//!   `pr_sha=<PR head>`, ran the zoo with main's judge and with the PR's
//!   judge (`zoo-diff`; the PR's judge only inside the sandbox). A PR that changes judge paths needs a green one for
//!   exactly its head, at most 36 h old.
//!
//! - `mutants-nightly-marker` (D-115): the nightly mutation run on main
//!   (`.github/workflows/mutants-nightly.yml`, push, schedule or dispatch).
//!   The judge requires the newest one to be green and to speak for main's
//!   tip ([`verify_main`]), else
//!   every PR is blocked (a valid FLYNN card for exactly the PR head lets
//!   it pass with a warning, as D-087 does for RINZLER). The nightly itself
//!   mutates from the newest green one ([`last_green`]); with none it runs
//!   the full workspace, still judging rule 1 since the floor
//!   (`locks/mutants-floor.lock`, xtask).
//!
//! The judge's shell only downloads data (`artifacts.json`, `run-<id>.json`,
//! `marker-<artifact id>.json` into one directory); everything is decided
//! here, by one provenance check for every marker kind ([`RunMarker`]).
//! Provenance comes from the API, never from the file: see
//! [`verify_api_dir`].

use crate::util::{clean, is_commit, parse_utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// Format 2 (B2 of the part-C review): the marker records the git ref and
/// the run attempt; format 1 (no ref) is refused, so nothing an old
/// workflow file wrote (for example from a tag named `main`) is accepted.
pub const MARKER_FORMAT: &str = "rinzler-last-run/2";
/// The nightly (schedule or dispatch on main; main's judge over main).
pub const WORKFLOW: &str = ".github/workflows/rinzler.yml";
/// PR runs (dispatch on main with `pr_sha`): the PR's judge only inside the
/// tests-run sandbox, main's judge and zoo from main.
pub const PR_WORKFLOW: &str = ".github/workflows/rinzler-pr.yml";
/// Artifact of a run of main's judge over main.
pub const NIGHTLY_ARTIFACT: &str = "rinzler-last-run";
/// Artifact of a run of main's workflow over a PR head (`pr_sha` input).
pub const PR_ARTIFACT: &str = "rinzler-pr-marker";
/// The nightly mutation run on main (D-115): schedule or dispatch, main's
/// code only.
pub const MUTANTS_WORKFLOW: &str = ".github/workflows/mutants-nightly.yml";
/// Artifact of a nightly mutation run (its `last-run.json`).
pub const MUTANTS_ARTIFACT: &str = "mutants-nightly-marker";
pub const MUTANTS_FORMAT: &str = "mutants-nightly/2";
/// The only ref a marker may come from: a branch named `main`. The run
/// API's `head_branch` is a bare name for a tag too, so the API cannot tell
/// `refs/tags/main` from it; the marker records `GITHUB_REF` (B2).
pub const MAIN_REF: &str = "refs/heads/main";
/// Oldest marker the judge accepts.
pub const MAX_AGE_SECS: i64 = 36 * 3600;
/// How long the workflows keep a marker artifact (`retention-days`; the
/// workflow lint caps every artifact at 3 days).
pub const MARKER_RETENTION_DAYS: i64 = 3;
/// Oldest green night the nightly mutates from ([`last_green`]), and the
/// oldest main marker the judge reads by content ([`verify_main`]): never
/// older than a marker is kept, so neither assumes a marker that may have
/// expired (B1). Older, or none: a full run, with rule 1 from the floor.
/// (A literal, not `MARKER_RETENTION_DAYS * 86400`: arithmetic in a const
/// is logic no mutant reaches, rule static-logic; a test ties the two.)
pub const ANCHOR_MAX_AGE_SECS: i64 = 259_200;
/// Largest marker file read.
pub const MAX_MARKER: u64 = 64 * 1024;

/// The scoreboard totals (see `crates/rinzler/src/results.rs`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Score {
    pub entries: usize,
    pub caught: usize,
    pub escaped: usize,
    pub errors: usize,
    pub controls: usize,
    pub controls_ok: usize,
}

/// `last-run.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Marker {
    pub format: String,
    /// The commit whose judge was the candidate (main's head for a nightly,
    /// the PR head for a PR run).
    pub sha: String,
    pub run_id: u64,
    /// `GITHUB_RUN_ATTEMPT`: a re-run (attempt 2 or more) is refused.
    pub run_attempt: u64,
    pub event: String,
    /// `GITHUB_REF` of the run: only [`MAIN_REF`] is accepted.
    #[serde(rename = "ref")]
    pub git_ref: String,
    /// Unix seconds (UTC) when the verdict was written.
    pub finished_at: i64,
    pub score: Score,
    pub zoo_diff_ok: bool,
    pub ok: bool,
}

/// Fail-closed staleness check of a marker.
pub fn check_stale(
    m: &Marker,
    now: i64,
    max_age_secs: i64,
    want_sha: Option<&str>,
) -> Result<String, String> {
    if m.format != MARKER_FORMAT {
        return Err(format!(
            "marker format {:?}, want {MARKER_FORMAT}",
            clean(&m.format, 40)
        ));
    }
    if m.finished_at > now + 300 {
        return Err("marker is from the future".into());
    }
    let age = now - m.finished_at;
    if age > max_age_secs {
        return Err(format!(
            "last RINZLER run is stale: {}h old (max {}h)",
            age / 3600,
            max_age_secs / 3600
        ));
    }
    if let Some(s) = want_sha
        && m.sha != s
    {
        return Err(format!(
            "last RINZLER run was for {}, not {s}",
            clean(&m.sha, 40)
        ));
    }
    if !m.ok {
        return Err("last RINZLER run did not pass".into());
    }
    Ok(format!(
        "last RINZLER run {}h old, {} entries, {} caught",
        age / 3600,
        m.score.entries,
        m.score.caught
    ))
}

/// `last-run.json` of a nightly mutation run (D-115).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutantsMarker {
    pub format: String,
    /// Main's commit the run mutated.
    pub sha: String,
    pub run_id: u64,
    /// `GITHUB_RUN_ATTEMPT`: a re-run (attempt 2 or more) is refused.
    pub run_attempt: u64,
    pub event: String,
    /// `GITHUB_REF` of the run: only [`MAIN_REF`] is accepted.
    #[serde(rename = "ref")]
    pub git_ref: String,
    /// Unix seconds (UTC) when the verdict was written.
    pub finished_at: i64,
    /// The last green night's commit the run mutated from (the code changed
    /// since it); None: a full run over the whole workspace.
    pub anchor: Option<String>,
    pub shards: u32,
    /// Mutants with an outcome other than unviable, and how many were caught.
    pub tested: u64,
    pub caught: u64,
    /// Errors of the lock comparison (`xtask mutants-nightly`).
    pub errors: u64,
    pub ok: bool,
}

/// Fail-closed check of a nightly mutation marker: format, clock, age, the
/// commit it names, its anchor and its verdict.
pub fn check_mutants(
    m: &MutantsMarker,
    now: i64,
    max_age_secs: i64,
    want_sha: Option<&str>,
) -> Result<String, String> {
    if m.format != MUTANTS_FORMAT {
        return Err(format!(
            "marker format {:?}, want {MUTANTS_FORMAT}",
            clean(&m.format, 40)
        ));
    }
    if m.finished_at > now + 300 {
        return Err("marker is from the future".into());
    }
    let age = now - m.finished_at;
    if age > max_age_secs {
        return Err(format!(
            "last nightly mutants run is stale: {}h old (max {}h)",
            age / 3600,
            max_age_secs / 3600
        ));
    }
    if let Some(s) = want_sha
        && m.sha != s
    {
        return Err(format!(
            "last nightly mutants run was for {}, not {s}",
            clean(&m.sha, 40)
        ));
    }
    if m.anchor.as_deref().is_some_and(|a| !is_commit(a)) {
        return Err("marker names a malformed anchor".into());
    }
    if !m.ok {
        return Err(format!(
            "last nightly mutants run did not pass ({} error(s))",
            m.errors
        ));
    }
    Ok(format!(
        "last nightly mutants run {}h old, {}, {} mutants tested, {} caught",
        age / 3600,
        match &m.anchor {
            Some(a) => format!("code changed since {}", clean(a, 40)),
            None => "full run".to_string(),
        },
        m.tested,
        m.caught
    ))
}

/// What the provenance check needs from a marker: one verifier
/// ([`verify_api_dir`]) for every kind.
pub trait RunMarker: serde::de::DeserializeOwned {
    fn sha(&self) -> &str;
    fn run_id(&self) -> u64;
    fn run_attempt(&self) -> u64;
    fn event(&self) -> &str;
    fn git_ref(&self) -> &str;
    /// The marker's own fail-closed check (format, age, commit, verdict).
    fn check(&self, now: i64, max_age_secs: i64, want_sha: Option<&str>) -> Result<String, String>;
}

impl RunMarker for Marker {
    fn sha(&self) -> &str {
        &self.sha
    }
    fn run_id(&self) -> u64 {
        self.run_id
    }
    fn run_attempt(&self) -> u64 {
        self.run_attempt
    }
    fn event(&self) -> &str {
        &self.event
    }
    fn git_ref(&self) -> &str {
        &self.git_ref
    }
    fn check(&self, now: i64, max_age_secs: i64, want_sha: Option<&str>) -> Result<String, String> {
        check_stale(self, now, max_age_secs, want_sha)
    }
}

impl RunMarker for MutantsMarker {
    fn sha(&self) -> &str {
        &self.sha
    }
    fn run_id(&self) -> u64 {
        self.run_id
    }
    fn run_attempt(&self) -> u64 {
        self.run_attempt
    }
    fn event(&self) -> &str {
        &self.event
    }
    fn git_ref(&self) -> &str {
        &self.git_ref
    }
    fn check(&self, now: i64, max_age_secs: i64, want_sha: Option<&str>) -> Result<String, String> {
        check_mutants(self, now, max_age_secs, want_sha)
    }
}

/// Which marker the judge needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want<'a> {
    /// The newest run of main's judge over main.
    Nightly,
    /// A run of main's workflow over exactly this PR head.
    PrHead(&'a str),
    /// The newest nightly mutation run on main (D-115).
    Mutants,
}

/// Where a wanted marker comes from: artifact name, workflow file, events.
fn source(want: Want) -> (&'static str, &'static str, &'static [&'static str]) {
    match want {
        // A push run on main runs main's code at that commit (D-127);
        // branch main and ref refs/heads/main
        // are checked per run and per marker.
        Want::Nightly => (
            NIGHTLY_ARTIFACT,
            WORKFLOW,
            &["push", "schedule", "workflow_dispatch"],
        ),
        Want::PrHead(_) => (PR_ARTIFACT, PR_WORKFLOW, &["workflow_dispatch"]),
        Want::Mutants => (
            MUTANTS_ARTIFACT,
            MUTANTS_WORKFLOW,
            &["push", "schedule", "workflow_dispatch"],
        ),
    }
}

/// Which genuine candidate decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pick {
    /// The newest (for a PR head: the newest for that head); its verdict is
    /// the answer.
    Newest,
    /// The newest that passes every check (the nightly's anchor).
    NewestGreen,
}

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_str()
}

fn n(v: &Value, path: &[&str]) -> Option<u64> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_u64()
}

fn read_capped(p: &Path, cap: u64) -> Result<Option<String>, String> {
    let meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    if !meta.is_file() || meta.len() > cap {
        return Err(format!("{}: not a regular file of sane size", p.display()));
    }
    std::fs::read_to_string(p)
        .map(Some)
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// Check the marker the judge needs from the API data in `dir`:
/// `artifacts.json` (the artifact list for the marker's name),
/// `run-<id>.json` and `run-<id>-artifacts.json` (each candidate run and its
/// artifact list) and `marker-<artifact id>.json`. `on_main(sha)` says
/// whether a commit is on main (`git merge-base --is-ancestor sha main`).
///
/// A candidate is a run of the right workflow file, event, branch `main`,
/// this repository, a commit on main, `run.id` equal to the artifact's run,
/// and completed (a running one is not judged yet). The newest such run
/// (for a PR: the newest whose marker names the PR head) must then have
/// succeeded, hold exactly one artifact of that name, and carry a marker
/// whose run id and event equal the run's, at most 36 h old and green.
/// For a PR head, `same_zoo(sha)` must also say that main's commit the run
/// judged has the same `zoo/` as main has now (review F9): a marker made
/// before main gained entries never ran the PR's judge over them.
/// Ok(summary) passes; every doubt is an Err.
pub fn verify_api_dir(
    dir: &Path,
    want: Want,
    on_main: &dyn Fn(&str) -> Result<bool, String>,
    same_zoo: &dyn Fn(&str) -> Result<bool, String>,
    now: i64,
) -> Result<String, String> {
    let r = match want {
        Want::Mutants => {
            scan::<MutantsMarker>(dir, want, on_main, same_zoo, None, now, Pick::Newest)
        }
        _ => scan::<Marker>(dir, want, on_main, same_zoo, None, now, Pick::Newest),
    };
    r.and_then(|v| v).map(|(summary, _)| summary)
}

/// Freshness by content (D-127): main
/// now, and what changed on it since a run's commit.
pub struct Content<'a> {
    /// Main's tip now.
    pub tip: &'a str,
    /// For a commit on main: Some(what) when main changed, from it to
    /// `tip`, something that run's verdict depends on; None when nothing did.
    pub changed_since: &'a dyn Fn(&str) -> Result<Option<String>, String>,
}

/// The judge's check of a main marker ([`Want::Nightly`], [`Want::Mutants`]):
/// [`verify_api_dir`]'s provenance and marker checks for the run that
/// decides (the newest completed genuine run, S1), which must be green and
/// speak for main's tip: it ran at the tip, or nothing its verdict depends
/// on changed since its commit (`content`), at most
/// [`ANCHOR_MAX_AGE_SECS`] old (as long as a marker is kept). A run whose
/// commit main has moved past in a way that matters blocks, naming the run
/// of the tip that is queued or running (`runs-live.json`, information
/// only) or saying that none is.
///
/// Transition: a marker at most [`MAX_AGE_SECS`] old also passes when main
/// changed since (the age rule this replaces), until rinzler.yml and
/// mutants-nightly.yml run on every push to main.
pub fn verify_main(
    dir: &Path,
    want: Want,
    on_main: &dyn Fn(&str) -> Result<bool, String>,
    content: &Content,
    now: i64,
) -> Result<String, String> {
    let any = &|_: &str| Ok(true);
    let c = Some(content);
    let r = match want {
        Want::Nightly => scan::<Marker>(dir, want, on_main, any, c, now, Pick::Newest),
        Want::Mutants => scan::<MutantsMarker>(dir, want, on_main, any, c, now, Pick::Newest),
        Want::PrHead(_) => return Err("a PR marker is not judged by content".into()),
    };
    r.and_then(|v| v).map(|(summary, _)| summary)
}

/// Up to five paths by name, then how many more: `a, b (+3 more)`.
pub fn name_paths(paths: &[String]) -> String {
    let shown = paths
        .iter()
        .take(5)
        .map(|p| clean(p, 120))
        .collect::<Vec<_>>()
        .join(", ");
    match paths.len().saturating_sub(5) {
        0 => shown,
        more => format!("{shown} (+{more} more)"),
    }
}

/// What an unsigned PR waits for when main's marker does not speak for its
/// tip: a queued or running run of `workflow` on main at `tip`, from
/// `runs-live.json` (the workflow's newest runs of any status; information
/// only, it never lets anything pass).
fn waiting(dir: &Path, workflow: &str, tip: &str) -> String {
    let runs = read_capped(&dir.join("runs-live.json"), 1 << 20)
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok());
    let run = runs
        .as_ref()
        .and_then(|v| v.get("workflow_runs"))
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter().find(|r| {
                s(r, &["path"]) == Some(workflow)
                    && s(r, &["head_branch"]) == Some("main")
                    && s(r, &["head_sha"]) == Some(tip)
                    && s(r, &["status"]).is_some_and(|x| x != "completed")
                    && n(r, &["repository", "id"]).is_some()
                    && n(r, &["repository", "id"]) == n(r, &["head_repository", "id"])
            })
        });
    match run.and_then(|r| Some((n(r, &["id"])?, s(r, &["status"])?))) {
        Some((id, status)) => format!(
            "waiting for run {id} of {workflow} on main's tip {tip} ({})",
            clean(status, 20)
        ),
        None => format!(
            "no run of {workflow} on main's tip {tip} is queued or running: it starts on every push to main, else dispatch it on main"
        ),
    }
}

/// The nightly mutation run's anchor (D-115): main's commit of the newest
/// green night, by exactly [`verify_api_dir`]'s provenance and marker
/// checks (a red, failed, forged or foreign run is passed over), at most
/// [`ANCHOR_MAX_AGE_SECS`] old. Ok(Ok((summary, commit))); Ok(Err(why))
/// when there is none: the nightly then runs in full, with rule 1 from the
/// floor (B1). Err: the data cannot be read (no or a bad artifact list, a
/// git or I/O error): a hard error that must fail the plan, never a quiet
/// full run (B1).
pub fn last_green(
    dir: &Path,
    on_main: &dyn Fn(&str) -> Result<bool, String>,
    now: i64,
) -> Result<Result<(String, String), String>, String> {
    scan::<MutantsMarker>(
        dir,
        Want::Mutants,
        on_main,
        &|_| Ok(true),
        None,
        now,
        Pick::NewestGreen,
    )
}

/// A run of `workflow` on the branch main of this repository (not a fork),
/// by one of `events`, completed, for a commit on main. (A tag named
/// `main` passes here; its marker's `ref` is refused, see [`provenance`].)
fn genuine_run(
    run: &Value,
    workflow: &str,
    events: &[&str],
    on_main: &dyn Fn(&str) -> Result<bool, String>,
) -> Result<bool, String> {
    let head = s(run, &["head_sha"]).unwrap_or("");
    Ok(s(run, &["path"]) == Some(workflow)
        && events.contains(&s(run, &["event"]).unwrap_or(""))
        && s(run, &["head_branch"]) == Some("main")
        && is_commit(head)
        && n(run, &["repository", "id"]).is_some()
        && n(run, &["repository", "id"]) == n(run, &["head_repository", "id"])
        && s(run, &["status"]) == Some("completed")
        && on_main(head)?)
}

/// S1: the id of the newest genuine completed run in `runs.json` (the
/// workflow's runs list), None if it lists none. Err: no or a bad list.
/// `skip_cancelled` (D-127, content-judged main markers only): a cancelled
/// run does not decide. With `cancel-in-progress: false` GitHub cancels a
/// pending run when a newer one queues; it never ran, and the content test
/// still limits which older green run may speak for main.
fn newest_completed_run(
    dir: &Path,
    workflow: &str,
    events: &[&str],
    on_main: &dyn Fn(&str) -> Result<bool, String>,
    skip_cancelled: bool,
) -> Result<Option<u64>, String> {
    let text = read_capped(&dir.join("runs.json"), 8 << 20)?.ok_or(format!(
        "{workflow}: no run list (runs.json); failing closed"
    ))?;
    let list: Value =
        serde_json::from_str(&text).map_err(|_| format!("{workflow}: bad run list"))?;
    let runs = list
        .get("workflow_runs")
        .and_then(Value::as_array)
        .ok_or(format!("{workflow}: bad run list"))?;
    let mut ids = vec![];
    for r in runs {
        if let Some(id) = n(r, &["id"])
            && !(skip_cancelled && cancelled(r))
            && genuine_run(r, workflow, events, on_main)?
        {
            ids.push(id);
        }
    }
    Ok(ids.into_iter().max())
}

/// A run that GitHub (or anyone) cancelled.
fn cancelled(run: &Value) -> bool {
    s(run, &["conclusion"]) == Some("cancelled")
}

/// B2: a marker counts only from a first attempt on the branch `main`: the
/// marker's own `ref` and `run_attempt` (written by the run's workflow file,
/// at a commit on main) and the run API's `run_attempt` must say so. A tag
/// named `main` has the API's `head_branch` "main" too; a re-run of an old
/// green run would upload a fresh marker for an old commit. None: ok.
fn provenance<M: RunMarker>(m: &M, run: &Value) -> Option<String> {
    if m.git_ref() != MAIN_REF {
        return Some(format!(
            "marker is from ref {:?}, not {MAIN_REF}",
            clean(m.git_ref(), 80)
        ));
    }
    let api = n(run, &["run_attempt"]);
    if m.run_attempt() != 1 || api != Some(1) {
        return Some(format!(
            "a re-run (attempt {} by the marker, {} by the API): only attempt 1 counts; dispatch a new run",
            m.run_attempt(),
            api.map_or("none".to_string(), |a| a.to_string())
        ));
    }
    None
}

/// The one provenance check behind [`verify_api_dir`] and [`last_green`].
/// Ok(Ok((summary, the marker's commit))); Ok(Err(why)): no acceptable
/// marker; Err: the data cannot be read (hard).
fn scan<M: RunMarker>(
    dir: &Path,
    want: Want,
    on_main: &dyn Fn(&str) -> Result<bool, String>,
    same_zoo: &dyn Fn(&str) -> Result<bool, String>,
    content: Option<&Content>,
    now: i64,
    pick: Pick,
) -> Result<Result<(String, String), String>, String> {
    let (name, workflow, events) = source(want);
    let what = match want {
        Want::Nightly => "the nightly RINZLER run on main".to_string(),
        Want::PrHead(sha) => format!("a RINZLER run for this PR head {sha}"),
        Want::Mutants => "the nightly mutants run on main".to_string(),
    };
    let max_age = match (pick, content) {
        (Pick::Newest, None) => MAX_AGE_SECS,
        (Pick::Newest, Some(_)) | (Pick::NewestGreen, _) => ANCHOR_MAX_AGE_SECS,
    };
    let text = read_capped(&dir.join("artifacts.json"), 8 << 20)?
        .ok_or(format!("{what}: no artifact list; failing closed"))?;
    let list: Value =
        serde_json::from_str(&text).map_err(|_| format!("{what}: bad artifact list"))?;
    let mut cands: Vec<&Value> = list
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or(format!("{what}: bad artifact list"))?
        .iter()
        .filter(|a| {
            s(a, &["name"]) == Some(name)
                && a.get("expired") == Some(&Value::Bool(false))
                && s(a, &["workflow_run", "head_branch"]) == Some("main")
                && n(a, &["workflow_run", "repository_id"]).is_some()
                && n(a, &["workflow_run", "repository_id"])
                    == n(a, &["workflow_run", "head_repository_id"])
        })
        .collect();
    // S1 (part-C review): for main's nightlies the newest completed RUN
    // decides, not the newest artifact: a night that uploaded no marker is
    // not invisible. `runs.json` is the workflow's completed runs on main
    // (fetch-markers.sh); missing means the data was not fetched (fail
    // closed). A PR marker is per head, so not for those.
    let newest_run = match (want, pick) {
        (Want::PrHead(_), _) | (_, Pick::NewestGreen) => None,
        _ => newest_completed_run(dir, workflow, events, on_main, content.is_some())?,
    };
    let no_marker = |rid: u64| {
        let wait = match content {
            Some(c) => format!("; {}", waiting(dir, workflow, c.tip)),
            None => String::new(),
        };
        format!(
            "{what}: the newest completed run {rid} of main's {workflow} left no {name} marker (it failed or was cancelled before its verdict){wait}; failing closed"
        )
    };
    // Newest RUN first, by run id (B2: run ids grow with the time a run is
    // triggered, and a run on `refs/heads/main`, attempt 1, judged main's
    // tip at that time; main only moves forward). An artifact's created_at
    // is when it was uploaded: a slow run, or a re-run, of an older commit
    // would otherwise displace a newer run's verdict.
    cands.sort_by_key(|a| std::cmp::Reverse(n(a, &["workflow_run", "id"])));
    let mut skipped = 0;
    let mut red = 0;
    for a in cands {
        let (Some(aid), Some(rid)) = (n(a, &["id"]), n(a, &["workflow_run", "id"])) else {
            skipped += 1;
            continue;
        };
        let Some(run) = read_capped(&dir.join(format!("run-{rid}.json")), 1 << 20)?
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        else {
            skipped += 1;
            continue;
        };
        let head = s(&run, &["head_sha"]).unwrap_or("");
        let event = s(&run, &["event"]).unwrap_or("");
        let genuine = n(&run, &["id"]) == Some(rid)
            && s(a, &["workflow_run", "head_sha"]) == Some(head)
            && genuine_run(&run, workflow, events, on_main)?;
        // D-127: by content, a cancelled run's marker is never trusted (a
        // run cancelled in progress may still upload one); it is passed
        // over like a run that never ran, and an older green run decides
        // only for content it already judged.
        if !genuine || (content.is_some() && cancelled(&run)) {
            skipped += 1;
            continue;
        }
        // S1: a newer completed run than this one left no marker (a red or
        // cancelled night that died before its verdict): it decides.
        if let Some(newest) = newest_run
            && rid < newest
        {
            return Ok(Err(no_marker(newest)));
        }
        let marker: Option<M> = read_capped(&dir.join(format!("marker-{aid}.json")), MAX_MARKER)?
            .and_then(|t| serde_json::from_str(&t).ok());
        let want_sha = match want {
            Want::Nightly | Want::Mutants => head,
            Want::PrHead(sha) => {
                // Many PRs share the artifact name: the newest for this head.
                match &marker {
                    Some(m) if m.sha() == sha => sha,
                    _ => continue,
                }
            }
        };
        // Outer Err: a hard error (I/O, git), propagated as it is; inner
        // Err: this run's verdict.
        let verdict = (|| -> Result<Result<String, String>, String> {
            if matches!(want, Want::PrHead(_)) && !same_zoo(head)? {
                return Ok(Err(format!(
                    "it ran main's zoo at {head}, which differs from main's zoo/ now; dispatch rinzler-pr.yml again"
                )));
            }
            if s(&run, &["conclusion"]) != Some("success") {
                return Ok(Err(format!(
                    "concluded {:?}, not success",
                    clean(s(&run, &["conclusion"]).unwrap_or("none"), 40)
                )));
            }
            let same_name = read_capped(&dir.join(format!("run-{rid}-artifacts.json")), 1 << 20)?
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .and_then(|v| v.get("artifacts").and_then(Value::as_array).cloned())
                .map(|v| v.iter().filter(|x| s(x, &["name"]) == Some(name)).count());
            if same_name != Some(1) {
                return Ok(Err(format!(
                    "the run must hold exactly one {name} artifact (found {same_name:?})"
                )));
            }
            let Some(m) = &marker else {
                return Ok(Err("no readable marker".into()));
            };
            if m.run_id() != rid || m.event() != event {
                return Ok(Err(format!(
                    "marker names run {} ({}), not this run ({event})",
                    m.run_id(),
                    clean(m.event(), 40)
                )));
            }
            if let Some(why) = provenance(m, &run) {
                return Ok(Err(why));
            }
            let created = s(a, &["created_at"])
                .ok_or(format!("{what}: artifact without created_at"))
                .and_then(parse_utc)?;
            if now - created > max_age || created > now + 300 {
                return Ok(Err(format!(
                    "{}h old (max {}h)",
                    (now - created) / 3600,
                    max_age / 3600
                )));
            }
            let ok = match m.check(now, max_age, Some(want_sha)) {
                Ok(ok) => ok,
                Err(e) => return Ok(Err(e)),
            };
            let Some(c) = content else {
                return Ok(Ok(ok));
            };
            if head == c.tip {
                return Ok(Ok(format!("{ok}; it ran at main's tip")));
            }
            Ok(match (c.changed_since)(head)? {
                None => Ok(format!(
                    "{ok}; nothing it depends on changed from {head} to main's tip {}",
                    c.tip
                )),
                Some(what)
                    if now - created <= MAX_AGE_SECS
                        && m.check(now, MAX_AGE_SECS, Some(want_sha)).is_ok() =>
                {
                    Ok(format!(
                        "{ok}; since {head}: {what}; passed by the {}h rule until this workflow runs on every push to main",
                        MAX_AGE_SECS / 3600
                    ))
                }
                Some(what) => Err(format!(
                    "it ran at {head}, and main changed since ({what}); {}",
                    waiting(dir, workflow, c.tip)
                )),
            })
        })()?;
        match (verdict, pick) {
            (Ok(ok), _) => {
                return Ok(Ok((
                    format!("{what}: run {rid}: {ok}"),
                    want_sha.to_string(),
                )));
            }
            (Err(why), Pick::Newest) => {
                return Ok(Err(format!("{what}: run {rid}: {why}; failing closed")));
            }
            (Err(_), Pick::NewestGreen) => red += 1,
        }
    }
    if let Some(newest) = newest_run {
        return Ok(Err(no_marker(newest)));
    }
    if pick == Pick::NewestGreen && red > 0 {
        return Ok(Err(format!(
            "{what}: no green run ({red} red or unusable, {skipped} not from a completed run of main's {workflow})"
        )));
    }
    let wait = match content {
        Some(c) => format!("; {}", waiting(dir, workflow, c.tip)),
        None => String::new(),
    };
    Ok(Err(format!(
        "{what}: none found ({skipped} artifact(s) not from a completed run of main's {workflow}){wait}; failing closed"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MAIN: &str = "1111111111111111111111111111111111111111";
    const PR: &str = "2222222222222222222222222222222222222222";
    const NOW: i64 = 1_796_119_200; // 2026-12-01T09:20:00Z

    fn marker(sha: &str, at: i64, ok: bool) -> Marker {
        Marker {
            format: MARKER_FORMAT.into(),
            sha: sha.into(),
            run_id: 7,
            run_attempt: 1,
            event: "schedule".into(),
            git_ref: MAIN_REF.into(),
            finished_at: at,
            score: Score::default(),
            zoo_diff_ok: ok,
            ok,
        }
    }

    fn mutants_marker(sha: &str, at: i64, ok: bool) -> MutantsMarker {
        MutantsMarker {
            format: MUTANTS_FORMAT.into(),
            sha: sha.into(),
            run_id: 7,
            run_attempt: 1,
            event: "schedule".into(),
            git_ref: MAIN_REF.into(),
            finished_at: at,
            anchor: Some(PR.into()),
            shards: 24,
            tested: 40,
            caught: 38,
            errors: if ok { 0 } else { 2 },
            ok,
        }
    }

    /// D-115: the nightly mutants marker's own check, with exact messages.
    #[test]
    fn mutants_marker_check_fails_closed() {
        let max = MAX_AGE_SECS;
        let m = mutants_marker(MAIN, NOW - 7200, true);
        assert_eq!(
            check_mutants(&m, NOW, max, Some(MAIN)).unwrap(),
            format!(
                "last nightly mutants run 2h old, code changed since {PR}, 40 mutants tested, 38 caught"
            )
        );
        let mut full = m.clone();
        full.anchor = None;
        assert_eq!(
            check_mutants(&full, NOW, max, None).unwrap(),
            "last nightly mutants run 2h old, full run, 40 mutants tested, 38 caught"
        );
        // Exactly 36 h is fresh, one second more is stale; 300 s of skew.
        assert!(check_mutants(&mutants_marker(MAIN, NOW - max, true), NOW, max, None).is_ok());
        let e =
            check_mutants(&mutants_marker(MAIN, NOW - max - 1, true), NOW, max, None).unwrap_err();
        assert_eq!(e, "last nightly mutants run is stale: 36h old (max 36h)");
        assert!(check_mutants(&mutants_marker(MAIN, NOW + 300, true), NOW, max, None).is_ok());
        let e = check_mutants(&mutants_marker(MAIN, NOW + 301, true), NOW, max, None).unwrap_err();
        assert_eq!(e, "marker is from the future");
        let e = check_mutants(&m, NOW, max, Some(PR)).unwrap_err();
        assert_eq!(
            e,
            format!("last nightly mutants run was for {MAIN}, not {PR}")
        );
        let e = check_mutants(&mutants_marker(MAIN, NOW - 60, false), NOW, max, None).unwrap_err();
        assert_eq!(e, "last nightly mutants run did not pass (2 error(s))");
        let mut bad = m.clone();
        bad.anchor = Some("main".into());
        assert_eq!(
            check_mutants(&bad, NOW, max, None).unwrap_err(),
            "marker names a malformed anchor"
        );
        // A RINZLER marker's format is not a mutants marker's.
        let mut other = m.clone();
        other.format = MARKER_FORMAT.into();
        assert!(
            check_mutants(&other, NOW, max, None)
                .unwrap_err()
                .starts_with(&format!("marker format \"{MARKER_FORMAT}\""))
        );
        // A RINZLER marker does not even parse as a mutants marker.
        let r = serde_json::to_string(&marker(MAIN, NOW, true)).unwrap();
        assert!(serde_json::from_str::<MutantsMarker>(&r).is_err());
    }

    /// D-115 (and D-087's pattern): the newest nightly mutants run on main
    /// must exist, be genuine, fresh and green; red, stale and forged
    /// markers block.
    #[test]
    fn mutants_nightly_marker_fails_closed() {
        let mut api = Api::new("mutants");
        api.write("artifacts.json", &json!({"artifacts": []}));
        let e = api.check(Want::Mutants).unwrap_err();
        assert!(
            e.starts_with("the nightly mutants run on main: none found"),
            "{e}"
        );
        // Stale.
        api.add(art(
            1,
            MUTANTS_ARTIFACT,
            OLD,
            Some((MAIN, NOW - 49 * 3600, true)),
        ));
        assert!(
            api.check(Want::Mutants)
                .unwrap_err()
                .contains("old (max 36h)")
        );
        // Fresh and green.
        api.add(art(
            2,
            MUTANTS_ARTIFACT,
            FRESH,
            Some((MAIN, NOW - 4800, true)),
        ));
        assert!(api.check(Want::Mutants).unwrap().starts_with(
            "the nightly mutants run on main: run 1002: last nightly mutants run 1h old"
        ));
        // Forged look-alikes are not candidates: a workflow_run or pull_request run,
        // RINZLER's workflow, the PR RINZLER workflow, a fork.
        for (id, event, path, fork) in [
            (3, "workflow_run", MUTANTS_WORKFLOW, false),
            (4, "pull_request", MUTANTS_WORKFLOW, false),
            (5, "schedule", WORKFLOW, false),
            (6, "workflow_dispatch", PR_WORKFLOW, false),
            (7, "schedule", MUTANTS_WORKFLOW, true),
        ] {
            let mut x = art(
                id,
                MUTANTS_ARTIFACT,
                "2026-12-01T09:00:00Z",
                Some((MAIN, NOW - 600, false)),
            );
            (x.event, x.path, x.fork) = (event, path, fork);
            api.add(x);
        }
        assert!(api.check(Want::Mutants).is_ok());
        // A RINZLER artifact never counts as a mutants one, and back.
        api.add(art(
            8,
            NIGHTLY_ARTIFACT,
            "2026-12-01T09:01:00Z",
            Some((MAIN, NOW - 500, false)),
        ));
        assert!(api.check(Want::Mutants).is_ok());
        // A newer genuine red night blocks.
        api.add(art(
            9,
            MUTANTS_ARTIFACT,
            "2026-12-01T09:05:00Z",
            Some((MAIN, NOW - 400, false)),
        ));
        assert_eq!(
            api.check(Want::Mutants).unwrap_err(),
            "the nightly mutants run on main: run 1009: last nightly mutants run did not pass (2 error(s)); failing closed"
        );
        // A newer genuine run that failed blocks, whatever its marker says.
        let mut x = art(
            10,
            MUTANTS_ARTIFACT,
            "2026-12-01T09:06:00Z",
            Some((MAIN, NOW - 300, true)),
        );
        x.conclusion = "failure";
        api.add(x);
        assert!(
            api.check(Want::Mutants)
                .unwrap_err()
                .contains("not success")
        );
        // A forged marker in a genuine run: another run's id, or the RINZLER format.
        api.add(art(
            11,
            MUTANTS_ARTIFACT,
            "2026-12-01T09:07:00Z",
            Some((MAIN, NOW - 200, true)),
        ));
        assert!(api.check(Want::Mutants).is_ok());
        let mut m = mutants_marker(MAIN, NOW - 200, true);
        m.run_id = 77;
        api.write("marker-11.json", &serde_json::to_value(&m).unwrap());
        assert!(
            api.check(Want::Mutants)
                .unwrap_err()
                .contains("marker names run 77")
        );
        api.write(
            "marker-11.json",
            &serde_json::to_value(marker(MAIN, NOW - 200, true)).unwrap(),
        );
        assert!(
            api.check(Want::Mutants)
                .unwrap_err()
                .contains("no readable marker")
        );
    }

    /// D-115: the nightly's anchor is the newest green night, by the same
    /// checks; red, failed and forged nights are passed over, and with none
    /// the nightly runs in full.
    #[test]
    fn last_green_is_the_newest_genuine_green_night() {
        let on_main = |sha: &str| Ok(sha == MAIN);
        let mut api = Api::new("anchor");
        api.write("artifacts.json", &json!({"artifacts": []}));
        assert!(
            last_green(&api.dir, &on_main, NOW)
                .unwrap()
                .unwrap_err()
                .contains("none found")
        );
        // A two-day-old green night is still an anchor (3 days max).
        api.add(art(
            1,
            MUTANTS_ARTIFACT,
            OLD,
            Some((MAIN, NOW - 49 * 3600, true)),
        ));
        let (summary, sha) = last_green(&api.dir, &on_main, NOW).unwrap().unwrap();
        assert_eq!(sha, MAIN);
        assert!(summary.contains("run 1001"), "{summary}");
        // A newer red night is passed over, so is a newer failed one.
        api.add(art(
            2,
            MUTANTS_ARTIFACT,
            FRESH,
            Some((MAIN, NOW - 4800, false)),
        ));
        let mut x = art(
            3,
            MUTANTS_ARTIFACT,
            "2026-12-01T08:10:00Z",
            Some((MAIN, NOW - 4000, true)),
        );
        x.conclusion = "failure";
        api.add(x);
        // A newer forged green one (a workflow_run run) is not a candidate.
        let mut x = art(
            4,
            MUTANTS_ARTIFACT,
            "2026-12-01T08:20:00Z",
            Some((MAIN, NOW - 3000, true)),
        );
        x.event = "workflow_run";
        api.add(x);
        assert!(
            last_green(&api.dir, &on_main, NOW)
                .unwrap()
                .unwrap()
                .0
                .contains("run 1001")
        );
        // A newer genuine green night wins.
        api.add(art(
            5,
            MUTANTS_ARTIFACT,
            "2026-12-01T08:30:00Z",
            Some((MAIN, NOW - 2000, true)),
        ));
        assert!(
            last_green(&api.dir, &on_main, NOW)
                .unwrap()
                .unwrap()
                .0
                .contains("run 1005")
        );
        // Older than 3 days: no anchor (a full run).
        let mut api = Api::new("anchor-old");
        api.add(art(
            1,
            MUTANTS_ARTIFACT,
            "2026-11-20T08:00:00Z",
            Some((MAIN, NOW - 8 * 86400, true)),
        ));
        let e = last_green(&api.dir, &on_main, NOW).unwrap().unwrap_err();
        assert!(e.contains("no green run (1 red or unusable"), "{e}");
        // A commit not on main is never an anchor.
        let mut api = Api::new("anchor-off-main");
        api.add(art(
            1,
            MUTANTS_ARTIFACT,
            FRESH,
            Some((MAIN, NOW - 600, true)),
        ));
        assert!(last_green(&api.dir, &|_| Ok(false), NOW).unwrap().is_err());
        // B1: unreadable data is a hard error (the plan fails), never a
        // quiet full run: a git error, no artifact list, a bad one.
        assert_eq!(
            last_green(&api.dir, &|_| Err("git broke".into()), NOW).unwrap_err(),
            "git broke"
        );
        std::fs::remove_file(api.dir.join("artifacts.json")).unwrap();
        assert!(
            last_green(&api.dir, &on_main, NOW)
                .unwrap_err()
                .contains("no artifact list")
        );
        std::fs::write(api.dir.join("artifacts.json"), "{").unwrap();
        assert!(
            last_green(&api.dir, &on_main, NOW)
                .unwrap_err()
                .contains("bad artifact list")
        );
        // The anchor's age limit is the markers' retention (B1): exactly
        // 72 h is an anchor, one second more is not.
        assert_eq!(ANCHOR_MAX_AGE_SECS, 72 * 3600);
        for (at, ok) in [
            (NOW - ANCHOR_MAX_AGE_SECS, true),
            (NOW - ANCHOR_MAX_AGE_SECS - 1, false),
        ] {
            let mut api = Api::new("anchor-age");
            api.add(art(
                1,
                MUTANTS_ARTIFACT,
                &crate::util::format_utc(at),
                Some((MAIN, at, true)),
            ));
            assert_eq!(
                last_green(&api.dir, &on_main, NOW).unwrap().is_ok(),
                ok,
                "{at}"
            );
        }
    }

    /// B2 (part-C review): a tag named `main` and a re-run both look like
    /// "branch main" to the run API. The marker's ref must be
    /// refs/heads/main, and both the marker and the API must say attempt 1;
    /// the newest RUN (by run id) decides, whatever its upload time; and a
    /// format-1 marker (no ref; what an old workflow file writes) is
    /// refused. For every marker kind.
    #[test]
    fn b2_tag_main_rerun_and_old_format_markers_are_refused() {
        for (name, want) in [
            (NIGHTLY_ARTIFACT, Want::Nightly),
            (MUTANTS_ARTIFACT, Want::Mutants),
            (PR_ARTIFACT, Want::PrHead(MAIN)),
        ] {
            let mut api = Api::new(&format!("b2-{name}"));
            api.add(art(1, name, FRESH, Some((MAIN, NOW - 600, true))));
            assert!(api.check(want).is_ok(), "{name}");
            let good: Value = serde_json::from_str(
                &std::fs::read_to_string(api.dir.join("marker-1.json")).unwrap(),
            )
            .unwrap();
            let run: Value = serde_json::from_str(
                &std::fs::read_to_string(api.dir.join("run-1001.json")).unwrap(),
            )
            .unwrap();
            let marker_with = |k: &str, v: Value| {
                let mut m = good.clone();
                m[k] = v;
                api.write("marker-1.json", &m);
                api.check(want)
            };
            // A tag named main (or any other ref).
            for r in ["refs/tags/main", "refs/heads/mainx", "main", ""] {
                let e = marker_with("ref", json!(r)).unwrap_err();
                assert!(
                    e.ends_with(&format!(
                        "marker is from ref {r:?}, not refs/heads/main; failing closed"
                    )),
                    "{name} {r}: {e}"
                );
            }
            // A re-run: by the marker, or by the API, or no attempt in the API.
            let e = marker_with("run_attempt", json!(2)).unwrap_err();
            assert!(
                e.ends_with("a re-run (attempt 2 by the marker, 1 by the API): only attempt 1 counts; dispatch a new run; failing closed"),
                "{e}"
            );
            api.write("marker-1.json", &good);
            for (attempt, shown) in [(json!(2), "2"), (Value::Null, "none")] {
                let mut r = run.clone();
                r["run_attempt"] = attempt;
                api.write("run-1001.json", &r);
                let e = api.check(want).unwrap_err();
                assert!(
                    e.contains(&format!("(attempt 1 by the marker, {shown} by the API)")),
                    "{e}"
                );
            }
            api.write("run-1001.json", &run);
            assert!(api.check(want).is_ok());
            // Format 1 (no ref, no attempt): unreadable, so refused (a PR
            // marker that cannot be read is no marker for the head at all).
            let mut old = good.clone();
            let o = old.as_object_mut().unwrap();
            o.remove("ref");
            o.remove("run_attempt");
            api.write("marker-1.json", &old);
            let e = api.check(want).unwrap_err();
            let why = if name == PR_ARTIFACT {
                "none found"
            } else {
                "no readable marker"
            };
            assert!(e.contains(why), "{name}: {e}");
            // The same fields with format 1 are refused by the format check.
            let mut f1 = good.clone();
            f1["format"] = json!(if name == MUTANTS_ARTIFACT {
                "mutants-nightly/1"
            } else {
                "rinzler-last-run/1"
            });
            api.write("marker-1.json", &f1);
            assert!(api.check(want).unwrap_err().contains("marker format"));
        }
        assert_eq!(MARKER_FORMAT, "rinzler-last-run/2");
        assert_eq!(MUTANTS_FORMAT, "mutants-nightly/2");
        // The newest run decides by run id: an artifact uploaded later by an
        // older run (a slow run, or one re-run for an old commit) does not
        // displace a newer run's red verdict, and does not hide it either.
        let mut api = Api::new("b2-order");
        api.add(art(
            5,
            MUTANTS_ARTIFACT,
            FRESH,
            Some((MAIN, NOW - 600, false)),
        ));
        api.add(art(
            4,
            MUTANTS_ARTIFACT,
            "2026-12-01T09:10:00Z",
            Some((MAIN, NOW - 60, true)),
        ));
        let e = api.check(Want::Mutants).unwrap_err();
        assert!(
            e.contains("run 1005: last nightly mutants run did not pass"),
            "{e}"
        );
        // And the newest green run is the anchor even if uploaded first.
        let mut api = Api::new("b2-order-green");
        api.add(art(
            5,
            MUTANTS_ARTIFACT,
            FRESH,
            Some((MAIN, NOW - 600, true)),
        ));
        api.add(art(
            4,
            MUTANTS_ARTIFACT,
            "2026-12-01T09:10:00Z",
            Some((MAIN, NOW - 60, true)),
        ));
        assert!(api.check(Want::Mutants).unwrap().contains("run 1005"));
    }

    /// S1 (part-C review): the newest completed RUN of the workflow on main
    /// decides, even when it uploaded no marker (a red or cancelled night
    /// that died before its verdict); runs that are not main's genuine runs
    /// (a fork, a push, another file, another event, not completed, a commit
    /// off main) never do; no run list is a hard failure. Not for PR heads,
    /// not for the anchor.
    #[test]
    fn s1_the_newest_completed_run_decides_even_without_a_marker() {
        for (name, want, wf) in [
            (NIGHTLY_ARTIFACT, Want::Nightly, WORKFLOW),
            (MUTANTS_ARTIFACT, Want::Mutants, MUTANTS_WORKFLOW),
        ] {
            let mut api = Api::new(&format!("s1-{name}"));
            api.add(art(1, name, FRESH, Some((MAIN, NOW - 4800, true))));
            assert!(api.check(want).is_ok());
            let run = |id: u64, conclusion: &str| {
                json!({"id": id, "path": wf, "event": "schedule", "head_branch": "main",
                    "head_sha": MAIN, "status": "completed", "conclusion": conclusion,
                    "run_attempt": 1, "repository": {"id": 5}, "head_repository": {"id": 5}})
            };
            // Look-alike newer runs without artifacts do not decide.
            let mut runs = api.runs.clone();
            for edit in [
                &(|r: &mut Value| r["head_repository"]["id"] = json!(99)) as &dyn Fn(&mut Value),
                &|r: &mut Value| r["event"] = json!("workflow_run"),
                &|r: &mut Value| r["path"] = json!(PR_WORKFLOW),
                &|r: &mut Value| r["head_branch"] = json!("wip/x"),
                &|r: &mut Value| r["status"] = json!("in_progress"),
                &|r: &mut Value| r["head_sha"] = json!(PR),
                &|r: &mut Value| r["repository"] = json!({}),
            ] {
                let mut r = run(1500, "failure");
                edit(&mut r);
                runs.push(r);
                api.write("runs.json", &json!({"workflow_runs": runs}));
                assert!(api.check(want).is_ok(), "{name}: {runs:?}");
                runs.pop();
            }
            // A newer genuine run that left no marker blocks, whatever its
            // conclusion (red, cancelled, even success).
            for conclusion in ["failure", "cancelled", "success"] {
                runs.push(run(1500, conclusion));
                api.write("runs.json", &json!({"workflow_runs": runs}));
                assert_eq!(
                    api.check(want).unwrap_err(),
                    format!(
                        "{}: the newest completed run 1500 of main's {wf} left no {name} marker (it failed or was cancelled before its verdict); failing closed",
                        if name == MUTANTS_ARTIFACT {
                            "the nightly mutants run on main"
                        } else {
                            "the nightly RINZLER run on main"
                        }
                    )
                );
                runs.pop();
            }
            // An older run in the list changes nothing; neither does a run
            // without an id.
            runs.push(run(900, "failure"));
            let mut noid = run(1600, "failure");
            noid.as_object_mut().unwrap().remove("id");
            runs.push(noid);
            api.write("runs.json", &json!({"workflow_runs": runs}));
            assert!(api.check(want).is_ok());
            // No artifacts at all but a genuine run: blocked by name.
            let mut empty = Api::new(&format!("s1-empty-{name}"));
            empty.write("artifacts.json", &json!({"artifacts": []}));
            empty.runs.push(run(1500, "failure"));
            empty.write("runs.json", &json!({"workflow_runs": empty.runs}));
            assert!(
                empty
                    .check(want)
                    .unwrap_err()
                    .contains("newest completed run 1500")
            );
            // The run list is required (fail closed) and must parse.
            std::fs::remove_file(api.dir.join("runs.json")).unwrap();
            assert_eq!(
                api.check(want).unwrap_err(),
                format!("{wf}: no run list (runs.json); failing closed")
            );
            for bad in ["{", "{}", r#"{"workflow_runs": 1}"#] {
                std::fs::write(api.dir.join("runs.json"), bad).unwrap();
                assert_eq!(api.check(want).unwrap_err(), format!("{wf}: bad run list"));
            }
            // The anchor does not need it.
            if want == Want::Mutants {
                assert!(
                    last_green(&api.dir, &|sha| Ok(sha == MAIN), NOW)
                        .unwrap()
                        .is_ok()
                );
            }
        }
        // A PR head does not read it either.
        let mut api = Api::new("s1-pr");
        api.add(art(1, PR_ARTIFACT, FRESH, Some((PR, NOW - 600, true))));
        std::fs::remove_file(api.dir.join("runs.json")).unwrap();
        assert!(api.check(Want::PrHead(PR)).is_ok());
    }

    /// B1: the anchor never assumes a marker older than the workflows keep
    /// it: every marker artifact is kept exactly MARKER_RETENTION_DAYS.
    #[test]
    fn marker_retention_matches_the_anchor_age() {
        assert_eq!(ANCHOR_MAX_AGE_SECS, MARKER_RETENTION_DAYS * 86400);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (wf, name) in [
            (MUTANTS_WORKFLOW, MUTANTS_ARTIFACT),
            (WORKFLOW, NIGHTLY_ARTIFACT),
            (PR_WORKFLOW, PR_ARTIFACT),
        ] {
            let text = std::fs::read_to_string(root.join(wf)).unwrap();
            let at = text.find(&format!("name: {name}\n")).unwrap();
            let rest = &text[at..];
            let line = rest
                .lines()
                .find(|l| l.trim_start().starts_with("retention-days:"))
                .unwrap();
            assert_eq!(
                line.trim(),
                format!("retention-days: {MARKER_RETENTION_DAYS}"),
                "{wf}"
            );
        }
    }

    #[test]
    fn staleness() {
        let now = NOW;
        assert!(check_stale(&marker("abc", now - 3600, true), now, MAX_AGE_SECS, None).is_ok());
        assert!(
            check_stale(
                &marker("abc", now - 37 * 3600, true),
                now,
                MAX_AGE_SECS,
                None
            )
            .is_err()
        );
        assert!(check_stale(&marker("abc", now + 3600, true), now, MAX_AGE_SECS, None).is_err());
        assert!(check_stale(&marker("abc", now - 60, false), now, MAX_AGE_SECS, None).is_err());
        assert!(
            check_stale(
                &marker("abc", now - 60, true),
                now,
                MAX_AGE_SECS,
                Some("def")
            )
            .is_err()
        );
        let mut m = marker("abc", now - 60, true);
        m.format = "x".into();
        assert!(check_stale(&m, now, MAX_AGE_SECS, None).is_err());
    }

    struct Api {
        dir: std::path::PathBuf,
        artifacts: Vec<Value>,
        /// The workflow runs list (`runs.json`, S1): every added run.
        runs: Vec<Value>,
    }

    /// One artifact and its run, as the API shows them.
    struct Art<'a> {
        id: u64,
        name: &'a str,
        created: &'a str,
        event: &'a str,
        path: &'a str,
        fork: bool,
        conclusion: &'a str,
        /// (sha, finished_at, ok); run id and event follow the run.
        marker: Option<(&'a str, i64, bool)>,
    }

    fn art<'a>(
        id: u64,
        name: &'a str,
        created: &'a str,
        marker: Option<(&'a str, i64, bool)>,
    ) -> Art<'a> {
        let (event, path) = if name == PR_ARTIFACT {
            ("workflow_dispatch", PR_WORKFLOW)
        } else if name == MUTANTS_ARTIFACT {
            ("schedule", MUTANTS_WORKFLOW)
        } else {
            ("schedule", WORKFLOW)
        };
        Art {
            id,
            name,
            created,
            event,
            path,
            fork: false,
            conclusion: "success",
            marker,
        }
    }

    impl Api {
        fn new(tag: &str) -> Api {
            let dir =
                std::env::temp_dir().join(format!("flynn-rinzler-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let api = Api {
                dir,
                artifacts: vec![],
                runs: vec![],
            };
            api.write("runs.json", &json!({"workflow_runs": []}));
            api
        }

        fn write(&self, f: &str, v: &Value) {
            std::fs::write(self.dir.join(f), v.to_string()).unwrap();
        }

        fn add(&mut self, x: Art) {
            let rid = x.id + 1000;
            let head_repo = if x.fork { 99 } else { 5 };
            self.artifacts.push(
                json!({"id": x.id, "name": x.name, "expired": false, "created_at": x.created,
                "workflow_run": {"id": rid, "repository_id": 5, "head_repository_id": head_repo,
                    "head_branch": "main", "head_sha": MAIN}}),
            );
            let run = json!({"id": rid, "path": x.path, "event": x.event, "head_branch": "main",
                "head_sha": MAIN, "status": "completed", "conclusion": x.conclusion,
                "run_attempt": 1,
                "repository": {"id": 5}, "head_repository": {"id": head_repo}});
            self.write(&format!("run-{rid}.json"), &run);
            self.runs.push(run);
            self.write("runs.json", &json!({"workflow_runs": self.runs}));
            self.write(
                &format!("run-{rid}-artifacts.json"),
                &json!({"artifacts": [{"name": x.name}, {"name": "other"}]}),
            );
            if let Some((sha, at, ok)) = x.marker {
                let v = if x.name == MUTANTS_ARTIFACT {
                    let mut m = mutants_marker(sha, at, ok);
                    m.run_id = rid;
                    m.event = x.event.into();
                    serde_json::to_value(&m).unwrap()
                } else {
                    let mut m = marker(sha, at, ok);
                    m.run_id = rid;
                    m.event = x.event.into();
                    serde_json::to_value(&m).unwrap()
                };
                self.write(&format!("marker-{}.json", x.id), &v);
            }
            self.write("artifacts.json", &json!({"artifacts": self.artifacts}));
        }

        fn check(&self, want: Want) -> Result<String, String> {
            verify_api_dir(&self.dir, want, &|sha| Ok(sha == MAIN), &|_| Ok(true), NOW)
        }
    }

    impl Drop for Api {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const FRESH: &str = "2026-12-01T08:00:00Z";
    const OLD: &str = "2026-11-29T08:00:00Z";

    /// D-035 B: the newest main RINZLER run must exist, be fresh and green.
    #[test]
    fn staleness_boundaries() {
        let now = 1_796_119_200;
        let max = 36 * 3600;
        // Exactly max old is still fresh; one second more is stale.
        assert!(check_stale(&marker("abc", now - max, true), now, max, None).is_ok());
        let e = check_stale(&marker("abc", now - max - 1, true), now, max, None).unwrap_err();
        assert!(e.contains("stale: 36h old (max 36h)"), "{e}");
        // Up to 300 s of clock skew into the future is tolerated.
        assert!(check_stale(&marker("abc", now + 300, true), now, max, None).is_ok());
        assert!(check_stale(&marker("abc", now + 200, true), now, max, None).is_ok());
        let e = check_stale(&marker("abc", now + 301, true), now, max, None).unwrap_err();
        assert_eq!(e, "marker is from the future");
    }

    #[test]
    fn staleness_messages() {
        let now = 1_796_119_200;
        let mut m = marker("abc", now - 7200, true);
        m.score.entries = 5;
        m.score.caught = 4;
        assert_eq!(
            check_stale(&m, now, 36 * 3600, None).unwrap(),
            "last RINZLER run 2h old, 5 entries, 4 caught"
        );
        assert_eq!(
            check_stale(&m, now, 36 * 3600, Some("abc")).unwrap(),
            "last RINZLER run 2h old, 5 entries, 4 caught"
        );
        let e = check_stale(&m, now, 36 * 3600, Some("def")).unwrap_err();
        assert_eq!(e, "last RINZLER run was for abc, not def");
        let e = check_stale(&marker("abc", now - 60, false), now, 36 * 3600, None).unwrap_err();
        assert_eq!(e, "last RINZLER run did not pass");
        let mut bad = marker("abc", now, true);
        bad.format = "x".into();
        let e = check_stale(&bad, now, 36 * 3600, None).unwrap_err();
        assert!(e.starts_with("marker format \"x\""), "{e}");
    }

    #[test]
    fn nightly_marker_fails_closed() {
        let mut api = Api::new("nightly");
        assert!(api.check(Want::Nightly).is_err(), "no data at all");
        api.write("artifacts.json", &json!({"artifacts": []}));
        assert!(api.check(Want::Nightly).unwrap_err().contains("none found"));
        // Stale.
        api.add(art(
            1,
            NIGHTLY_ARTIFACT,
            OLD,
            Some((MAIN, NOW - 49 * 3600, true)),
        ));
        assert!(api.check(Want::Nightly).unwrap_err().contains("old"));
        // A fresh green one wins.
        api.add(art(
            2,
            NIGHTLY_ARTIFACT,
            FRESH,
            Some((MAIN, NOW - 4800, true)),
        ));
        assert!(api.check(Want::Nightly).is_ok());
        // Newer look-alikes are not candidates: a workflow_run run, a
        // pull_request run, another workflow (rinzler-pr.yml included), a
        // fork. (A push run of another branch fails the branch filters.)
        for (id, event, path, fork) in [
            (3, "workflow_run", WORKFLOW, false),
            (4, "pull_request", WORKFLOW, false),
            (5, "workflow_dispatch", PR_WORKFLOW, false),
            (6, "schedule", ".github/workflows/evidence.yml", false),
            (7, "schedule", WORKFLOW, true),
        ] {
            let mut x = art(
                id,
                NIGHTLY_ARTIFACT,
                "2026-12-01T09:00:00Z",
                Some((MAIN, NOW - 600, false)),
            );
            (x.event, x.path, x.fork) = (event, path, fork);
            api.add(x);
        }
        assert!(api.check(Want::Nightly).is_ok());
        // A newer genuine run that failed blocks, whatever its marker says.
        let mut x = art(
            8,
            NIGHTLY_ARTIFACT,
            "2026-12-01T09:05:00Z",
            Some((MAIN, NOW - 500, true)),
        );
        x.conclusion = "failure";
        api.add(x);
        assert!(
            api.check(Want::Nightly)
                .unwrap_err()
                .contains("not success")
        );
        // A newer red marker blocks.
        api.add(art(
            9,
            NIGHTLY_ARTIFACT,
            "2026-12-01T09:06:00Z",
            Some((MAIN, NOW - 400, false)),
        ));
        assert!(
            api.check(Want::Nightly)
                .unwrap_err()
                .contains("did not pass")
        );
        // The newest genuine run without a marker fails closed.
        api.add(art(10, NIGHTLY_ARTIFACT, "2026-12-01T09:07:00Z", None));
        assert!(
            api.check(Want::Nightly)
                .unwrap_err()
                .contains("no readable marker")
        );
    }

    /// Review-2 P4: a marker is tied to its own run: run id and event must
    /// match, the run must hold exactly one artifact of that name, and the
    /// API's run id must be the artifact's.
    #[test]
    fn marker_must_belong_to_its_run() {
        let mut api = Api::new("own");
        api.add(art(
            1,
            NIGHTLY_ARTIFACT,
            FRESH,
            Some((MAIN, NOW - 600, true)),
        ));
        assert!(api.check(Want::Nightly).is_ok());
        // A marker copied from another run.
        let mut m = marker(MAIN, NOW - 600, true);
        m.run_id = 77;
        m.event = "schedule".into();
        api.write("marker-1.json", &serde_json::to_value(&m).unwrap());
        assert!(
            api.check(Want::Nightly)
                .unwrap_err()
                .contains("marker names run 77")
        );
        m.run_id = 1001;
        m.event = "workflow_dispatch".into();
        api.write("marker-1.json", &serde_json::to_value(&m).unwrap());
        assert!(api.check(Want::Nightly).is_err());
        m.event = "schedule".into();
        api.write("marker-1.json", &serde_json::to_value(&m).unwrap());
        assert!(api.check(Want::Nightly).is_ok());
        // Two artifacts of the name in one run.
        api.write(
            "run-1001-artifacts.json",
            &json!({"artifacts": [{"name": NIGHTLY_ARTIFACT}, {"name": NIGHTLY_ARTIFACT}]}),
        );
        assert!(
            api.check(Want::Nightly)
                .unwrap_err()
                .contains("exactly one")
        );
        api.write("run-1001-artifacts.json", &json!({"artifacts": []}));
        assert!(
            api.check(Want::Nightly)
                .unwrap_err()
                .contains("exactly one")
        );
        api.write(
            "run-1001-artifacts.json",
            &json!({"artifacts": [{"name": NIGHTLY_ARTIFACT}]}),
        );
        assert!(api.check(Want::Nightly).is_ok());
        // The run file must be the artifact's run, and completed.
        let run: Value =
            serde_json::from_str(&std::fs::read_to_string(api.dir.join("run-1001.json")).unwrap())
                .unwrap();
        // (Run 1001 is still main's newest completed run in runs.json, so
        // S1 names it as the run without a usable marker.)
        let no_marker = "the newest completed run 1001 of main's .github/workflows/rinzler.yml left no rinzler-last-run marker";
        let mut other = run.clone();
        other["id"] = json!(55);
        api.write("run-1001.json", &other);
        assert!(api.check(Want::Nightly).unwrap_err().contains(no_marker));
        let mut running = run.clone();
        running["status"] = json!("in_progress");
        api.write("run-1001.json", &running);
        assert!(api.check(Want::Nightly).unwrap_err().contains(no_marker));
        api.write("runs.json", &json!({"workflow_runs": []}));
        assert!(api.check(Want::Nightly).unwrap_err().contains("none found"));
    }

    /// Judge round 1 (mutants): each candidate filter on its own, the
    /// skipped count, the PR head match, and the artifact age bounds.
    #[test]
    fn candidate_filters_counts_and_age_bounds_are_exact() {
        assert_eq!(MAX_MARKER, 65_536);
        let green = |api: &mut Api| {
            api.add(art(
                1,
                NIGHTLY_ARTIFACT,
                FRESH,
                Some((MAIN, NOW - 600, true)),
            ))
        };
        // A newer red artifact that one filter alone must exclude.
        let newer_red = |api: &mut Api, edit: &dyn Fn(&mut Value)| {
            api.add(art(
                2,
                NIGHTLY_ARTIFACT,
                "2026-12-01T09:00:00Z",
                Some((MAIN, NOW - 300, false)),
            ));
            let a = api.artifacts.last_mut().unwrap();
            edit(a);
            api.write("artifacts.json", &json!({"artifacts": api.artifacts}));
            // Only the artifact is a look-alike here: its run is not one of
            // main's completed runs (else S1 would let it decide).
            api.runs.pop();
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
        };
        for (tag, edit) in [
            (
                "expired",
                &(|a: &mut Value| a["expired"] = json!(true)) as &dyn Fn(&mut Value),
            ),
            ("branch", &|a: &mut Value| {
                a["workflow_run"]["head_branch"] = json!("dev")
            }),
            ("no-repo", &|a: &mut Value| {
                let w = a["workflow_run"].as_object_mut().unwrap();
                w.remove("repository_id");
                w.remove("head_repository_id");
            }),
            ("fork", &|a: &mut Value| {
                a["workflow_run"]["head_repository_id"] = json!(99)
            }),
        ] {
            let mut api = Api::new(&format!("filter-{tag}"));
            green(&mut api);
            newer_red(&mut api, edit);
            assert!(api.check(Want::Nightly).is_ok(), "{tag}");
        }
        // The count of skipped artifacts: no ids, no run file, not genuine.
        let mut api = Api::new("skipped");
        api.add(art(1, NIGHTLY_ARTIFACT, FRESH, None));
        api.artifacts[0]["workflow_run"]
            .as_object_mut()
            .unwrap()
            .remove("id");
        api.add(art(2, NIGHTLY_ARTIFACT, FRESH, None));
        std::fs::remove_file(api.dir.join("run-1002.json")).unwrap();
        let mut x = art(3, NIGHTLY_ARTIFACT, FRESH, None);
        x.event = "workflow_run";
        api.add(x);
        // (No genuine run listed: S1 has no newest run to name.)
        api.write("runs.json", &json!({"workflow_runs": []}));
        let e = api.check(Want::Nightly).unwrap_err();
        assert!(e.contains("none found (3 artifact(s)"), "{e}");
        // A newer marker for another head is passed over, not judged.
        let mut api = Api::new("other-head");
        api.add(art(1, PR_ARTIFACT, FRESH, Some((PR, NOW - 600, true))));
        api.add(art(
            2,
            PR_ARTIFACT,
            "2026-12-01T09:00:00Z",
            Some((MAIN, NOW - 300, true)),
        ));
        assert!(api.check(Want::PrHead(PR)).is_ok());
        // The artifact's age: exactly 36 h and 300 s ahead are accepted.
        for (at, ok) in [
            (NOW - MAX_AGE_SECS, true),
            (NOW - MAX_AGE_SECS - 1, false),
            (NOW, true),
            (NOW + 300, true),
            (NOW + 301, false),
        ] {
            let mut api = Api::new("age");
            let created = crate::util::format_utc(at);
            api.add(art(
                1,
                NIGHTLY_ARTIFACT,
                &created,
                Some((MAIN, NOW - 60, true)),
            ));
            assert_eq!(api.check(Want::Nightly).is_ok(), ok, "{at}");
        }
    }

    /// Judge round 1 (mutants): read_capped refuses a link (even to a small
    /// file) and anything over its cap, and reads exactly the cap.
    #[test]
    fn read_capped_bounds() {
        let api = Api::new("capped");
        let f = api.dir.join("f.json");
        std::fs::write(&f, "12345").unwrap();
        assert_eq!(read_capped(&f, 5), Ok(Some("12345".into())));
        assert!(read_capped(&f, 4).is_err());
        let l = api.dir.join("l.json");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(read_capped(&l, 1 << 20).is_err());
        assert_eq!(read_capped(&api.dir.join("none.json"), 5), Ok(None));
    }

    /// R7 (review-2 J-12.a): a PR that changes the judge needs a green
    /// RINZLER run of main's rinzler-pr.yml over exactly its head.
    #[test]
    fn pr_marker_must_match_the_head() {
        let mut api = Api::new("pr");
        api.write("artifacts.json", &json!({"artifacts": []}));
        assert!(
            api.check(Want::PrHead(PR))
                .unwrap_err()
                .contains("none found")
        );
        // A marker for another head does not count.
        api.add(art(1, PR_ARTIFACT, FRESH, Some((MAIN, NOW - 600, true))));
        assert!(api.check(Want::PrHead(PR)).is_err());
        // The PR marker name from the nightly workflow does not count.
        let mut x = art(2, PR_ARTIFACT, FRESH, Some((PR, NOW - 600, true)));
        (x.event, x.path) = ("workflow_dispatch", WORKFLOW);
        api.add(x);
        assert!(api.check(Want::PrHead(PR)).is_err());
        // Red for this head: blocked.
        api.add(art(
            3,
            PR_ARTIFACT,
            "2026-12-01T08:30:00Z",
            Some((PR, NOW - 500, false)),
        ));
        assert!(
            api.check(Want::PrHead(PR))
                .unwrap_err()
                .contains("did not pass")
        );
        // Green and newer for this head: ok.
        api.add(art(
            4,
            PR_ARTIFACT,
            "2026-12-01T08:40:00Z",
            Some((PR, NOW - 400, true)),
        ));
        assert!(api.check(Want::PrHead(PR)).is_ok());
        // A push-event artifact is not a dispatch of main's workflow for a PR.
        let mut x = art(
            5,
            PR_ARTIFACT,
            "2026-12-01T08:50:00Z",
            Some((PR, NOW - 300, false)),
        );
        x.event = "push";
        api.add(x);
        assert!(api.check(Want::PrHead(PR)).is_ok());
        // Review F9: main's zoo/ changed since that run: blocked; the
        // nightly is not affected by this check.
        let e = verify_api_dir(
            &api.dir,
            Want::PrHead(PR),
            &|sha| Ok(sha == MAIN),
            &|_| Ok(false),
            NOW,
        )
        .unwrap_err();
        assert!(e.contains("differs from main's zoo/ now"), "{e}");
        let e = verify_api_dir(
            &api.dir,
            Want::PrHead(PR),
            &|sha| Ok(sha == MAIN),
            &|_| Err("git".into()),
            NOW,
        )
        .unwrap_err();
        assert_eq!(e, "git");
    }

    const TIP: &str = "cccccccccccccccccccccccccccccccccccccccc";

    /// [`verify_main`] over `api` with main at `tip`; `changed` is what
    /// main changed since MAIN (the only marker commit in these tests).
    fn by_content(
        api: &Api,
        want: Want,
        tip: &str,
        changed: Option<&str>,
    ) -> Result<String, String> {
        let ch = |sha: &str| -> Result<Option<String>, String> {
            assert_eq!(sha, MAIN, "asked about the marker's commit only");
            Ok(changed.map(String::from))
        };
        let content = Content {
            tip,
            changed_since: &ch,
        };
        verify_main(&api.dir, want, &|sha| Ok(sha == MAIN), &content, NOW)
    }

    fn green_at(api: &mut Api, name: &str, at: i64) {
        api.add(art(
            1,
            name,
            &crate::util::format_utc(at),
            Some((MAIN, at, true)),
        ));
    }

    /// D-127: a main marker passes when
    /// it ran at main's tip or nothing it depends on changed since, however
    /// old (up to as long as a marker is kept); a change that matters
    /// blocks, naming the run of the tip to wait for.
    #[test]
    fn main_markers_are_fresh_by_content_not_by_age() {
        for (want, name, wf) in [
            (Want::Nightly, NIGHTLY_ARTIFACT, WORKFLOW),
            (Want::Mutants, MUTANTS_ARTIFACT, MUTANTS_WORKFLOW),
        ] {
            let mut api = Api::new("content");
            api.write("artifacts.json", &json!({"artifacts": []}));
            let e = by_content(&api, want, TIP, None).unwrap_err();
            assert!(
                e.ends_with(&format!(
                    "none found (0 artifact(s) not from a completed run of main's {wf}); no run of {wf} on main's tip {TIP} is queued or running: it starts on every push to main, else dispatch it on main; failing closed"
                )),
                "{e}"
            );
            // 49 h old: the age rule refused it; by content it passes.
            green_at(&mut api, name, NOW - 49 * 3600);
            assert!(api.check(want).unwrap_err().contains("old (max 36h)"));
            let ok = by_content(&api, want, MAIN, Some("x changed")).unwrap();
            assert!(
                ok.starts_with(&format!(
                    "{} run 1001: ",
                    match want {
                        Want::Nightly => "the nightly RINZLER run on main:",
                        _ => "the nightly mutants run on main:",
                    }
                )),
                "{ok}"
            );
            assert!(ok.ends_with("; it ran at main's tip"), "{ok}");
            let ok = by_content(&api, want, TIP, None).unwrap();
            assert!(
                ok.ends_with(&format!(
                    "; nothing it depends on changed from {MAIN} to main's tip {TIP}"
                )),
                "{ok}"
            );
            // Main changed something it depends on: blocked.
            let e = by_content(&api, want, TIP, Some("2 path(s) changed")).unwrap_err();
            assert!(
                e.contains(&format!(
                    "run 1001: it ran at {MAIN}, and main changed since (2 path(s) changed); no run of {wf} on main's tip {TIP} is queued or running"
                )) && e.ends_with("; failing closed"),
                "{e}"
            );
            // ... naming the run of the tip that is running.
            api.write(
                "runs-live.json",
                &json!({"workflow_runs": [{"id": 77, "path": wf, "head_branch": "main",
                    "head_sha": TIP, "status": "in_progress",
                    "repository": {"id": 5}, "head_repository": {"id": 5}}]}),
            );
            let e = by_content(&api, want, TIP, Some("y")).unwrap_err();
            assert!(
                e.contains(&format!(
                    "(y); waiting for run 77 of {wf} on main's tip {TIP} (in_progress); failing closed"
                )),
                "{e}"
            );
            // A git error is an error, never "fresh".
            let err = |_: &str| -> Result<Option<String>, String> { Err("git".into()) };
            let c = Content {
                tip: TIP,
                changed_since: &err,
            };
            assert_eq!(
                verify_main(&api.dir, want, &|sha| Ok(sha == MAIN), &c, NOW),
                Err("git".into())
            );
            // A red marker blocks even at the tip.
            let mut red = Api::new("content-red");
            red.add(art(1, name, FRESH, Some((MAIN, NOW - 4800, false))));
            assert!(
                by_content(&red, want, MAIN, None)
                    .unwrap_err()
                    .contains("did not pass")
            );
        }
        assert_eq!(
            by_content(&Api::new("content-pr"), Want::PrHead(PR), MAIN, None),
            Err("a PR marker is not judged by content".into())
        );
    }

    /// The age bound (artifact and marker clock), and the transition:
    /// a marker at most 36 h old passes although main changed since, until
    /// the push-to-main runs are on main.
    #[test]
    fn main_marker_bounds_are_exact() {
        assert_eq!(ANCHOR_MAX_AGE_SECS, 259_200);
        for (at, ok) in [
            (NOW - ANCHOR_MAX_AGE_SECS, true),
            (NOW - ANCHOR_MAX_AGE_SECS - 1, false),
        ] {
            let mut api = Api::new("keep");
            green_at(&mut api, MUTANTS_ARTIFACT, at);
            assert_eq!(
                by_content(&api, Want::Mutants, MAIN, None).is_ok(),
                ok,
                "{at}"
            );
        }
        // Artifact clock and marker clock, each on its own.
        for (created, finished, ok) in [
            (NOW - MAX_AGE_SECS, NOW - MAX_AGE_SECS, true),
            (NOW - MAX_AGE_SECS - 1, NOW - 60, false),
            (NOW - 60, NOW - MAX_AGE_SECS - 1, false),
        ] {
            let mut api = Api::new("transition");
            api.add(art(
                1,
                NIGHTLY_ARTIFACT,
                &crate::util::format_utc(created),
                Some((MAIN, finished, true)),
            ));
            let r = by_content(&api, Want::Nightly, TIP, Some("z"));
            assert_eq!(r.is_ok(), ok, "{created} {finished}: {r:?}");
            if let Ok(s) = r {
                assert!(
                    s.ends_with(&format!(
                        "; since {MAIN}: z; passed by the 36h rule until this workflow runs on every push to main"
                    )),
                    "{s}"
                );
            }
        }
    }

    /// A push run on main runs main's code: accepted for both main markers,
    /// never for the PR marker; a push run of another branch never counts.
    #[test]
    fn push_runs_on_main_count_for_main_markers_only() {
        for (want, name) in [
            (Want::Nightly, NIGHTLY_ARTIFACT),
            (Want::Mutants, MUTANTS_ARTIFACT),
        ] {
            let mut api = Api::new("push");
            let mut x = art(1, name, FRESH, Some((MAIN, NOW - 600, true)));
            x.event = "push";
            api.add(x);
            assert!(api.check(want).is_ok());
            assert!(by_content(&api, want, MAIN, None).is_ok());
            // The run itself on another branch: not genuine (and not in
            // the S1 list either).
            api.runs[0]["head_branch"] = json!("wip/x");
            api.write("run-1001.json", &api.runs[0]);
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
            assert!(
                by_content(&api, want, MAIN, None)
                    .unwrap_err()
                    .contains("none found (1 artifact(s)")
            );
        }
        let mut api = Api::new("push-pr");
        let mut x = art(1, PR_ARTIFACT, FRESH, Some((PR, NOW - 600, true)));
        x.event = "push";
        api.add(x);
        assert!(api.check(Want::PrHead(PR)).is_err());
    }

    /// `runs.json` only names a run: the newest queued or running run of
    /// this workflow on main at the tip, from this repository.
    #[test]
    fn waiting_names_only_a_live_run_of_the_tip() {
        let api = Api::new("waiting");
        let none = format!(
            "no run of {WORKFLOW} on main's tip {TIP} is queued or running: it starts on every push to main, else dispatch it on main"
        );
        assert_eq!(waiting(&api.dir, WORKFLOW, TIP), none);
        api.write("runs-live.json", &json!("not runs"));
        assert_eq!(waiting(&api.dir, WORKFLOW, TIP), none);
        let run = json!({"id": 9, "path": WORKFLOW, "head_branch": "main", "head_sha": TIP,
            "status": "queued", "repository": {"id": 5}, "head_repository": {"id": 5}});
        let edits: [(&str, Value); 8] = [
            ("path", json!(MUTANTS_WORKFLOW)),
            ("head_branch", json!("dev")),
            ("head_sha", json!(MAIN)),
            ("status", json!("completed")),
            ("status", Value::Null),
            ("repository", json!({})),
            ("head_repository", json!({"id": 99})),
            ("id", Value::Null),
        ];
        for (k, v) in edits {
            let mut r = run.clone();
            r[k] = v;
            api.write("runs-live.json", &json!({"workflow_runs": [r]}));
            assert_eq!(waiting(&api.dir, WORKFLOW, TIP), none, "{k}");
        }
        let mut done = run.clone();
        done["id"] = json!(8);
        done["status"] = json!("completed");
        api.write("runs-live.json", &json!({"workflow_runs": [done, run]}));
        assert_eq!(
            waiting(&api.dir, WORKFLOW, TIP),
            format!("waiting for run 9 of {WORKFLOW} on main's tip {TIP} (queued)")
        );
    }

    #[test]
    fn name_paths_shows_five_then_a_count() {
        let p = |n: usize| (0..n).map(|i| format!("p{i}")).collect::<Vec<_>>();
        assert_eq!(name_paths(&[]), "");
        assert_eq!(name_paths(&p(1)), "p0");
        assert_eq!(name_paths(&p(5)), "p0, p1, p2, p3, p4");
        assert_eq!(name_paths(&p(6)), "p0, p1, p2, p3, p4 (+1 more)");
        assert_eq!(name_paths(&p(8)), "p0, p1, p2, p3, p4 (+3 more)");
        let long = "a".repeat(121);
        assert_eq!(name_paths(&[long]), format!("{}…", "a".repeat(120)));
    }

    /// D-127 review: a cancelled run (a pending run GitHub replaced, or one
    /// cancelled in progress, with or without a marker) never decides by
    /// content: an older green run speaks for main only if nothing it
    /// depends on changed since; else the PR waits, told what for. A run
    /// that failed without a marker still blocks, now with the waiting text.
    #[test]
    fn cancelled_runs_never_decide_by_content() {
        for (want, name, wf) in [
            (Want::Nightly, NIGHTLY_ARTIFACT, WORKFLOW),
            (Want::Mutants, MUTANTS_ARTIFACT, MUTANTS_WORKFLOW),
        ] {
            let mut api = Api::new("cancel");
            // 49 h old: past the step-1 transition window, inside the content
            // bound.
            api.add(art(1, name, OLD, Some((MAIN, NOW - 49 * 3600, true))));
            let run = |id: u64, conclusion: &str| {
                json!({"id": id, "path": wf, "event": "push", "head_branch": "main",
                    "head_sha": MAIN, "status": "completed", "conclusion": conclusion,
                    "run_attempt": 1, "repository": {"id": 5}, "head_repository": {"id": 5}})
            };
            // A newer replaced (cancelled) run without a marker.
            let mut runs = api.runs.clone();
            runs.push(run(1500, "cancelled"));
            api.write("runs.json", &json!({"workflow_runs": runs}));
            let ok = by_content(&api, want, TIP, None).unwrap();
            assert!(ok.contains("run 1001: "), "{ok}");
            let e = by_content(&api, want, TIP, Some("x")).unwrap_err();
            assert!(
                e.contains(&format!(
                    "run 1001: it ran at {MAIN}, and main changed since (x); no run of {wf} on main's tip {TIP} is queued or running"
                )),
                "{e}"
            );
            // Without content (the PR-era check) S1 still blocks on it.
            assert!(
                api.check(want)
                    .unwrap_err()
                    .contains("newest completed run 1500")
            );
            // A newer failed run without a marker blocks, with the waiting text.
            runs.push(run(1600, "failure"));
            api.write("runs.json", &json!({"workflow_runs": runs}));
            let e = by_content(&api, want, TIP, None).unwrap_err();
            assert!(
                e.ends_with(&format!(
                    "the newest completed run 1600 of main's {wf} left no {name} marker (it failed or was cancelled before its verdict); no run of {wf} on main's tip {TIP} is queued or running: it starts on every push to main, else dispatch it on main; failing closed"
                )),
                "{e}"
            );
            // A cancelled run that DID upload a green marker is passed over.
            let mut api = Api::new("cancel-marker");
            // 49 h old: past the step-1 transition window, inside the content
            // bound.
            api.add(art(1, name, OLD, Some((MAIN, NOW - 49 * 3600, true))));
            let mut x = art(
                2,
                name,
                "2026-12-01T09:00:00Z",
                Some((MAIN, NOW - 300, true)),
            );
            x.conclusion = "cancelled";
            api.add(x);
            let ok = by_content(&api, want, TIP, None).unwrap();
            assert!(ok.contains("run 1001: "), "{ok}");
            assert!(
                by_content(&api, want, TIP, Some("y"))
                    .unwrap_err()
                    .contains("run 1001: it ran at")
            );
            // Only cancelled is skipped: a newer failed run with a green
            // marker still blocks.
            let mut api = Api::new("failed-marker");
            // 49 h old: past the step-1 transition window, inside the content
            // bound.
            api.add(art(1, name, OLD, Some((MAIN, NOW - 49 * 3600, true))));
            let mut x = art(
                2,
                name,
                "2026-12-01T09:00:00Z",
                Some((MAIN, NOW - 300, true)),
            );
            x.conclusion = "failure";
            api.add(x);
            assert!(
                by_content(&api, want, TIP, None)
                    .unwrap_err()
                    .contains("run 1002: concluded \"failure\", not success")
            );
        }
    }
}
