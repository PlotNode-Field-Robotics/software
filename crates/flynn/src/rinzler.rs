//! RINZLER's last-run marker and the judge's fail-closed check of it
//! (D-035 B, review-2 J-12.a).
//!
//! RINZLER (`crates/rinzler`, `.github/workflows/rinzler.yml`) writes a
//! marker (`last-run.json`) at the end of every run, as an artifact kept 3
//! days:
//! - `rinzler-last-run`: a run of main's judge on main (nightly, on a push
//!   to main that touches judge paths, or dispatched on main). The judge
//!   reads it by the night-shift rules ([`verify_night`], D-146): a red
//!   newest completed run, or none for 7 days, blocks PRs without a card.
//! - `rinzler-pr-marker`: main's `rinzler-pr.yml`, dispatched on main with
//!   `pr_sha=<PR head>`, ran the zoo with main's judge and with the PR's
//!   judge (`zoo-diff`; the PR's judge only inside the sandbox). A PR that changes judge paths needs a green one for
//!   exactly its head, at most 36 h old.
//!
//! - `mutants-nightly-marker` (D-115): the nightly mutation run on main
//!   (`.github/workflows/mutants-nightly.yml`, schedule or dispatch). The
//!   judge reads it by the night-shift rules ([`verify_night`], D-146): red
//!   blocks PRs without a card only on 3 distinct UTC dates since the last
//!   green, or none for 7 days (a valid FLYNN card for exactly the PR head
//!   lets it pass with a warning, D-087). The nightly itself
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
/// Oldest green night the nightly mutates from ([`last_green`]): never
/// older than a marker is kept, so the anchor never assumes a marker that
/// may have expired (B1). Older, or none: a full run, with rule 1 from the
/// floor.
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
    /// D-146 review N3: what the run was: `full`, `diff`, `none` or
    /// `plan-failed` (absent in markers written before it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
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
    /// D-146: a run over everything (for mutation: no anchor). Only a full
    /// mutation run speaks for the night shift.
    fn full_run(&self) -> bool {
        true
    }
    /// D-146 review N3: what the run was, as its marker says (mutation:
    /// full, diff, none or plan-failed); None for other markers.
    fn mode(&self) -> Option<&str> {
        None
    }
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
    fn full_run(&self) -> bool {
        match self.mode.as_deref() {
            Some(m) => m == "full",
            None => self.anchor.is_none(),
        }
    }
    fn mode(&self) -> Option<&str> {
        self.mode.as_deref()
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
        // Night shift: rinzler.yml also runs on a push to main that changes
        // judge paths; a push run on main runs main's code at that commit
        // (branch main, ref refs/heads/main and attempt 1 are checked).
        Want::Nightly => (
            NIGHTLY_ARTIFACT,
            WORKFLOW,
            &["push", "schedule", "workflow_dispatch"],
        ),
        Want::PrHead(_) => (PR_ARTIFACT, PR_WORKFLOW, &["workflow_dispatch"]),
        Want::Mutants => (
            MUTANTS_ARTIFACT,
            MUTANTS_WORKFLOW,
            &["schedule", "workflow_dispatch"],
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
        Want::Mutants => scan::<MutantsMarker>(dir, want, on_main, same_zoo, now, Pick::Newest),
        _ => scan::<Marker>(dir, want, on_main, same_zoo, now, Pick::Newest),
    };
    r.and_then(|v| v).map(|(summary, _)| summary)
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
    Ok(s(run, &["status"]) == Some("completed") && genuine_any(run, workflow, events, on_main)?)
}

/// [`genuine_run`] in any status (D-146: the night shift also reads queued
/// and running runs, to see a re-run in progress).
fn genuine_any(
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
        && on_main(head)?)
}

/// S1: the id of the newest genuine completed run in `runs.json` (the
/// workflow's runs list), None if it lists none. Err: no or a bad list.
fn newest_completed_run(
    dir: &Path,
    workflow: &str,
    events: &[&str],
    on_main: &dyn Fn(&str) -> Result<bool, String>,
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
            && genuine_run(r, workflow, events, on_main)?
        {
            ids.push(id);
        }
    }
    Ok(ids.into_iter().max())
}

/// A run that GitHub (or anyone) cancelled: the night shift skips it.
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

/// Night shift (D-146, R7): no completed
/// night-shift run for this long stops PRs without a card. The only
/// time-based block.
pub const DEAD_MAN_SECS: i64 = 7 * 86_400;
/// Night shift (R4): a red mutation verdict stops PRs without a card only
/// once the reds since the last green fall on this many distinct UTC dates.
pub const RED_NIGHTS: usize = 3;
/// A succeeded run with no live marker reads unknown from this long before
/// the marker's retention ends (its creation time plus 3 days): GitHub can
/// expire an artifact a little early, and the artifact was uploaded after
/// the run was created. Unknown still needs the API's success (D-146 review).
pub const UNKNOWN_SLACK_SECS: i64 = 6 * 3600;

/// One genuine run's class for the night shift (D-146). [`classify`] is
/// exhaustive and red by default: only the states listed there are green,
/// unknown, skipped or pending.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Night {
    /// Completed, success, attempt 1, its marker valid and ok (summary).
    Green(String),
    /// Completed, success, attempt 1, no live marker, older than the
    /// marker's retention minus [`UNKNOWN_SLACK_SECS`].
    Unknown,
    /// Not counted at all (why): cancelled at attempt 1 before any job
    /// began, or a mutation dispatch not shown to be a full run.
    Skip(&'static str),
    /// Queued, running or waiting at attempt 1: ignored.
    Pending,
    /// Everything else (why).
    Red(String),
}

/// A run's marker, as far as its provenance goes.
#[derive(Debug, Clone)]
enum MarkerState<M> {
    /// Exactly one live artifact whose marker names this run and event, from
    /// refs/heads/main, attempt 1.
    Valid(M),
    /// A marker artifact that fails a check (why).
    Invalid(String),
    /// No live marker artifact.
    Missing,
}

/// The marker of run `run`: the same artifact, marker and provenance checks
/// as [`scan`], without an age limit.
fn marker_state<M: RunMarker>(
    dir: &Path,
    run: &Value,
    name: &str,
    artifacts: &[Value],
) -> Result<MarkerState<M>, String> {
    let rid = n(run, &["id"]).unwrap_or(0);
    let head = s(run, &["head_sha"]).unwrap_or("");
    let event = s(run, &["event"]).unwrap_or("");
    let mine: Vec<&Value> = artifacts
        .iter()
        .filter(|a| {
            s(a, &["name"]) == Some(name)
                && a.get("expired") == Some(&Value::Bool(false))
                && n(a, &["workflow_run", "id"]) == Some(rid)
                && s(a, &["workflow_run", "head_branch"]) == Some("main")
                && s(a, &["workflow_run", "head_sha"]) == Some(head)
                && n(a, &["workflow_run", "repository_id"]).is_some()
                && n(a, &["workflow_run", "repository_id"])
                    == n(a, &["workflow_run", "head_repository_id"])
        })
        .collect();
    let a = match mine.as_slice() {
        [] => return Ok(MarkerState::Missing),
        [a] => a,
        _ => {
            return Ok(MarkerState::Invalid(format!(
                "{} {name} artifacts",
                mine.len()
            )));
        }
    };
    let same_name = read_capped(&dir.join(format!("run-{rid}-artifacts.json")), 1 << 20)?
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("artifacts").and_then(Value::as_array).cloned())
        .map(|v| v.iter().filter(|x| s(x, &["name"]) == Some(name)).count());
    if same_name != Some(1) {
        return Ok(MarkerState::Invalid(format!(
            "the run must hold exactly one {name} artifact (found {same_name:?})"
        )));
    }
    let aid = n(a, &["id"]).unwrap_or(0);
    let marker: Option<M> = read_capped(&dir.join(format!("marker-{aid}.json")), MAX_MARKER)?
        .and_then(|t| serde_json::from_str(&t).ok());
    let Some(m) = marker else {
        return Ok(MarkerState::Invalid("no readable marker".into()));
    };
    if m.run_id() != rid || m.event() != event {
        return Ok(MarkerState::Invalid(format!(
            "marker names run {} ({}), not this run ({event})",
            m.run_id(),
            clean(m.event(), 40)
        )));
    }
    if let Some(why) = provenance(&m, run) {
        return Ok(MarkerState::Invalid(why));
    }
    Ok(MarkerState::Valid(m))
}

/// The class of one genuine run (D-146), exhaustive and red by default:
/// - attempt other than 1, in ANY status (a re-run, even queued or
///   cancelled while queued): red;
/// - no status, or one not documented: red; queued, in_progress, waiting,
///   requested or pending: pending;
/// - a mutation dispatch (`mutation`, event not schedule): skipped unless
///   it completed with a valid marker that says it was a full run; then as
///   below;
/// - completed, success: green if the marker is valid, full (mutation) and
///   ok; unknown if there is no marker and the run is older than the
///   retention minus the slack; red otherwise;
/// - completed, cancelled: skipped if the job data shows that no job
///   began (`jobs` Some(false)); red if one began or there is no job data
///   (fail closed);
/// - any other conclusion, or none: red.
fn classify<M: RunMarker>(
    run: &Value,
    mutation: bool,
    jobs: Option<bool>,
    marker: &MarkerState<M>,
    now: i64,
) -> Night {
    let attempt = n(run, &["run_attempt"]);
    if attempt != Some(1) {
        return Night::Red(format!(
            "a re-run (attempt {}): only attempt 1 counts",
            attempt.map_or("none".to_string(), |a| a.to_string())
        ));
    }
    match s(run, &["status"]) {
        None => return Night::Red("the run has no status".into()),
        Some("completed") => {}
        // Only the API's documented not-yet-completed states are pending;
        // a status never seen is red (D-146 re-review).
        Some("queued" | "in_progress" | "waiting" | "requested" | "pending") => {
            return Night::Pending;
        }
        Some(other) => {
            return Night::Red(format!("unknown run status {:?}", clean(other, 40)));
        }
    }
    let conclusion = s(run, &["conclusion"]);
    if mutation && s(run, &["event"]) != Some("schedule") {
        let full = matches!(marker, MarkerState::Valid(m) if m.mode() == Some("full"));
        if !full {
            return Night::Skip("a mutation dispatch that is not shown to be a full run");
        }
    }
    match conclusion {
        Some("success") => match marker {
            MarkerState::Valid(m) if mutation && !m.full_run() => {
                Night::Red("a scheduled mutation run that was not a full run".into())
            }
            MarkerState::Valid(m) => {
                let head = s(run, &["head_sha"]).unwrap_or("");
                // However old: R3 (the marker exists, so it is young).
                match m.check(now, i64::MAX / 4, Some(head)) {
                    Ok(ok) => Night::Green(ok),
                    Err(e) => Night::Red(e),
                }
            }
            MarkerState::Invalid(why) => Night::Red(why.clone()),
            MarkerState::Missing => {
                // Creation (attempt 1), never `updated_at` (a re-run moves it).
                match s(run, &["created_at"]).map(parse_utc) {
                    Some(Ok(t))
                        if now - t > MARKER_RETENTION_DAYS * 86_400 - UNKNOWN_SLACK_SECS =>
                    {
                        Night::Unknown
                    }
                    Some(Ok(_)) => Night::Red("left no marker".into()),
                    _ => Night::Red("no creation time".into()),
                }
            }
        },
        Some("cancelled") => match jobs {
            Some(false) => Night::Skip("cancelled before any job began"),
            Some(true) => Night::Red("cancelled after a job had started".into()),
            None => Night::Red("cancelled, and its jobs were not fetched; failing closed".into()),
        },
        other => Night::Red(format!(
            "concluded {:?}, not success",
            clean(other.unwrap_or("none"), 40)
        )),
    }
}

/// Whether any job of the cancelled run `rid` began executing (a runner
/// took it, or it has steps), from `run-<id>-jobs.json` (fetch-markers.sh
/// fetches it for cancelled runs). None: not fetched. Unreadable data
/// counts as started (fail closed). A run replaced while pending has no
/// job that began.
fn jobs_started(dir: &Path, rid: u64) -> Result<Option<bool>, String> {
    let Some(text) = read_capped(&dir.join(format!("run-{rid}-jobs.json")), 4 << 20)? else {
        return Ok(None);
    };
    let Some(jobs) = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| v.get("jobs").and_then(Value::as_array).cloned())
    else {
        return Ok(Some(true));
    };
    Ok(Some(jobs.iter().any(|j| {
        n(j, &["runner_id"]).is_some_and(|id| id > 0)
            || j.get("steps")
                .and_then(Value::as_array)
                .is_some_and(|s| !s.is_empty())
    })))
}

/// The UTC date of a run (when it was triggered), `YYYY-MM-DD`; "?" if the
/// API gave none.
fn run_date(run: &Value) -> String {
    s(run, &["created_at"])
        .and_then(|t| parse_utc(t).ok())
        .map_or("?".to_string(), |t| {
            crate::util::format_utc(t)[..10].to_string()
        })
}

/// The night shift's check of a main marker for a PR without a card (D-146:
/// R3, R4, R5, R7), from `runs.json` (the
/// workflow's newest completed runs on main) and the artifacts:
/// 1. the genuine runs are main's (workflow, branch and ref main, events
///    of [`Want`]); cancelled runs are skipped; queued or running runs are
///    not in the list at all;
/// 2. dead-man (R7): none of them completed in the last [`DEAD_MAN_SECS`]:
///    blocked;
/// 3. else the newest decides: green passes however old it is and whatever
///    changed since; unknown (succeeded, marker expired) passes with a
///    notice; red blocks at once for RINZLER (R5); for mutation (R4) only
///    once the reds since the last green (or unknown) fall on
///    [`RED_NIGHTS`] distinct UTC dates, else it passes with a notice.
///
/// Ok(one line, plus a `::notice` line for a pass that is not green); Err:
/// the block (one line).
pub fn verify_night(
    dir: &Path,
    want: Want,
    on_main: &dyn Fn(&str) -> Result<bool, String>,
    now: i64,
) -> Result<String, String> {
    match want {
        Want::Nightly => night::<Marker>(dir, want, on_main, now),
        Want::Mutants => night::<MutantsMarker>(dir, want, on_main, now),
        Want::PrHead(_) => Err("a PR marker is not a night-shift run".into()),
    }
}

fn night<M: RunMarker>(
    dir: &Path,
    want: Want,
    on_main: &dyn Fn(&str) -> Result<bool, String>,
    now: i64,
) -> Result<String, String> {
    let (name, workflow, events) = source(want);
    let (what, check) = match want {
        Want::Nightly => ("the RINZLER night shift on main", "rinzler-fresh"),
        _ => ("the mutation night shift on main", "mutants-fresh"),
    };
    let text = read_capped(&dir.join("runs.json"), 8 << 20)?
        .ok_or(format!("{what}: no run list (runs.json); failing closed"))?;
    let list: Value = serde_json::from_str(&text).map_err(|_| format!("{what}: bad run list"))?;
    let artifacts: Vec<Value> = match read_capped(&dir.join("artifacts.json"), 8 << 20)? {
        Some(t) => serde_json::from_str::<Value>(&t)
            .ok()
            .and_then(|v| v.get("artifacts").and_then(Value::as_array).cloned())
            .ok_or(format!("{what}: bad artifact list"))?,
        None => return Err(format!("{what}: no artifact list; failing closed")),
    };
    let mut all: Vec<&Value> = vec![];
    for r in list
        .get("workflow_runs")
        .and_then(Value::as_array)
        .ok_or(format!("{what}: bad run list"))?
    {
        if n(r, &["id"]).is_some() && genuine_any(r, workflow, events, on_main)? {
            all.push(r);
        }
    }
    // Newest first; of two copies of one run (fetched in two states), the
    // later attempt (a missing attempt counts as the latest: red).
    all.sort_by_key(|r| {
        std::cmp::Reverse((n(r, &["id"]), n(r, &["run_attempt"]).unwrap_or(u64::MAX)))
    });
    all.dedup_by_key(|r| n(r, &["id"]));
    let mutation = want == Want::Mutants;
    // The counted runs, newest first, with their class (D-146).
    let mut runs: Vec<(&Value, Night)> = vec![];
    for r in all {
        let rid = n(r, &["id"]).unwrap_or(0);
        let jobs = if cancelled(r) {
            jobs_started(dir, rid)?
        } else {
            None
        };
        let marker = marker_state::<M>(dir, r, name, &artifacts)?;
        match classify(r, mutation, jobs, &marker, now) {
            Night::Skip(_) | Night::Pending => {}
            c => runs.push((r, c)),
        }
    }
    // R7: the dead-man switch, on the newest creation time of a counted run
    // that completed (not cancelled) at attempt 1 (never `updated_at`).
    let last = runs
        .iter()
        .filter(|(r, _)| {
            n(r, &["run_attempt"]) == Some(1)
                && s(r, &["status"]) == Some("completed")
                && !cancelled(r)
        })
        .filter_map(|(r, _)| s(r, &["created_at"]).and_then(|t| parse_utc(t).ok()))
        .filter(|t| *t <= now + 300)
        .max();
    if !last.is_some_and(|t| now - t <= DEAD_MAN_SECS) {
        return Err(format!(
            "{what}: no run of main's {workflow} has completed for 7 days ({}): the night shift is not running; failing closed",
            match last {
                Some(t) => format!(
                    "the newest completed was created {}",
                    crate::util::format_utc(t)
                ),
                None => "none found".to_string(),
            }
        ));
    }
    let (newest, class) = (runs[0].0, &runs[0].1);
    let rid = n(newest, &["id"]).unwrap_or(0);
    let date = run_date(newest);
    let head = clean(s(newest, &["head_sha"]).unwrap_or(""), 40);
    let at = format!("{what}: run {rid} at {head} ({date}) decides");
    match class {
        Night::Green(ok) => Ok(format!("{at}: green ({ok})")),
        Night::Unknown => Ok(format!(
            "{at}: unknown (it succeeded; its marker has expired), passes\n::notice title=xtask {check}::{at}: its marker has expired; passing on its success"
        )),
        Night::Red(why) if want == Want::Nightly => Err(format!(
            "{at}: red ({why}); a red RINZLER run on main blocks PRs without a card at once (R5); failing closed"
        )),
        Night::Red(why) => {
            // R4: the reds since the last green (or unknown), by UTC date.
            let mut dates = std::collections::BTreeSet::new();
            for (r, c) in &runs {
                match c {
                    Night::Red(_) => {
                        dates.insert(run_date(r));
                    }
                    _ => break,
                }
            }
            let k = dates.len();
            let list = dates.into_iter().collect::<Vec<_>>().join(", ");
            if k >= RED_NIGHTS {
                Err(format!(
                    "{at}: red ({why}); red on {k} nights since the last green ({list}): PRs without a card stop until a green night (R4); failing closed"
                ))
            } else {
                Ok(format!(
                    "{at}: red ({why}); red night {k} of {RED_NIGHTS} since the last green ({list}), so PRs still pass (R4)\n::notice title=xtask {check}::{at}: red night {k} of {RED_NIGHTS}; fix it before night {RED_NIGHTS}"
                ))
            }
        }
        Night::Skip(_) | Night::Pending => Err(format!("{at}: not counted; failing closed")),
    }
}

/// The one provenance check behind [`verify_api_dir`] and [`last_green`].
/// Ok(Ok((summary, the marker's commit))); Ok(Err(why)): no acceptable
/// marker; Err: the data cannot be read (hard).
fn scan<M: RunMarker>(
    dir: &Path,
    want: Want,
    on_main: &dyn Fn(&str) -> Result<bool, String>,
    same_zoo: &dyn Fn(&str) -> Result<bool, String>,
    now: i64,
    pick: Pick,
) -> Result<Result<(String, String), String>, String> {
    let (name, workflow, events) = source(want);
    let what = match want {
        Want::Nightly => "the nightly RINZLER run on main".to_string(),
        Want::PrHead(sha) => format!("a RINZLER run for this PR head {sha}"),
        Want::Mutants => "the nightly mutants run on main".to_string(),
    };
    let max_age = match pick {
        Pick::Newest => MAX_AGE_SECS,
        Pick::NewestGreen => ANCHOR_MAX_AGE_SECS,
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
        _ => newest_completed_run(dir, workflow, events, on_main)?,
    };
    let no_marker = |rid: u64| {
        format!(
            "{what}: the newest completed run {rid} of main's {workflow} left no {name} marker (it failed or was cancelled before its verdict); failing closed"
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
        if !genuine {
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
            Ok(m.check(now, max_age, Some(want_sha)))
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
    Ok(Err(format!(
        "{what}: none found ({skipped} artifact(s) not from a completed run of main's {workflow}); failing closed"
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
            mode: None,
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
        // Forged look-alikes are not candidates: a push or pull_request run,
        // RINZLER's workflow, the PR RINZLER workflow, a fork.
        for (id, event, path, fork) in [
            (3, "push", MUTANTS_WORKFLOW, false),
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
        // A newer forged green one (a push run) is not a candidate.
        let mut x = art(
            4,
            MUTANTS_ARTIFACT,
            "2026-12-01T08:20:00Z",
            Some((MAIN, NOW - 3000, true)),
        );
        x.event = "push";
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
                "run_attempt": 1, "created_at": x.created, "updated_at": x.created,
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
        // fork. (A push run on another branch fails the branch filters.)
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
        x.event = "pull_request";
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

    // ---- night shift (D-146) ----

    /// One completed run of `name`'s workflow, triggered and finished at
    /// `at`: with a marker (`Some(ok)`, artifact uploaded at `at`) or
    /// without one (`None`). Run id = id + 1000.
    fn nrun(api: &mut Api, name: &str, id: u64, at: i64, conclusion: &str, marker: Option<bool>) {
        let when = crate::util::format_utc(at);
        match marker {
            Some(ok) => {
                let mut x = art(id, name, &when, Some((MAIN, at, ok)));
                x.conclusion = conclusion;
                api.add(x);
                // The night shift's mutation runs are full: no anchor.
                if name == MUTANTS_ARTIFACT {
                    let mut m = mutants_marker(MAIN, at, ok);
                    (m.run_id, m.anchor) = (id + 1000, None);
                    api.write(
                        &format!("marker-{id}.json"),
                        &serde_json::to_value(&m).unwrap(),
                    );
                }
            }
            None => {
                let wf = if name == MUTANTS_ARTIFACT {
                    MUTANTS_WORKFLOW
                } else {
                    WORKFLOW
                };
                let rid = id + 1000;
                let run = json!({"id": rid, "path": wf, "event": "schedule", "head_branch": "main",
                    "head_sha": MAIN, "status": "completed", "conclusion": conclusion,
                    "run_attempt": 1, "created_at": when, "updated_at": when,
                    "repository": {"id": 5}, "head_repository": {"id": 5}});
                api.write(&format!("run-{rid}.json"), &run);
                api.runs.push(run);
                api.write("runs.json", &json!({"workflow_runs": api.runs}));
                api.write("artifacts.json", &json!({"artifacts": api.artifacts}));
            }
        }
    }

    fn night_check(api: &Api, want: Want) -> Result<String, String> {
        verify_night(&api.dir, want, &|sha| Ok(sha == MAIN), NOW)
    }

    const H: i64 = 3600;
    const DAY: i64 = 86_400;
    /// NOW is 10:00 UTC: 1 h before is the same date, 11 h before the
    /// previous one, 35 h before the one before that.
    const TODAY: &str = "2026-12-01";

    #[test]
    fn night_green_passes_however_old_and_names_the_run() {
        assert_eq!(crate::util::format_utc(NOW)[..10], *TODAY);
        for (want, name, what) in [
            (
                Want::Nightly,
                NIGHTLY_ARTIFACT,
                "the RINZLER night shift on main",
            ),
            (
                Want::Mutants,
                MUTANTS_ARTIFACT,
                "the mutation night shift on main",
            ),
        ] {
            let mut api = Api::new("ns-green");
            nrun(&mut api, name, 1, NOW - 49 * H, "success", Some(true));
            let ok = night_check(&api, want).unwrap();
            assert!(
                ok.starts_with(&format!(
                    "{what}: run 1001 at {MAIN} (2026-11-29) decides: green (last "
                )),
                "{ok}"
            );
            assert!(!ok.contains('\n'), "{ok}");
            // A newer run that is queued or running is not in the list as
            // completed: ignored.
            let mut live = api.runs[0].clone();
            live["id"] = json!(1900);
            live["status"] = json!("in_progress");
            live["conclusion"] = Value::Null;
            api.runs.push(live);
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
            assert!(night_check(&api, want).unwrap().contains("run 1001 at"));
            // A newer cancelled run replaced while pending (no job began:
            // no jobs, or a job no runner took) is skipped, with or without
            // a marker.
            nrun(&mut api, name, 2, NOW - H, "cancelled", None);
            nrun(&mut api, name, 3, NOW - H, "cancelled", Some(false));
            api.write("run-1002-jobs.json", &json!({"jobs": []}));
            api.write(
                "run-1003-jobs.json",
                &json!({"jobs": [{"id": 1, "runner_id": null, "steps": []}, {"id": 2, "runner_id": 0}]}),
            );
            assert!(night_check(&api, want).unwrap().contains("run 1001 at"));
        }
        assert_eq!(
            night_check(&Api::new("ns-pr"), Want::PrHead(PR)),
            Err("a PR marker is not a night-shift run".into())
        );
    }

    #[test]
    fn night_dead_man_after_exactly_seven_days() {
        assert_eq!(DEAD_MAN_SECS, 604_800);
        for want in [Want::Nightly, Want::Mutants] {
            let name = if want == Want::Nightly {
                NIGHTLY_ARTIFACT
            } else {
                MUTANTS_ARTIFACT
            };
            let wf = if want == Want::Nightly {
                WORKFLOW
            } else {
                MUTANTS_WORKFLOW
            };
            let mut api = Api::new("ns-dead");
            api.write("artifacts.json", &json!({"artifacts": []}));
            let e = night_check(&api, want).unwrap_err();
            assert!(
                e.ends_with(&format!(
                    "no run of main's {wf} has completed for 7 days (none found): the night shift is not running; failing closed"
                )),
                "{e}"
            );
            // Exactly 7 days: still alive (its marker expired: unknown).
            nrun(&mut api, name, 1, NOW - 7 * DAY, "success", None);
            let ok = night_check(&api, want).unwrap();
            assert!(ok.contains("decides: unknown (it succeeded; its marker has expired), passes\n::notice title=xtask "), "{ok}");
            let mut api = Api::new("ns-dead2");
            nrun(&mut api, name, 1, NOW - 7 * DAY - 1, "success", None);
            nrun(&mut api, name, 2, NOW - H, "cancelled", None);
            let e = night_check(&api, want).unwrap_err();
            assert!(
                e.contains(&format!(
                    "has completed for 7 days (the newest completed was created {}): the night shift",
                    crate::util::format_utc(NOW - 7 * DAY - 1)
                )),
                "{e}"
            );
            // A completion time from the future does not keep it alive.
            let mut api = Api::new("ns-dead3");
            nrun(&mut api, name, 1, NOW + 301, "success", Some(true));
            assert!(
                night_check(&api, want)
                    .unwrap_err()
                    .contains("(none found)")
            );
            let mut api = Api::new("ns-dead4");
            nrun(&mut api, name, 1, NOW + 300, "success", Some(true));
            assert!(night_check(&api, want).is_ok());
        }
    }

    #[test]
    fn night_no_marker_is_unknown_only_after_the_retention() {
        assert_eq!(MARKER_RETENTION_DAYS, 3);
        assert_eq!(UNKNOWN_SLACK_SECS, 21_600);
        let mut api = Api::new("ns-unknown");
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            1,
            NOW - 3 * DAY + 6 * H - 1,
            "success",
            None,
        );
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap()
                .contains("unknown")
        );
        let mut api = Api::new("ns-young");
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            1,
            NOW - 3 * DAY + 6 * H,
            "success",
            None,
        );
        let e = night_check(&api, Want::Nightly).unwrap_err();
        assert!(
            e.ends_with(
                "decides: red (left no marker); a red RINZLER run on main blocks PRs without a card at once (R5); failing closed"
            ),
            "{e}"
        );
        // An expired marker of a failed run is still red.
        let mut api = Api::new("ns-old-red");
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            1,
            NOW - 5 * DAY,
            "failure",
            None,
        );
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("concluded \"failure\"")
        );
    }

    #[test]
    fn night_red_rinzler_blocks_at_once() {
        for (concl, marker, why) in [
            ("failure", Some(true), "concluded \"failure\", not success"),
            ("timed_out", None, "concluded \"timed_out\", not success"),
            ("success", Some(false), "last RINZLER run did not pass"),
        ] {
            let mut api = Api::new("ns-rred");
            nrun(
                &mut api,
                NIGHTLY_ARTIFACT,
                1,
                NOW - 30 * H,
                "success",
                Some(true),
            );
            nrun(&mut api, NIGHTLY_ARTIFACT, 2, NOW - H, concl, marker);
            assert_eq!(
                night_check(&api, Want::Nightly).unwrap_err(),
                format!(
                    "the RINZLER night shift on main: run 1002 at {MAIN} ({TODAY}) decides: red ({why}); a red RINZLER run on main blocks PRs without a card at once (R5); failing closed"
                )
            );
        }
        // A re-run (attempt 2) is red, whatever its marker says (an older
        // attempt-1 run keeps the dead-man alive).
        let mut api = Api::new("ns-rerun");
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            0,
            NOW - 2 * H,
            "success",
            Some(true),
        );
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            1,
            NOW - H,
            "success",
            Some(true),
        );
        api.runs[1]["run_attempt"] = json!(2);
        api.write("runs.json", &json!({"workflow_runs": api.runs}));
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("red (a re-run (attempt 2): only attempt 1 counts)")
        );
        // A push run on main counts for RINZLER, not for mutation.
        let hour_ago = crate::util::format_utc(NOW - H);
        let mut api = Api::new("ns-push");
        let mut x = art(1, NIGHTLY_ARTIFACT, &hour_ago, Some((MAIN, NOW - H, true)));
        x.event = "push";
        api.add(x);
        assert!(night_check(&api, Want::Nightly).is_ok());
        let mut api = Api::new("ns-push-m");
        let mut x = art(1, MUTANTS_ARTIFACT, &hour_ago, Some((MAIN, NOW - H, true)));
        x.event = "push";
        api.add(x);
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap_err()
                .contains("(none found)")
        );
    }

    #[test]
    fn night_red_mutation_blocks_on_the_third_distinct_date() {
        let what = "the mutation night shift on main";
        let red = |api: &mut Api, id: u64, at: i64| {
            nrun(api, MUTANTS_ARTIFACT, id, at, "success", Some(false))
        };
        // Green 60 h back, then reds 35 h ago (2026-11-29), 11 h and 12 h
        // ago (2026-11-30), and 1 h ago (today).
        let mut api = Api::new("ns-grace");
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            1,
            NOW - 60 * H,
            "success",
            Some(true),
        );
        red(&mut api, 2, NOW - 35 * H);
        let ok = night_check(&api, Want::Mutants).unwrap();
        assert_eq!(
            ok,
            format!(
                "{what}: run 1002 at {MAIN} (2026-11-29) decides: red (last nightly mutants run did not pass (2 error(s))); red night 1 of 3 since the last green (2026-11-29), so PRs still pass (R4)\n::notice title=xtask mutants-fresh::{what}: run 1002 at {MAIN} (2026-11-29) decides: red night 1 of 3; fix it before night 3"
            )
        );
        red(&mut api, 3, NOW - 11 * H);
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap()
                .contains("red night 2 of 3 since the last green (2026-11-29, 2026-11-30)")
        );
        // A second red on 2026-11-30 (a re-dispatch) counts once.
        red(&mut api, 4, NOW - 12 * H);
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap()
                .contains("red night 2 of 3")
        );
        // The third date blocks.
        red(&mut api, 5, NOW - H);
        assert_eq!(
            night_check(&api, Want::Mutants).unwrap_err(),
            format!(
                "{what}: run 1005 at {MAIN} ({TODAY}) decides: red (last nightly mutants run did not pass (2 error(s))); red on 3 nights since the last green (2026-11-29, 2026-11-30, {TODAY}): PRs without a card stop until a green night (R4); failing closed"
            )
        );
        // A green night ends it.
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            6,
            NOW - H / 2,
            "success",
            Some(true),
        );
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap()
                .contains("decides: green (")
        );
        // A red after that green is night 1 again.
        red(&mut api, 7, NOW - H / 4);
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap()
                .contains(&format!("red night 1 of 3 since the last green ({TODAY})"))
        );
        // Cancelled runs in the streak are skipped, not counted.
        let mut api = Api::new("ns-grace-cancel");
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            1,
            NOW - 60 * H,
            "success",
            Some(true),
        );
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            2,
            NOW - 34 * H,
            "cancelled",
            None,
        );
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            3,
            NOW - 10 * H,
            "cancelled",
            None,
        );
        // Replaced while pending: their job data shows no job began.
        api.write("run-1002-jobs.json", &json!({"jobs": []}));
        api.write("run-1003-jobs.json", &json!({"jobs": []}));
        red(&mut api, 4, NOW - H);
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap()
                .contains("red night 1 of 3")
        );
        // An expired-marker success (unknown) ends the streak like a green.
        let mut api = Api::new("ns-grace-unknown");
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            1,
            NOW - 100 * H,
            "failure",
            None,
        );
        nrun(&mut api, MUTANTS_ARTIFACT, 2, NOW - 80 * H, "success", None);
        nrun(&mut api, MUTANTS_ARTIFACT, 3, NOW - 34 * H, "failure", None);
        red(&mut api, 4, NOW - H);
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap()
                .contains("red night 2 of 3")
        );
        // No green in the fetched history: count what is there.
        let mut api = Api::new("ns-grace-nogreen");
        nrun(&mut api, MUTANTS_ARTIFACT, 1, NOW - 35 * H, "failure", None);
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            2,
            NOW - 11 * H,
            "timed_out",
            None,
        );
        red(&mut api, 3, NOW - H);
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap_err()
                .contains("red on 3 nights since the last green")
        );
        assert_eq!(RED_NIGHTS, 3);
    }

    #[test]
    fn night_marker_checks_still_apply() {
        // Two artifacts of the name, a marker of another run, a forged ref,
        // an unreadable marker: each is red.
        let mut api = Api::new("ns-forged");
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            1,
            NOW - H,
            "success",
            Some(true),
        );
        assert!(night_check(&api, Want::Nightly).is_ok());
        api.write(
            "run-1001-artifacts.json",
            &json!({"artifacts": [{"name": NIGHTLY_ARTIFACT}, {"name": NIGHTLY_ARTIFACT}]}),
        );
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("exactly one rinzler-last-run artifact (found Some(2))")
        );
        api.write(
            "run-1001-artifacts.json",
            &json!({"artifacts": [{"name": NIGHTLY_ARTIFACT}]}),
        );
        let mut m = marker(MAIN, NOW - H, true);
        m.run_id = 77;
        api.write("marker-1.json", &serde_json::to_value(&m).unwrap());
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("marker names run 77")
        );
        m.run_id = 1001;
        m.git_ref = "refs/tags/main".into();
        api.write("marker-1.json", &serde_json::to_value(&m).unwrap());
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("not refs/heads/main")
        );
        api.write("marker-1.json", &json!("x"));
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("no readable marker")
        );
        // Two live artifacts of the name for the run.
        let mut api = Api::new("ns-two");
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            1,
            NOW - H,
            "success",
            Some(true),
        );
        let mut dup = api.artifacts[0].clone();
        dup["id"] = json!(9);
        api.artifacts.push(dup);
        api.write("artifacts.json", &json!({"artifacts": api.artifacts}));
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("red (2 rinzler-last-run artifacts)")
        );
        // Missing or bad lists fail closed.
        std::fs::remove_file(api.dir.join("artifacts.json")).unwrap();
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("no artifact list")
        );
        api.write("artifacts.json", &json!({"x": 1}));
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("bad artifact list")
        );
        api.write("artifacts.json", &json!({"artifacts": []}));
        std::fs::remove_file(api.dir.join("runs.json")).unwrap();
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("no run list")
        );
        api.write("runs.json", &json!({"x": 1}));
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("bad run list")
        );
    }

    // ---- D-146 review: the three holes, kept as permanent proofs ----

    /// One mutation run by dispatch with a marker (`full`: no anchor) or
    /// none.
    fn dispatch(api: &mut Api, id: u64, at: i64, ok: bool, full: Option<bool>) {
        let when = crate::util::format_utc(at);
        match full {
            Some(f) => {
                let mut x = art(id, MUTANTS_ARTIFACT, &when, Some((MAIN, at, ok)));
                x.event = "workflow_dispatch";
                api.add(x);
                let mut m = mutants_marker(MAIN, at, ok);
                m.run_id = id + 1000;
                m.event = "workflow_dispatch".into();
                if f {
                    (m.anchor, m.mode) = (None, Some("full".into()));
                } else {
                    m.mode = Some("diff".into());
                }
                api.write(
                    &format!("marker-{id}.json"),
                    &serde_json::to_value(&m).unwrap(),
                );
            }
            None => {
                nrun(
                    api,
                    MUTANTS_ARTIFACT,
                    id,
                    at,
                    if ok { "success" } else { "failure" },
                    None,
                );
                let last = api.runs.len() - 1;
                api.runs[last]["event"] = json!("workflow_dispatch");
                api.write("runs.json", &json!({"workflow_runs": api.runs}));
            }
        }
    }

    /// B1: only a full mutation run speaks: a non-full dispatch (diff or
    /// none: 0 shards, green) neither decides, ends a streak, nor feeds the
    /// dead-man; a full dispatch does.
    #[test]
    fn night_mutation_counts_only_full_runs() {
        let mut api = Api::new("ns-b1");
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            1,
            NOW - 80 * H,
            "success",
            Some(true),
        );
        nrun(&mut api, MUTANTS_ARTIFACT, 2, NOW - 35 * H, "failure", None);
        nrun(&mut api, MUTANTS_ARTIFACT, 3, NOW - 11 * H, "failure", None);
        nrun(&mut api, MUTANTS_ARTIFACT, 4, NOW - 2 * H, "failure", None);
        let blocked = night_check(&api, Want::Mutants).unwrap_err();
        assert!(
            blocked.contains("run 1004 at") && blocked.contains("red on 3 nights"),
            "{blocked}"
        );
        // The proof: a green dispatch with an anchor (not full), newest.
        dispatch(&mut api, 5, NOW - H, true, Some(false));
        assert_eq!(night_check(&api, Want::Mutants).unwrap_err(), blocked);
        // A dispatch with no marker, and a cancelled dispatch that had
        // started: neither counts.
        dispatch(&mut api, 6, NOW - H / 2, true, None);
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            7,
            NOW - H / 3,
            "cancelled",
            None,
        );
        let last = api.runs.len() - 1;
        api.runs[last]["event"] = json!("workflow_dispatch");
        api.write("runs.json", &json!({"workflow_runs": api.runs}));
        api.write("run-1007-jobs.json", &json!({"jobs": [{"runner_id": 3}]}));
        assert_eq!(night_check(&api, Want::Mutants).unwrap_err(), blocked);
        // A full dispatch that is green clears it.
        dispatch(&mut api, 8, NOW - H / 4, true, Some(true));
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap()
                .contains("run 1008 at")
        );
        // A scheduled run that was not full is red.
        let mut api = Api::new("ns-b1-sched");
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            1,
            NOW - H,
            "success",
            Some(true),
        );
        let mut m = mutants_marker(MAIN, NOW - H, true);
        m.run_id = 1001;
        api.write("marker-1.json", &serde_json::to_value(&m).unwrap());
        assert!(night_check(&api, Want::Mutants).unwrap().contains(
            "decides: red (a scheduled mutation run that was not a full run); red night 1 of 3"
        ));
        // Non-full dispatches do not keep the dead-man alive.
        let mut api = Api::new("ns-b1-dead");
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            1,
            NOW - 8 * DAY,
            "success",
            None,
        );
        dispatch(&mut api, 2, NOW - H, true, Some(false));
        dispatch(&mut api, 3, NOW - H / 2, true, None);
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap_err()
                .contains("has completed for 7 days")
        );
        // RINZLER has no such filter: a dispatch counts.
        let hour_ago = crate::util::format_utc(NOW - H);
        let mut api = Api::new("ns-b1-rinzler");
        let mut x = art(1, NIGHTLY_ARTIFACT, &hour_ago, Some((MAIN, NOW - H, true)));
        x.event = "workflow_dispatch";
        api.add(x);
        assert!(night_check(&api, Want::Nightly).is_ok());
    }

    /// B2: the dead-man reads attempt-1 creation times only: re-running an
    /// old run (attempt 2, `updated_at` now) does not revive it, and nor
    /// does an `updated_at` that moved.
    #[test]
    fn night_dead_man_ignores_reruns_and_updated_at() {
        for (want, name) in [
            (Want::Nightly, NIGHTLY_ARTIFACT),
            (Want::Mutants, MUTANTS_ARTIFACT),
        ] {
            let mut api = Api::new("ns-b2");
            nrun(&mut api, name, 1, NOW - 10 * DAY, "success", None);
            nrun(&mut api, name, 2, NOW - 9 * DAY, "success", None);
            assert!(
                night_check(&api, want)
                    .unwrap_err()
                    .contains("has completed for 7 days")
            );
            // The proof: re-run the older one.
            api.runs[0]["run_attempt"] = json!(2);
            api.runs[0]["updated_at"] = json!(crate::util::format_utc(NOW - H));
            api.runs[0]["run_started_at"] = json!(crate::util::format_utc(NOW - 2 * H));
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
            let e = night_check(&api, want).unwrap_err();
            assert!(
                e.contains(&format!(
                    "has completed for 7 days (the newest completed was created {})",
                    crate::util::format_utc(NOW - 9 * DAY)
                )),
                "{e}"
            );
            // An attempt-1 run whose updated_at moved: created_at decides.
            api.runs[1]["updated_at"] = json!(crate::util::format_utc(NOW - H));
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
            assert!(
                night_check(&api, want)
                    .unwrap_err()
                    .contains("has completed for 7 days")
            );
            // A run without created_at never keeps it alive.
            let mut api = Api::new("ns-b2-nocreated");
            nrun(&mut api, name, 1, NOW - H, "success", Some(true));
            api.runs[0].as_object_mut().unwrap().remove("created_at");
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
            assert!(
                night_check(&api, want)
                    .unwrap_err()
                    .contains("(none found)")
            );
        }
    }

    /// S1: a cancelled run in which a job had begun is red; one replaced
    /// while pending is skipped; with no job data, a cancelled run newer
    /// than every other run is red (fail closed), an older one skipped.
    #[test]
    fn night_cancelled_after_start_is_red() {
        let mut api = Api::new("ns-s1");
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            1,
            NOW - 50 * H,
            "success",
            Some(true),
        );
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            2,
            NOW - 2 * H,
            "cancelled",
            None,
        );
        nrun(&mut api, NIGHTLY_ARTIFACT, 3, NOW - H, "cancelled", None);
        // The proof: two cancelled runs used to let the green pass.
        api.write("run-1002-jobs.json", &json!({"jobs": []}));
        api.write(
            "run-1003-jobs.json",
            &json!({"jobs": [{"id": 9, "runner_id": 41, "steps": []}]}),
        );
        assert_eq!(
            night_check(&api, Want::Nightly).unwrap_err(),
            format!(
                "the RINZLER night shift on main: run 1003 at {MAIN} ({TODAY}) decides: red (cancelled after a job had started); a red RINZLER run on main blocks PRs without a card at once (R5); failing closed"
            )
        );
        // Steps alone also show it began; unreadable job data counts as begun.
        api.write(
            "run-1003-jobs.json",
            &json!({"jobs": [{"id": 9, "steps": [{"name": "s"}]}]}),
        );
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("cancelled after a job had started")
        );
        api.write("run-1003-jobs.json", &json!("x"));
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap_err()
                .contains("cancelled after a job had started")
        );
        // No job began: skipped, the green decides.
        api.write(
            "run-1003-jobs.json",
            &json!({"jobs": [{"id": 9, "runner_id": 0, "steps": []}]}),
        );
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap()
                .contains("run 1001 at")
        );
        // No job data for the newest cancelled run: red, failing closed.
        std::fs::remove_file(api.dir.join("run-1003-jobs.json")).unwrap();
        assert!(
            night_check(&api, Want::Nightly).unwrap_err().contains(
                "decides: red (cancelled, and its jobs were not fetched; failing closed)"
            )
        );
        // ... an older one without data is red too, but a newer green run
        // decides.
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            4,
            NOW - H / 2,
            "success",
            Some(true),
        );
        assert!(
            night_check(&api, Want::Nightly)
                .unwrap()
                .contains("run 1004 at")
        );
        // Mutation: a started-then-cancelled scheduled run is a red date.
        let mut api = Api::new("ns-s1-m");
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            1,
            NOW - 80 * H,
            "success",
            Some(true),
        );
        nrun(&mut api, MUTANTS_ARTIFACT, 2, NOW - 35 * H, "failure", None);
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            3,
            NOW - 11 * H,
            "cancelled",
            None,
        );
        api.write("run-1003-jobs.json", &json!({"jobs": [{"runner_id": 7}]}));
        nrun(&mut api, MUTANTS_ARTIFACT, 4, NOW - H, "failure", None);
        assert!(
            night_check(&api, Want::Mutants).unwrap_err().contains(
                "red on 3 nights since the last green (2026-11-29, 2026-11-30, 2026-12-01)"
            )
        );
        api.write("run-1003-jobs.json", &json!({"jobs": []}));
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap()
                .contains("red night 2 of 3")
        );
    }

    #[test]
    fn jobs_started_reads_runner_and_steps() {
        let api = Api::new("ns-jobs");
        assert_eq!(jobs_started(&api.dir, 5), Ok(None));
        for (jobs, started) in [
            (json!({"jobs": []}), false),
            (json!({"jobs": [{"runner_id": null}]}), false),
            (json!({"jobs": [{"runner_id": 0, "steps": []}]}), false),
            (json!({"jobs": [{"runner_id": 1}]}), true),
            (json!({"jobs": [{"runner_id": 0}, {"steps": [{}]}]}), true),
            (json!({"x": []}), true),
        ] {
            api.write("run-5-jobs.json", &jobs);
            assert_eq!(jobs_started(&api.dir, 5), Ok(Some(started)), "{jobs}");
        }
    }

    // ---- D-146 second review: one exhaustive, default-red classification ----

    /// The class of a run as a kind, for the table.
    fn kind(c: &Night) -> &'static str {
        match c {
            Night::Green(_) => "green",
            Night::Unknown => "unknown",
            Night::Skip(_) => "skip",
            Night::Pending => "pending",
            Night::Red(_) => "red",
        }
    }

    /// Every cell of status x conclusion x attempt x jobs x marker, for a
    /// RINZLER run and a scheduled mutation run: only the listed states are
    /// not red, and nothing is left unclassified.
    #[test]
    fn classify_table_is_exhaustive_and_red_by_default() {
        let statuses = [
            Some("completed"),
            Some("queued"),
            Some("in_progress"),
            Some("waiting"),
            Some("requested"),
            Some("pending"),
            Some("never-heard-of"),
            None,
        ];
        let conclusions = [
            Some("success"),
            Some("failure"),
            Some("cancelled"),
            Some("timed_out"),
            Some("startup_failure"),
            Some("action_required"),
            Some("neutral"),
            Some("skipped"),
            Some("stale"),
            Some("never-heard-of"),
            None,
        ];
        let attempts = [Some(1), Some(2), None];
        let jobs = [Some(false), Some(true), None];
        let markers = ["ok", "not ok", "missing young", "missing old"];
        let mut cells = 0;
        for mutation in [false, true] {
            for st in statuses {
                for co in conclusions {
                    for at in attempts {
                        for jb in jobs {
                            for mk in markers {
                                let created = if mk == "missing old" {
                                    NOW - 3 * DAY
                                } else {
                                    NOW - H
                                };
                                let mut run = json!({"id": 1001, "event": "schedule", "head_sha": MAIN,
                                    "created_at": crate::util::format_utc(created)});
                                if let Some(s) = st {
                                    run["status"] = json!(s);
                                }
                                if let Some(c) = co {
                                    run["conclusion"] = json!(c);
                                }
                                if let Some(a) = at {
                                    run["run_attempt"] = json!(a);
                                }
                                let c = if mutation {
                                    let mut m = mutants_marker(MAIN, NOW - H, mk == "ok");
                                    (m.anchor, m.mode) = (None, Some("full".into()));
                                    let state = if mk.starts_with("missing") {
                                        MarkerState::Missing
                                    } else {
                                        MarkerState::Valid(m)
                                    };
                                    classify(&run, true, jb, &state, NOW)
                                } else {
                                    let m = marker(MAIN, NOW - H, mk == "ok");
                                    let state = if mk.starts_with("missing") {
                                        MarkerState::Missing
                                    } else {
                                        MarkerState::Valid(m)
                                    };
                                    classify(&run, false, jb, &state, NOW)
                                };
                                // The oracle, from the rule alone: each non-red
                                // class is an explicit allow-list of exact
                                // states; every other cell must be red.
                                type Cell<'a> = (
                                    Option<&'a str>,
                                    Option<&'a str>,
                                    Option<u64>,
                                    Option<bool>,
                                    &'a str,
                                );
                                let cell: Cell = (st, co, at, jb, mk);
                                let pending_states =
                                    ["queued", "in_progress", "waiting", "requested", "pending"];
                                let want = match cell {
                                    (Some(s), _, Some(1), _, _) if pending_states.contains(&s) => {
                                        "pending"
                                    }
                                    (Some("completed"), Some("success"), Some(1), _, "ok") => {
                                        "green"
                                    }
                                    (
                                        Some("completed"),
                                        Some("success"),
                                        Some(1),
                                        _,
                                        "missing old",
                                    ) => "unknown",
                                    (
                                        Some("completed"),
                                        Some("cancelled"),
                                        Some(1),
                                        Some(false),
                                        _,
                                    ) => "skip",
                                    _ => "red",
                                };
                                assert_eq!(
                                    kind(&c),
                                    want,
                                    "mutation {mutation} {st:?} {co:?} attempt {at:?} jobs {jb:?} marker {mk}: {c:?}"
                                );
                                cells += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cells, 2 * 8 * 11 * 3 * 3 * 4);
        // An invalid marker on a success is red; a success without a
        // creation time and no marker is red.
        let run = json!({"id": 1, "status": "completed", "conclusion": "success", "run_attempt": 1, "event": "schedule"});
        assert_eq!(
            classify::<Marker>(&run, false, None, &MarkerState::Invalid("x".into()), NOW),
            Night::Red("x".into())
        );
        assert_eq!(
            classify::<Marker>(&run, false, None, &MarkerState::Missing, NOW),
            Night::Red("no creation time".into())
        );
    }

    /// Mutation dispatches: counted only with a valid marker that says
    /// `mode: full`; a plan-failed, diff or none dispatch, one with no or
    /// an invalid marker, or one cancelled, is skipped; a re-run of one is
    /// red (attempt 2, any status).
    #[test]
    fn classify_mutation_dispatches_by_their_mode() {
        let run = |concl: &str, attempt: u64, status: &str| {
            json!({"id": 1, "status": status, "conclusion": concl, "run_attempt": attempt,
                "event": "workflow_dispatch", "head_sha": MAIN,
                "created_at": crate::util::format_utc(NOW - H)})
        };
        let with = |mode: Option<&str>, anchor: Option<&str>, ok: bool| {
            let mut m = mutants_marker(MAIN, NOW - H, ok);
            m.anchor = anchor.map(String::from);
            m.mode = mode.map(String::from);
            MarkerState::Valid(m)
        };
        let k = |r: &Value, m: &MarkerState<MutantsMarker>| {
            kind(&classify(r, true, Some(true), m, NOW))
        };
        assert_eq!(
            k(
                &run("success", 1, "completed"),
                &with(Some("full"), None, true)
            ),
            "green"
        );
        assert_eq!(
            k(
                &run("failure", 1, "completed"),
                &with(Some("full"), None, false)
            ),
            "red"
        );
        for mode in [Some("diff"), Some("none"), Some("plan-failed"), None] {
            assert_eq!(
                k(&run("success", 1, "completed"), &with(mode, None, true)),
                "skip",
                "{mode:?}"
            );
            assert_eq!(
                k(&run("failure", 1, "completed"), &with(mode, None, false)),
                "skip",
                "{mode:?}"
            );
        }
        assert_eq!(
            k(&run("success", 1, "completed"), &MarkerState::Missing),
            "skip"
        );
        assert_eq!(
            k(
                &run("success", 1, "completed"),
                &MarkerState::Invalid("x".into())
            ),
            "skip"
        );
        assert_eq!(
            k(
                &run("cancelled", 1, "completed"),
                &with(Some("full"), None, false)
            ),
            "red"
        );
        assert_eq!(
            k(&run("cancelled", 1, "completed"), &MarkerState::Missing),
            "skip"
        );
        assert_eq!(
            k(&run("success", 1, "in_progress"), &MarkerState::Missing),
            "pending"
        );
        for status in ["completed", "queued", "in_progress"] {
            assert_eq!(
                k(&run("cancelled", 2, status), &MarkerState::Missing),
                "red",
                "{status}"
            );
        }
        // A scheduled run: an old marker without a mode counts by its
        // anchor; a mode other than full is red; plan-failed with failure is red.
        let sched = |concl: &str| {
            json!({"id": 1, "status": "completed", "conclusion": concl, "run_attempt": 1,
                "event": "schedule", "head_sha": MAIN, "created_at": crate::util::format_utc(NOW - H)})
        };
        let ks = |r: &Value, m: &MarkerState<MutantsMarker>| kind(&classify(r, true, None, m, NOW));
        assert_eq!(ks(&sched("success"), &with(None, None, true)), "green");
        assert_eq!(ks(&sched("success"), &with(None, Some(PR), true)), "red");
        assert_eq!(
            ks(&sched("success"), &with(Some("diff"), None, true)),
            "red"
        );
        assert_eq!(
            ks(&sched("failure"), &with(Some("plan-failed"), None, false)),
            "red"
        );
    }

    /// The second review's reproduction: a red run re-run ("Re-run all
    /// jobs") and the re-run cancelled while queued shows conclusion
    /// cancelled, attempt 2, and attempt-2 jobs that never began: red.
    #[test]
    fn rerun_cancelled_while_queued_stays_red() {
        let mut api = Api::new("ns-rerun-cancel");
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            1,
            NOW - 30 * H,
            "success",
            Some(true),
        );
        nrun(
            &mut api,
            NIGHTLY_ARTIFACT,
            2,
            NOW - 2 * H,
            "cancelled",
            None,
        );
        api.runs[1]["run_attempt"] = json!(2);
        api.write("runs.json", &json!({"workflow_runs": api.runs}));
        api.write(
            "run-1002-jobs.json",
            &json!({"jobs": [{"id": 5, "runner_id": null, "steps": []}]}),
        );
        assert_eq!(
            night_check(&api, Want::Nightly).unwrap_err(),
            format!(
                "the RINZLER night shift on main: run 1002 at {MAIN} ({TODAY}) decides: red (a re-run (attempt 2): only attempt 1 counts); a red RINZLER run on main blocks PRs without a card at once (R5); failing closed"
            )
        );
        // Mutation: it stays a red date (here the third).
        let mut api = Api::new("ns-rerun-cancel-m");
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            1,
            NOW - 80 * H,
            "success",
            Some(true),
        );
        nrun(&mut api, MUTANTS_ARTIFACT, 2, NOW - 35 * H, "failure", None);
        nrun(&mut api, MUTANTS_ARTIFACT, 3, NOW - 11 * H, "failure", None);
        nrun(
            &mut api,
            MUTANTS_ARTIFACT,
            4,
            NOW - 2 * H,
            "cancelled",
            None,
        );
        api.runs[3]["run_attempt"] = json!(2);
        api.write("runs.json", &json!({"workflow_runs": api.runs}));
        api.write("run-1004-jobs.json", &json!({"jobs": []}));
        assert!(
            night_check(&api, Want::Mutants)
                .unwrap_err()
                .contains("red on 3 nights since the last green")
        );
    }

    /// S2: a re-run of the newest red run that is queued or in progress is
    /// red (attempt 2), not hidden; an attempt-1 run queued or running is
    /// ignored. When a run appears twice (two fetches), the later attempt
    /// wins.
    #[test]
    fn rerun_in_progress_is_red_and_attempt_one_pending_is_ignored() {
        for status in ["queued", "in_progress"] {
            let mut api = Api::new("ns-s2");
            nrun(
                &mut api,
                NIGHTLY_ARTIFACT,
                1,
                NOW - 30 * H,
                "success",
                Some(true),
            );
            nrun(&mut api, NIGHTLY_ARTIFACT, 2, NOW - 2 * H, "failure", None);
            api.runs[1]["status"] = json!(status);
            api.runs[1]["conclusion"] = Value::Null;
            api.runs[1]["run_attempt"] = json!(2);
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
            assert!(
                night_check(&api, Want::Nightly)
                    .unwrap_err()
                    .contains("run 1002 at"),
                "{status}"
            );
            api.runs[1]["run_attempt"] = json!(1);
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
            assert!(
                night_check(&api, Want::Nightly)
                    .unwrap()
                    .contains("run 1001 at"),
                "{status}"
            );
            // Two copies of run 1002: completed attempt 1 and queued attempt 2.
            let mut old = api.runs[1].clone();
            old["status"] = json!("completed");
            old["conclusion"] = json!("success");
            let mut rerun = api.runs[1].clone();
            rerun["run_attempt"] = json!(2);
            api.runs[1] = old;
            api.runs.push(rerun);
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
            assert!(
                night_check(&api, Want::Nightly)
                    .unwrap_err()
                    .contains("decides: red (a re-run (attempt 2)"),
                "{status}"
            );
        }
    }

    /// D-146: `night` counts a listed run only if it has an id AND is a
    /// genuine run of main's workflow. Both sides: a run with an id that is
    /// not genuine (one field off at a time) neither decides nor keeps the
    /// dead-man alive, and a genuine run without an id is not counted.
    #[test]
    fn night_counts_only_genuine_runs_with_an_id() {
        let green = format!(
            "the RINZLER night shift on main: run 1001 at {MAIN} (2026-11-30) decides: green ("
        );
        let bad: [(&str, Value); 6] = [
            ("path", json!(".github/workflows/other.yml")),
            ("event", json!("pull_request")),
            ("head_branch", json!("feature")),
            ("head_sha", json!(PR)),
            ("head_repository", json!({"id": 99})),
            ("repository", Value::Null),
        ];
        for (field, value) in bad {
            // A green night 30 h ago, then a newer red run that is not
            // genuine: the green still decides.
            let mut api = Api::new("ns-genuine");
            nrun(
                &mut api,
                NIGHTLY_ARTIFACT,
                1,
                NOW - 30 * H,
                "success",
                Some(true),
            );
            nrun(&mut api, NIGHTLY_ARTIFACT, 500, NOW - H, "failure", None);
            let last = api.runs.len() - 1;
            api.runs[last][field] = value.clone();
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
            let ok = night_check(&api, Want::Nightly).unwrap();
            assert!(ok.starts_with(&green), "{field}: {ok}");
            // Alone, it does not keep the dead-man alive either.
            let mut api = Api::new("ns-genuine-alone");
            nrun(&mut api, NIGHTLY_ARTIFACT, 500, NOW - H, "success", None);
            api.runs[0][field] = value;
            api.write("runs.json", &json!({"workflow_runs": api.runs}));
            assert_eq!(
                night_check(&api, Want::Nightly).unwrap_err(),
                format!(
                    "the RINZLER night shift on main: no run of main's {WORKFLOW} has completed for 7 days (none found): the night shift is not running; failing closed"
                ),
                "{field}"
            );
        }
        // The control: the same run, genuine and with its id, counts.
        let mut api = Api::new("ns-genuine-id");
        nrun(&mut api, NIGHTLY_ARTIFACT, 500, NOW - H, "success", None);
        assert_eq!(
            night_check(&api, Want::Nightly).unwrap_err(),
            format!(
                "the RINZLER night shift on main: run 1500 at {MAIN} ({TODAY}) decides: red (left no marker); a red RINZLER run on main blocks PRs without a card at once (R5); failing closed"
            )
        );
        // A genuine run with no id: not counted (the dead-man fires).
        let mut api = Api::new("ns-genuine-noid");
        nrun(&mut api, NIGHTLY_ARTIFACT, 500, NOW - H, "success", None);
        api.runs[0].as_object_mut().unwrap().remove("id");
        api.write("runs.json", &json!({"workflow_runs": api.runs}));
        assert_eq!(
            night_check(&api, Want::Nightly).unwrap_err(),
            format!(
                "the RINZLER night shift on main: no run of main's {WORKFLOW} has completed for 7 days (none found): the night shift is not running; failing closed"
            )
        );
    }

    /// The [`RunMarker`] view of each marker kind: its own commit, and
    /// (D-146) whether it speaks for a full run. A RINZLER marker is always
    /// a run over everything and names no mutation mode; a mutation marker
    /// says what it was.
    #[test]
    fn run_marker_reports_the_commit_and_the_run_kind() {
        let r = marker(MAIN, NOW, true);
        assert_eq!(RunMarker::sha(&r), MAIN);
        assert!(r.full_run());
        assert_eq!(r.mode(), None);
        let mut m = mutants_marker(PR, NOW, true);
        assert_eq!(RunMarker::sha(&m), PR);
        m.sha = MAIN.into();
        assert_eq!(RunMarker::sha(&m), MAIN);
        m.mode = Some("full".into());
        assert_eq!(m.mode(), Some("full"));
        assert!(m.full_run());
        m.mode = Some("diff".into());
        assert_eq!(m.mode(), Some("diff"));
        assert!(!m.full_run());
    }
}
