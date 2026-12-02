//! RINZLER's last-run marker and the judge's fail-closed check of it
//! (D-035 B, review-2 J-12.a).
//!
//! RINZLER (`crates/rinzler`, `.github/workflows/rinzler.yml`) writes a
//! marker (`last-run.json`) at the end of every run, as an artifact kept 3
//! days:
//! - `rinzler-last-run`: a run of main's judge on main (nightly, or
//!   dispatched on main). The judge requires the newest one to be at most
//!   36 h old and green, else every PR is blocked: a dead or red nightly
//!   cannot age silently.
//! - `rinzler-pr-marker`: main's `rinzler.yml`, dispatched on main with
//!   `pr_sha=<PR head>`, ran the zoo with main's judge and with the PR's
//!   judge (`zoo-diff`). A PR that changes judge paths needs a green one for
//!   exactly its head, at most 36 h old.
//!
//! The judge's shell only downloads data (`artifacts.json`, `run-<id>.json`,
//! `marker-<artifact id>.json` into one directory); everything is decided
//! here. Provenance comes from the API, never from the file: the run is
//! `.github/workflows/rinzler.yml`, on branch `main` of this repository (not
//! a fork), at a commit that is on main, from an event that runs main's
//! workflow file (a pull request's run could upload any artifact).

use crate::util::{clean, is_commit, parse_utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

pub const MARKER_FORMAT: &str = "rinzler-last-run/1";
pub const WORKFLOW: &str = ".github/workflows/rinzler.yml";
/// Artifact of a run of main's judge over main.
pub const NIGHTLY_ARTIFACT: &str = "rinzler-last-run";
/// Artifact of a run of main's workflow over a PR head (`pr_sha` input).
pub const PR_ARTIFACT: &str = "rinzler-pr-marker";
/// Oldest marker the judge accepts.
pub const MAX_AGE_SECS: i64 = 36 * 3600;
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
    pub event: String,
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

/// Which marker the judge needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want<'a> {
    /// The newest run of main's judge over main.
    Nightly,
    /// A run of main's workflow over exactly this PR head.
    PrHead(&'a str),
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

/// Check the RINZLER marker the judge needs from the API data in `dir`.
/// `on_main(sha)` says whether a commit is on main (`git merge-base
/// --is-ancestor sha main`). Ok(summary) passes; every doubt is an Err.
pub fn verify_api_dir(
    dir: &Path,
    want: Want,
    on_main: &dyn Fn(&str) -> Result<bool, String>,
    now: i64,
) -> Result<String, String> {
    let (name, events): (&str, &[&str]) = match want {
        Want::Nightly => (NIGHTLY_ARTIFACT, &["schedule", "workflow_dispatch", "push"]),
        Want::PrHead(_) => (PR_ARTIFACT, &["workflow_dispatch"]),
    };
    let what = match want {
        Want::Nightly => "the nightly RINZLER run on main".to_string(),
        Want::PrHead(sha) => format!("a RINZLER run for this PR head {sha}"),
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
    // Newest first (RFC 3339 UTC strings sort by time).
    cands.sort_by(|a, b| s(b, &["created_at"]).cmp(&s(a, &["created_at"])));
    let mut skipped = 0;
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
        let genuine = s(&run, &["path"]) == Some(WORKFLOW)
            && events.contains(&s(&run, &["event"]).unwrap_or(""))
            && s(&run, &["head_branch"]) == Some("main")
            && is_commit(head)
            && s(a, &["workflow_run", "head_sha"]) == Some(head)
            && n(&run, &["repository", "id"]).is_some()
            && n(&run, &["repository", "id"]) == n(&run, &["head_repository", "id"])
            && on_main(head)?;
        if !genuine {
            skipped += 1;
            continue;
        }
        let marker: Option<Marker> =
            read_capped(&dir.join(format!("marker-{aid}.json")), MAX_MARKER)?
                .and_then(|t| serde_json::from_str(&t).ok());
        let want_sha = match want {
            Want::Nightly => head,
            Want::PrHead(sha) => {
                // Many PRs share the artifact name: the newest for this head.
                match &marker {
                    Some(m) if m.sha == sha => sha,
                    _ => continue,
                }
            }
        };
        let Some(m) = marker else {
            return Err(format!(
                "{what}: the newest run {rid} has no readable marker; failing closed"
            ));
        };
        let created = s(a, &["created_at"])
            .ok_or(format!("{what}: artifact without created_at"))
            .and_then(parse_utc)?;
        if now - created > MAX_AGE_SECS || created > now + 300 {
            return Err(format!(
                "{what}: run {rid} is {}h old (max {}h); failing closed",
                (now - created) / 3600,
                MAX_AGE_SECS / 3600
            ));
        }
        return check_stale(&m, now, MAX_AGE_SECS, Some(want_sha))
            .map(|ok| format!("{what}: run {rid}: {ok}"))
            .map_err(|e| format!("{what}: run {rid}: {e}; failing closed"));
    }
    Err(format!(
        "{what}: none found ({skipped} artifact(s) not from main's {WORKFLOW}); failing closed"
    ))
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
            event: "schedule".into(),
            finished_at: at,
            score: Score::default(),
            zoo_diff_ok: ok,
            ok,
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
    }

    impl Api {
        fn new(tag: &str) -> Api {
            let dir =
                std::env::temp_dir().join(format!("flynn-rinzler-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Api {
                dir,
                artifacts: vec![],
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn add(
            &mut self,
            id: u64,
            name: &str,
            created: &str,
            event: &str,
            path: &str,
            fork: bool,
            m: Option<&Marker>,
        ) {
            let head_repo = if fork { 99 } else { 5 };
            self.artifacts.push(json!({"id": id, "name": name, "expired": false, "created_at": created,
                "workflow_run": {"id": id + 1000, "repository_id": 5, "head_repository_id": head_repo,
                    "head_branch": "main", "head_sha": MAIN}}));
            let run = json!({"id": id + 1000, "path": path, "event": event, "head_branch": "main",
                "head_sha": MAIN, "repository": {"id": 5}, "head_repository": {"id": head_repo}});
            std::fs::write(
                self.dir.join(format!("run-{}.json", id + 1000)),
                run.to_string(),
            )
            .unwrap();
            if let Some(m) = m {
                std::fs::write(
                    self.dir.join(format!("marker-{id}.json")),
                    serde_json::to_string(m).unwrap(),
                )
                .unwrap();
            }
            std::fs::write(
                self.dir.join("artifacts.json"),
                json!({"artifacts": self.artifacts}).to_string(),
            )
            .unwrap();
        }

        fn check(&self, want: Want) -> Result<String, String> {
            verify_api_dir(&self.dir, want, &|sha| Ok(sha == MAIN), NOW)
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
    fn nightly_marker_fails_closed() {
        let mut api = Api::new("nightly");
        assert!(api.check(Want::Nightly).is_err(), "no data at all");
        std::fs::write(api.dir.join("artifacts.json"), "{\"artifacts\":[]}").unwrap();
        assert!(api.check(Want::Nightly).unwrap_err().contains("none found"));
        // Stale.
        api.add(
            1,
            NIGHTLY_ARTIFACT,
            OLD,
            "schedule",
            WORKFLOW,
            false,
            Some(&marker(MAIN, NOW - 49 * 3600, true)),
        );
        assert!(api.check(Want::Nightly).unwrap_err().contains("old"));
        // A fresh green one wins.
        api.add(
            2,
            NIGHTLY_ARTIFACT,
            FRESH,
            "schedule",
            WORKFLOW,
            false,
            Some(&marker(MAIN, NOW - 4800, true)),
        );
        assert!(api.check(Want::Nightly).is_ok());
        // A newer red one blocks.
        api.add(
            3,
            NIGHTLY_ARTIFACT,
            "2026-12-01T09:00:00Z",
            "workflow_dispatch",
            WORKFLOW,
            false,
            Some(&marker(MAIN, NOW - 1200, false)),
        );
        assert!(
            api.check(Want::Nightly)
                .unwrap_err()
                .contains("did not pass")
        );
        // Newer look-alikes from a pull_request run, another workflow or a fork are ignored.
        api.add(
            4,
            NIGHTLY_ARTIFACT,
            "2026-12-01T09:10:00Z",
            "pull_request",
            WORKFLOW,
            false,
            Some(&marker(MAIN, NOW - 600, true)),
        );
        api.add(
            5,
            NIGHTLY_ARTIFACT,
            "2026-12-01T09:11:00Z",
            "push",
            ".github/workflows/evidence.yml",
            false,
            Some(&marker(MAIN, NOW - 540, true)),
        );
        api.add(
            6,
            NIGHTLY_ARTIFACT,
            "2026-12-01T09:12:00Z",
            "schedule",
            WORKFLOW,
            true,
            Some(&marker(MAIN, NOW - 480, true)),
        );
        assert!(
            api.check(Want::Nightly)
                .unwrap_err()
                .contains("did not pass")
        );
        // The newest genuine run without a marker fails closed.
        api.add(
            7,
            NIGHTLY_ARTIFACT,
            "2026-12-01T09:13:00Z",
            "schedule",
            WORKFLOW,
            false,
            None,
        );
        assert!(
            api.check(Want::Nightly)
                .unwrap_err()
                .contains("no readable marker")
        );
    }

    /// R7 (review-2 J-12.a): a PR that changes the judge needs a green
    /// RINZLER run of main's workflow over exactly its head.
    #[test]
    fn pr_marker_must_match_the_head() {
        let mut api = Api::new("pr");
        std::fs::write(api.dir.join("artifacts.json"), "{\"artifacts\":[]}").unwrap();
        assert!(
            api.check(Want::PrHead(PR))
                .unwrap_err()
                .contains("none found")
        );
        // A marker for another head does not count.
        api.add(
            1,
            PR_ARTIFACT,
            FRESH,
            "workflow_dispatch",
            WORKFLOW,
            false,
            Some(&marker(MAIN, NOW - 600, true)),
        );
        assert!(api.check(Want::PrHead(PR)).is_err());
        // A nightly marker does not count either.
        api.add(
            2,
            NIGHTLY_ARTIFACT,
            FRESH,
            "workflow_dispatch",
            WORKFLOW,
            false,
            Some(&marker(PR, NOW - 600, true)),
        );
        assert!(api.check(Want::PrHead(PR)).is_err());
        // Red for this head: blocked.
        api.add(
            3,
            PR_ARTIFACT,
            "2026-12-01T08:30:00Z",
            "workflow_dispatch",
            WORKFLOW,
            false,
            Some(&marker(PR, NOW - 500, false)),
        );
        assert!(
            api.check(Want::PrHead(PR))
                .unwrap_err()
                .contains("did not pass")
        );
        // Green and newer for this head: ok.
        api.add(
            4,
            PR_ARTIFACT,
            "2026-12-01T08:40:00Z",
            "workflow_dispatch",
            WORKFLOW,
            false,
            Some(&marker(PR, NOW - 400, true)),
        );
        assert!(api.check(Want::PrHead(PR)).is_ok());
        // A push-event artifact is not a dispatch of main's workflow for a PR.
        api.add(
            5,
            PR_ARTIFACT,
            "2026-12-01T08:50:00Z",
            "push",
            WORKFLOW,
            false,
            Some(&marker(PR, NOW - 300, false)),
        );
        assert!(api.check(Want::PrHead(PR)).is_ok());
    }
}
