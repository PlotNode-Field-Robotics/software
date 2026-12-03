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
//! - `rinzler-pr-marker`: main's `rinzler-pr.yml`, dispatched on main with
//!   `pr_sha=<PR head>`, ran the zoo with main's judge and with the PR's
//!   judge (`zoo-diff`; the PR's judge only inside the sandbox). A PR that changes judge paths needs a green one for
//!   exactly its head, at most 36 h old.
//!
//! The judge's shell only downloads data (`artifacts.json`, `run-<id>.json`,
//! `marker-<artifact id>.json` into one directory); everything is decided
//! here. Provenance comes from the API, never from the file: see
//! [`verify_api_dir`].

use crate::util::{clean, is_commit, parse_utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

pub const MARKER_FORMAT: &str = "rinzler-last-run/1";
/// The nightly (schedule or dispatch on main; main's judge over main).
pub const WORKFLOW: &str = ".github/workflows/rinzler.yml";
/// PR runs (dispatch on main with `pr_sha`): the PR's judge only inside the
/// tests-run sandbox, main's judge and zoo from main.
pub const PR_WORKFLOW: &str = ".github/workflows/rinzler-pr.yml";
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

/// Check the RINZLER marker the judge needs from the API data in `dir`:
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
    let (name, workflow, events): (&str, &str, &[&str]) = match want {
        Want::Nightly => (
            NIGHTLY_ARTIFACT,
            WORKFLOW,
            &["schedule", "workflow_dispatch"],
        ),
        Want::PrHead(_) => (PR_ARTIFACT, PR_WORKFLOW, &["workflow_dispatch"]),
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
        let event = s(&run, &["event"]).unwrap_or("");
        let genuine = n(&run, &["id"]) == Some(rid)
            && s(&run, &["path"]) == Some(workflow)
            && events.contains(&event)
            && s(&run, &["head_branch"]) == Some("main")
            && is_commit(head)
            && s(a, &["workflow_run", "head_sha"]) == Some(head)
            && n(&run, &["repository", "id"]).is_some()
            && n(&run, &["repository", "id"]) == n(&run, &["head_repository", "id"])
            && s(&run, &["status"]) == Some("completed")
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
        let fail = |why: String| Err(format!("{what}: run {rid}: {why}; failing closed"));
        if matches!(want, Want::PrHead(_)) && !same_zoo(head)? {
            return fail(format!(
                "it ran main's zoo at {head}, which differs from main's zoo/ now; dispatch rinzler-pr.yml again"
            ));
        }
        if s(&run, &["conclusion"]) != Some("success") {
            return fail(format!(
                "concluded {:?}, not success",
                clean(s(&run, &["conclusion"]).unwrap_or("none"), 40)
            ));
        }
        let same_name = read_capped(&dir.join(format!("run-{rid}-artifacts.json")), 1 << 20)?
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v.get("artifacts").and_then(Value::as_array).cloned())
            .map(|v| v.iter().filter(|x| s(x, &["name"]) == Some(name)).count());
        if same_name != Some(1) {
            return fail(format!(
                "the run must hold exactly one {name} artifact (found {same_name:?})"
            ));
        }
        let Some(m) = marker else {
            return fail("no readable marker".into());
        };
        if m.run_id != rid || m.event != event {
            return fail(format!(
                "marker names run {} ({}), not this run ({event})",
                m.run_id,
                clean(&m.event, 40)
            ));
        }
        let created = s(a, &["created_at"])
            .ok_or(format!("{what}: artifact without created_at"))
            .and_then(parse_utc)?;
        if now - created > MAX_AGE_SECS || created > now + 300 {
            return fail(format!(
                "{}h old (max {}h)",
                (now - created) / 3600,
                MAX_AGE_SECS / 3600
            ));
        }
        return check_stale(&m, now, MAX_AGE_SECS, Some(want_sha))
            .map(|ok| format!("{what}: run {rid}: {ok}"))
            .or_else(fail);
    }
    Err(format!(
        "{what}: none found ({skipped} artifact(s) not from a completed run of main's {workflow}); failing closed"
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
            Api {
                dir,
                artifacts: vec![],
            }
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
            self.write(
                &format!("run-{rid}.json"),
                &json!({"id": rid, "path": x.path, "event": x.event, "head_branch": "main",
                    "head_sha": MAIN, "status": "completed", "conclusion": x.conclusion,
                    "repository": {"id": 5}, "head_repository": {"id": head_repo}}),
            );
            self.write(
                &format!("run-{rid}-artifacts.json"),
                &json!({"artifacts": [{"name": x.name}, {"name": "other"}]}),
            );
            if let Some((sha, at, ok)) = x.marker {
                let mut m = marker(sha, at, ok);
                m.run_id = rid;
                m.event = x.event.into();
                self.write(
                    &format!("marker-{}.json", x.id),
                    &serde_json::to_value(&m).unwrap(),
                );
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
        // Newer look-alikes are not candidates: a push run (a wip push of
        // rinzler.yml, or PR code), a pull_request run, another workflow
        // (rinzler-pr.yml included), a fork.
        for (id, event, path, fork) in [
            (3, "push", WORKFLOW, false),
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
        let mut other = run.clone();
        other["id"] = json!(55);
        api.write("run-1001.json", &other);
        assert!(api.check(Want::Nightly).unwrap_err().contains("none found"));
        let mut running = run.clone();
        running["status"] = json!("in_progress");
        api.write("run-1001.json", &running);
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
        x.event = "push";
        api.add(x);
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
}
