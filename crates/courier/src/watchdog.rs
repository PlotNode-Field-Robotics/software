//! W-1: the courier publishes only while FLYNN LIVES is alive.
//!
//! FLYNN LIVES runs from `main`'s own code, so whoever can push to `main` with
//! the ruleset off could also switch it off (disable the workflow, or edit it
//! to pass). The courier checks it from outside, on the Mac, before the
//! first publish of every run: the newest completed run of
//! `.github/workflows/flynn-lives.yml` on upstream `main`, at the tip the
//! courier just fetched, must have succeeded less than [`MAX_AGE_SECS`] ago.
//! A stale, red or missing run stops publishing and raises an alert (a
//! missing heartbeat is itself the alarm).
//!
//! Bootstrap: until FLYNN LIVES first passes (it needs a signed settings
//! baseline), a human can write a short waiver ([`read_waiver`]); every run
//! that uses it raises an alert.

use crate::github::Api;
use crate::layout::{Layout, open_private_file};
use crate::util::{parse_utc, utc_rfc3339};
use serde_json::Value;

/// The workflow file name (API path segment) and its repository path.
pub const WORKFLOW_FILE: &str = "flynn-lives.yml";
pub const WORKFLOW_PATH: &str = ".github/workflows/flynn-lives.yml";
/// A nightly run plus two hours of GitHub's schedule slack.
pub const MAX_AGE_SECS: u64 = 26 * 3600;
/// Events whose runs count (nightly, manual, and the run on each merge).
pub const EVENTS: [&str; 3] = ["schedule", "workflow_dispatch", "push"];
/// N-12: how long after a new main tip the courier waits quietly for the
/// FLYNN LIVES run on it (the run on push to main) before it alerts.
pub const GRACE_SECS: u64 = 2 * 3600;

/// What the courier does about FLYNN LIVES this run.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Green and fresh at the tip: publish.
    Alive(String),
    /// No completed run at a tip younger than [`GRACE_SECS`]: leave the
    /// requests in the inbox, no alert.
    Wait(String),
    /// Stale, red or missing: publish nothing, alert.
    Dead(String),
}

/// [`verdict`], with the grace period for a new tip (`tip_time`: the tip
/// commit's committer time).
pub fn decide(list: &Value, upstream: &str, tip: &str, now: u64, tip_time: u64) -> Verdict {
    match verdict(list, upstream, tip, now) {
        Ok(line) => Verdict::Alive(line),
        Err(e) if e.starts_with(NO_RUN) && now.saturating_sub(tip_time) <= GRACE_SECS => {
            Verdict::Wait(format!(
                "waiting for the FLYNN LIVES run on the new main tip {tip}"
            ))
        }
        Err(e) => Verdict::Dead(e),
    }
}

const NO_RUN: &str = "no completed FLYNN LIVES run";

/// Longest waiver a human may write.
pub const MAX_WAIVER_SECS: u64 = 7 * 86_400;

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// Decide from a `workflow_runs` list. Ok carries a one-line description.
pub fn verdict(list: &Value, upstream: &str, tip: &str, now: u64) -> Result<String, String> {
    let runs = list["workflow_runs"]
        .as_array()
        .ok_or("GitHub's workflow run list is not a list")?;
    let ours = |r: &&Value| {
        s(r, "path") == WORKFLOW_PATH
            && s(r, "head_sha") == tip
            && s(r, "head_branch") == "main"
            && s(r, "status") == "completed"
            && EVENTS.contains(&s(r, "event"))
            && s(&r["repository"], "full_name").eq_ignore_ascii_case(upstream)
            && s(&r["head_repository"], "full_name").eq_ignore_ascii_case(upstream)
    };
    let newest = runs
        .iter()
        .filter(ours)
        .filter_map(|r| Some((parse_utc(s(r, "updated_at"))?, r)))
        .max_by_key(|(t, r)| (*t, r.get("id").and_then(Value::as_u64).unwrap_or(0)));
    let Some((at, run)) = newest else {
        return Err(format!("{NO_RUN} on upstream main at {tip}"));
    };
    let id = run.get("id").and_then(Value::as_u64).unwrap_or(0);
    if s(run, "conclusion") != "success" {
        return Err(format!(
            "the newest FLYNN LIVES run on main {tip} (run {id}) is not green"
        ));
    }
    if at > now.saturating_add(300) {
        return Err(format!("FLYNN LIVES run {id} finished in the future"));
    }
    if now.saturating_sub(at) > MAX_AGE_SECS {
        return Err(format!(
            "the newest FLYNN LIVES run on main {tip} (run {id}) finished at {}, more than 26 h ago",
            utc_rfc3339(at)
        ));
    }
    Ok(format!(
        "FLYNN LIVES run {id} on main {tip} is green ({})",
        utc_rfc3339(at)
    ))
}

/// Ask GitHub and decide.
pub fn check(
    api: &mut dyn Api,
    upstream: &str,
    tip: &str,
    now: u64,
    tip_time: u64,
) -> Result<Verdict, String> {
    let list = api.call(
        "GET",
        &format!(
            "repos/{upstream}/actions/workflows/{WORKFLOW_FILE}/runs?branch=main&head_sha={tip}&status=completed&per_page=50"
        ),
        None,
    )?;
    Ok(decide(&list, upstream, tip, now, tip_time))
}

/// The waiver file: one line `until=<YYYY-MM-DDTHH:MM:SSZ>`, owned by the
/// courier, 0600. Ok(Some(until)) while it holds, Ok(None) when there is no
/// file or it has expired; a malformed or too long waiver is an error.
pub fn read_waiver(layout: &Layout, uid: u32, now: u64) -> Result<Option<u64>, String> {
    use std::io::Read;
    let p = layout.waiver();
    if std::fs::symlink_metadata(&p).is_err() {
        return Ok(None);
    }
    let mut text = String::new();
    open_private_file(&p, uid, "watchdog waiver")?
        .take(200)
        .read_to_string(&mut text)
        .map_err(|_| "watchdog waiver: not readable text".to_string())?;
    let until = text
        .strip_suffix('\n')
        .unwrap_or(&text)
        .strip_prefix("until=")
        .and_then(parse_utc)
        .ok_or("watchdog waiver: want one line until=YYYY-MM-DDTHH:MM:SSZ")?;
    if until <= now {
        return Ok(None);
    }
    if until - now > MAX_WAIVER_SECS {
        return Err("watchdog waiver: longer than 7 days; refusing it".into());
    }
    Ok(Some(until))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const UP: &str = "Org-X/software";

    fn tip() -> String {
        "a".repeat(40)
    }

    fn run(id: u64, at: &str, concl: &str) -> Value {
        json!({
            "id": id, "path": WORKFLOW_PATH, "head_sha": tip(), "head_branch": "main",
            "status": "completed", "conclusion": concl, "event": "schedule", "updated_at": at,
            "repository": { "full_name": UP }, "head_repository": { "full_name": UP },
        })
    }

    const NOW: u64 = 1_800_000_000; // 2027-01-15T08:00:00Z
    // The limits as the design states them, written out here so the tests
    // check the values themselves, not whatever the constants hold.
    const AGE_26_H: u64 = 93_600;
    const GRACE_2_H: u64 = 7_200;
    const WAIVER_7_DAYS: u64 = 604_800;

    #[test]
    fn green_fresh_run_on_the_tip_passes() {
        let at = utc_rfc3339(NOW - 3600);
        let ok = verdict(
            &json!({ "workflow_runs": [run(7, &at, "success")] }),
            UP,
            &tip(),
            NOW,
        )
        .unwrap();
        assert!(ok.contains("run 7") && ok.contains("green"), "{ok}");
        // Exactly 26 h is still fine; one second more is not.
        let edge = utc_rfc3339(NOW - AGE_26_H);
        assert!(
            verdict(
                &json!({ "workflow_runs": [run(1, &edge, "success")] }),
                UP,
                &tip(),
                NOW
            )
            .is_ok()
        );
        let old = utc_rfc3339(NOW - AGE_26_H - 1);
        let e = verdict(
            &json!({ "workflow_runs": [run(1, &old, "success")] }),
            UP,
            &tip(),
            NOW,
        )
        .unwrap_err();
        assert!(e.contains("more than 26 h"), "{e}");
        let fut = utc_rfc3339(NOW + 301);
        assert!(
            verdict(
                &json!({ "workflow_runs": [run(1, &fut, "success")] }),
                UP,
                &tip(),
                NOW
            )
            .unwrap_err()
            .contains("future")
        );
        let soon = utc_rfc3339(NOW + 300);
        assert!(
            verdict(
                &json!({ "workflow_runs": [run(1, &soon, "success")] }),
                UP,
                &tip(),
                NOW
            )
            .is_ok()
        );
    }

    #[test]
    fn the_newest_run_decides() {
        let a = utc_rfc3339(NOW - 7200);
        let b = utc_rfc3339(NOW - 3600);
        let runs = json!({ "workflow_runs": [run(1, &a, "success"), run(2, &b, "failure")] });
        assert!(
            verdict(&runs, UP, &tip(), NOW)
                .unwrap_err()
                .contains("run 2")
        );
        let runs = json!({ "workflow_runs": [run(2, &b, "success"), run(1, &a, "failure")] });
        assert!(verdict(&runs, UP, &tip(), NOW).unwrap().contains("run 2"));
        // Same time: the higher run id.
        let runs = json!({ "workflow_runs": [run(3, &b, "failure"), run(4, &b, "success")] });
        assert!(verdict(&runs, UP, &tip(), NOW).unwrap().contains("run 4"));
        let runs = json!({ "workflow_runs": [run(4, &b, "failure"), run(3, &b, "success")] });
        assert!(verdict(&runs, UP, &tip(), NOW).is_err());
    }

    #[test]
    fn runs_that_are_not_ours_do_not_count() {
        let at = utc_rfc3339(NOW - 60);
        for (k, v) in [
            ("path", json!(".github/workflows/other.yml")),
            ("head_sha", json!("b".repeat(40))),
            ("head_branch", json!("wip/x")),
            ("status", json!("in_progress")),
            ("event", json!("pull_request")),
            ("repository", json!({ "full_name": "evil/software" })),
            ("head_repository", json!({ "full_name": "bot-x/software" })),
            ("updated_at", json!("yesterday")),
        ] {
            let mut r = run(1, &at, "success");
            r[k] = v;
            let e = verdict(&json!({ "workflow_runs": [r] }), UP, &tip(), NOW).unwrap_err();
            assert!(e.contains("no completed FLYNN LIVES run"), "{k}: {e}");
        }
        for ev in EVENTS {
            let mut r = run(1, &at, "success");
            r["event"] = json!(ev);
            assert!(
                verdict(&json!({ "workflow_runs": [r] }), UP, &tip(), NOW).is_ok(),
                "{ev}"
            );
        }
        assert!(
            verdict(&json!({}), UP, &tip(), NOW)
                .unwrap_err()
                .contains("not a list")
        );
        for c in ["failure", "cancelled", "skipped", ""] {
            assert!(
                verdict(
                    &json!({ "workflow_runs": [run(1, &at, c)] }),
                    UP,
                    &tip(),
                    NOW
                )
                .unwrap_err()
                .contains("not green")
            );
        }
    }

    #[test]
    fn a_new_tip_is_waited_for_quietly_then_alerted() {
        let none = json!({ "workflow_runs": [] });
        let tip_time = NOW - 600;
        assert!(matches!(
            decide(&none, UP, &tip(), NOW, tip_time),
            Verdict::Wait(_)
        ));
        assert!(matches!(
            decide(&none, UP, &tip(), NOW, NOW - GRACE_2_H),
            Verdict::Wait(_)
        ));
        assert!(matches!(
            decide(&none, UP, &tip(), NOW, NOW - GRACE_2_H - 1),
            Verdict::Dead(_)
        ));
        // A red run is never waited for.
        let red = json!({ "workflow_runs": [run(1, &utc_rfc3339(NOW - 60), "failure")] });
        assert!(matches!(
            decide(&red, UP, &tip(), NOW, tip_time),
            Verdict::Dead(_)
        ));
        let green = json!({ "workflow_runs": [run(1, &utc_rfc3339(NOW - 60), "success")] });
        assert!(matches!(
            decide(&green, UP, &tip(), NOW, tip_time),
            Verdict::Alive(_)
        ));
        assert!(matches!(
            decide(&json!({}), UP, &tip(), NOW, tip_time),
            Verdict::Dead(_)
        ));
    }

    #[test]
    fn waivers() {
        use std::os::unix::fs::PermissionsExt;
        let home = crate::test_dir("courier-waiver");
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let l = Layout::under_home(&home);
        l.ensure().unwrap();
        let uid = crate::layout::current_uid(&l.root).unwrap();
        assert_eq!(read_waiver(&l, uid, NOW).unwrap(), None);
        let w = |t: &str| {
            let _ = std::fs::remove_file(l.waiver());
            std::fs::write(l.waiver(), t).unwrap();
            std::fs::set_permissions(l.waiver(), std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        w(&format!("until={}\n", utc_rfc3339(NOW + 86_400)));
        assert_eq!(read_waiver(&l, uid, NOW).unwrap(), Some(NOW + 86_400));
        w(&format!("until={}", utc_rfc3339(NOW + WAIVER_7_DAYS)));
        assert_eq!(
            read_waiver(&l, uid, NOW).unwrap(),
            Some(NOW + WAIVER_7_DAYS)
        );
        w(&format!("until={}\n", utc_rfc3339(NOW + WAIVER_7_DAYS + 1)));
        assert!(read_waiver(&l, uid, NOW).unwrap_err().contains("7 days"));
        w(&format!("until={}\n", utc_rfc3339(NOW)));
        assert_eq!(read_waiver(&l, uid, NOW).unwrap(), None, "expired");
        for bad in [
            "",
            "until=tomorrow\n",
            "2027-01-16T00:00:00Z\n",
            "until=2027-01-16T00:00:00Z\n\n",
        ] {
            w(bad);
            assert!(
                read_waiver(&l, uid, NOW).unwrap_err().contains("until="),
                "{bad:?}"
            );
        }
        w(&format!("until={}\n", utc_rfc3339(NOW + 60)));
        std::fs::set_permissions(l.waiver(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_waiver(&l, uid, NOW).unwrap_err().contains("chmod 600"));
        std::fs::remove_dir_all(&home).unwrap();
    }
}
