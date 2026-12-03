//! W-1a and N-3: what the courier remembers about upstream between runs.
//!
//! FLYNN LIVES runs `main`'s own code. A push that edits its workflow or its
//! crate would make it green at the new tip, and the freshness check (W-1)
//! would accept that run. So the courier keeps, in a courier-private file
//! (`watchdog-pin`), the state it last verified:
//! - the commit, and the hashes of `.github/workflows/flynn-lives.yml` and
//!   `crates/flynn-lives` there. When they change, every first-parent commit
//!   on main since the pinned one that touched them must be a SAILER merge:
//!   two parents, subject `Merge PR #N (<head>)` naming the second parent,
//!   the head's tree, authored by the SAILER App and committed and signed by
//!   GitHub, with a successful `ci-ok` check run from the SAILER App on the
//!   head. The judge only posts that `ci-ok` for a change to protected paths
//!   when a valid FLYNN card covers it, so this is "a carded SAILER merge";
//!   FLYNN LIVES re-checks the card itself every night. Main itself must only
//!   grow (the pinned commit stays an ancestor of the tip).
//! - the FLYNN LIVES ledger (branch `flynn-ledger`) as last seen: its line
//!   count, the hash of those lines and the highest settings baseline
//!   serial. The ledger may only grow, and the serial floor never drops. This
//!   anchor lives off GitHub, so a ledger restored to an older attested state
//!   is caught here even though it passes every check on GitHub (N-3).
//!
//! The first run has nothing to compare with: it records what it sees and
//! raises an alert.

use crate::git::Git;
use crate::github::Api;
use crate::layout::{self, Layout};
use crate::util::{is_oid, is_sha256_hex, sha256_hex};
use serde_json::{Value, json};

pub const WORKFLOW_PATH: &str = ".github/workflows/flynn-lives.yml";
pub const CRATE_PATH: &str = "crates/flynn-lives";
/// The SAILER App: the only author of merges into main (see `flynn::miracle`).
pub const SAILER_LOGIN: &str = "plotnode-sailer[bot]";
pub const SAILER_APP_ID: u64 = 6_012_624;

/// What the courier last verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub commit: String,
    /// Object ids at `commit`, or `absent`.
    pub workflow: String,
    pub krate: String,
    pub ledger_lines: u64,
    /// sha256 of the first `ledger_lines` lines (each with its newline).
    pub ledger_prefix: String,
    pub serial_floor: u64,
}

pub const ABSENT: &str = "absent";

fn obj(git: &Git, tip: &str, path: &str) -> Result<String, String> {
    Ok(git
        .oid(&format!("{tip}:{path}"))?
        .unwrap_or_else(|| ABSENT.to_string()))
}

/// Line count, prefix hash and highest baseline serial of a ledger text.
pub fn ledger_state(text: &str) -> Result<(u64, String, u64), String> {
    if !text.is_empty() && !text.ends_with('\n') {
        return Err("the ledger's last line is incomplete".into());
    }
    let mut serial = 0;
    let mut n = 0;
    for line in text.lines() {
        n += 1;
        let v: Value =
            serde_json::from_str(line).map_err(|_| format!("ledger line {n} is not JSON"))?;
        if v["kind"] == "baseline" {
            serial = serial.max(v["serial"].as_u64().unwrap_or(0));
        }
    }
    Ok((n, sha256_hex(text.as_bytes()), serial))
}

/// The pin for upstream `tip` and the ledger text (empty: no ledger branch).
pub fn current(git: &Git, tip: &str, ledger: &str) -> Result<Pin, String> {
    let (ledger_lines, ledger_prefix, serial_floor) = ledger_state(ledger)?;
    Ok(Pin {
        commit: tip.to_string(),
        workflow: obj(git, tip, WORKFLOW_PATH)?,
        krate: obj(git, tip, CRATE_PATH)?,
        ledger_lines,
        ledger_prefix,
        serial_floor,
    })
}

pub fn render(p: &Pin) -> String {
    format!(
        "{}\n",
        json!({
            "v": 1, "commit": p.commit, "workflow": p.workflow, "crate": p.krate,
            "ledger_lines": p.ledger_lines, "ledger_prefix": p.ledger_prefix,
            "serial_floor": p.serial_floor,
        })
    )
}

pub fn parse(text: &str) -> Result<Pin, String> {
    let bad = || "watchdog-pin is damaged".to_string();
    let v: Value = serde_json::from_str(text).map_err(|_| bad())?;
    let s = |k: &str| v[k].as_str().map(str::to_string).ok_or_else(bad);
    let n = |k: &str| v[k].as_u64().ok_or_else(bad);
    let p = Pin {
        commit: s("commit")?,
        workflow: s("workflow")?,
        krate: s("crate")?,
        ledger_lines: n("ledger_lines")?,
        ledger_prefix: s("ledger_prefix")?,
        serial_floor: n("serial_floor")?,
    };
    let id_ok = |x: &str| x == ABSENT || is_oid(x);
    if v["v"] != json!(1)
        || !is_oid(&p.commit)
        || !id_ok(&p.workflow)
        || !id_ok(&p.krate)
        || !is_sha256_hex(&p.ledger_prefix)
        || render(&p) != text
    {
        return Err(bad());
    }
    Ok(p)
}

pub fn load(layout: &Layout, uid: u32) -> Result<Option<Pin>, String> {
    use std::io::Read;
    let path = layout.pin();
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    let mut t = String::new();
    layout::open_private_file(&path, uid, "watchdog-pin")?
        .take(4096)
        .read_to_string(&mut t)
        .map_err(|_| "watchdog-pin is damaged".to_string())?;
    parse(&t).map(Some)
}

pub fn save(layout: &Layout, p: &Pin) -> Result<(), String> {
    layout::replace_private(&layout.pin(), render(p).as_bytes(), 0o600)
}

/// N-3: the ledger only grows and its serial floor never drops.
pub fn check_ledger(old: &Pin, ledger: &str) -> Result<(), String> {
    let lines: Vec<&str> = ledger.split_inclusive('\n').collect();
    let n = usize::try_from(old.ledger_lines).map_err(|_| "watchdog-pin is damaged")?;
    if lines.len() < n {
        return Err(format!(
            "the FLYNN LIVES ledger has {} line(s), fewer than the {n} last seen (rolled back?)",
            lines.len()
        ));
    }
    if sha256_hex(lines[..n].concat().as_bytes()) != old.ledger_prefix {
        return Err(
            "the FLYNN LIVES ledger no longer starts with the lines last seen (rewritten?)".into(),
        );
    }
    let (_, _, serial) = ledger_state(ledger)?;
    if serial < old.serial_floor {
        return Err(format!(
            "the ledger's settings baseline serial {serial} is below the floor {} last seen",
            old.serial_floor
        ));
    }
    Ok(())
}

fn text(b: Vec<u8>) -> String {
    String::from_utf8_lossy(&b).trim().to_string()
}

/// A commit on main that changed the watchdog must be a SAILER merge with a
/// successful SAILER `ci-ok` on its head.
pub fn check_sailer_merge(
    git: &Git,
    api: &mut dyn Api,
    upstream: &str,
    c: &str,
) -> Result<(), String> {
    let bad = |why: &str| Err(format!("main commit {c} changed FLYNN LIVES but {why}"));
    let parents: Vec<String> =
        text(git.run(&["rev-list", "--parents", "-n", "1", "--end-of-options", c])?)
            .split_whitespace()
            .skip(1)
            .map(str::to_string)
            .collect();
    let subject = text(git.run(&["log", "-n", "1", "--format=%s", "--end-of-options", c])?);
    let head = subject
        .strip_prefix("Merge PR #")
        .and_then(|r| r.split_once(" ("))
        .filter(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|(_, r)| r.strip_suffix(')'))
        .filter(|h| is_oid(h))
        .map(str::to_string);
    let Some(head) = head else {
        return bad("is not a SAILER merge (subject)");
    };
    if parents.len() != 2 || parents[1] != head {
        return bad("is not a SAILER merge (parents)");
    }
    if git.oid(&format!("{c}^{{tree}}"))? != git.oid(&format!("{head}^{{tree}}"))? {
        return bad("its tree is not the merged head's tree");
    }
    let v = api.call("GET", &format!("repos/{upstream}/commits/{c}"), None)?;
    if v["author"]["login"] != SAILER_LOGIN
        || v["committer"]["login"] != "web-flow"
        || v["commit"]["verification"]["verified"] != json!(true)
    {
        return bad("it was not merged by the SAILER App and signed by GitHub");
    }
    let runs = api.call(
        "GET",
        &format!(
            "repos/{upstream}/commits/{head}/check-runs?check_name=ci-ok&app_id={SAILER_APP_ID}"
        ),
        None,
    )?;
    let judged = runs["check_runs"].as_array().is_some_and(|a| {
        a.iter().any(|r| {
            r["app"]["id"] == json!(SAILER_APP_ID)
                && r["name"] == "ci-ok"
                && r["status"] == "completed"
                && r["conclusion"] == "success"
        })
    });
    if !judged {
        return bad("its head has no successful ci-ok from the SAILER App");
    }
    Ok(())
}

/// Compare upstream now with the pin. Ok(Some(note)) when the pin was set
/// for the first time; the caller saves `now` on success.
pub fn verify(
    git: &Git,
    api: &mut dyn Api,
    upstream: &str,
    old: Option<&Pin>,
    now: &Pin,
    ledger: &str,
) -> Result<Option<String>, String> {
    let Some(old) = old else {
        return Ok(Some(format!(
            "the FLYNN LIVES pin is set for the first time, at main {}",
            now.commit
        )));
    };
    check_ledger(old, ledger)?;
    if !git.is_ancestor(&old.commit, &now.commit)? {
        return Err(format!(
            "main {} does not descend from {}, last seen (rewritten?)",
            now.commit, old.commit
        ));
    }
    if old.workflow != now.workflow || old.krate != now.krate {
        let range = format!("{}..{}", old.commit, now.commit);
        let commits = text(git.run(&[
            "log",
            "--first-parent",
            "--format=%H",
            "--end-of-options",
            &range,
            "--",
            WORKFLOW_PATH,
            CRATE_PATH,
        ])?);
        if commits.is_empty() {
            return Err(
                "FLYNN LIVES changed but no commit on main's first-parent chain shows it".into(),
            );
        }
        for c in commits.lines() {
            check_sailer_merge(git, api, upstream, c)?;
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_state_counts_and_floors() {
        let t = "{\"kind\":\"verdict\"}\n{\"kind\":\"baseline\",\"serial\":2}\n{\"kind\":\"baseline\",\"serial\":1}\n";
        let (n, h, s) = ledger_state(t).unwrap();
        assert_eq!((n, s), (3, 2));
        assert_eq!(h, sha256_hex(t.as_bytes()));
        assert_eq!(ledger_state("").unwrap().0, 0);
        assert!(ledger_state("{}").is_err());
        assert!(ledger_state("x\n").is_err());
    }

    fn pin(lines: u64, prefix: &str, floor: u64) -> Pin {
        Pin {
            commit: "a".repeat(40),
            workflow: ABSENT.into(),
            krate: "b".repeat(40),
            ledger_lines: lines,
            ledger_prefix: prefix.into(),
            serial_floor: floor,
        }
    }

    #[test]
    fn the_ledger_may_only_grow() {
        let one = "{\"kind\":\"baseline\",\"serial\":2}\n";
        let two = format!("{one}{{\"kind\":\"verdict\"}}\n");
        let p = pin(1, &sha256_hex(one.as_bytes()), 2);
        assert!(check_ledger(&p, one).is_ok());
        assert!(check_ledger(&p, &two).is_ok());
        assert!(check_ledger(&p, "").unwrap_err().contains("rolled back"));
        let other = "{\"kind\":\"baseline\",\"serial\":3}\n";
        assert!(check_ledger(&p, other).unwrap_err().contains("rewritten"));
        let high = pin(0, &sha256_hex(b""), 5);
        assert!(
            check_ledger(&high, &two)
                .unwrap_err()
                .contains("below the floor 5")
        );
    }

    /// GitHub's answers for one merge commit and its head's check runs.
    struct Answers {
        commit: Value,
        run: Value,
    }

    impl Api for Answers {
        fn preflight(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn call(&mut self, method: &str, path: &str, _: Option<&Value>) -> Result<Value, String> {
            assert_eq!(method, "GET");
            if path.contains("/check-runs?check_name=ci-ok") {
                Ok(json!({ "check_runs": [self.run.clone()] }))
            } else if path.starts_with("repos/o/r/commits/") {
                Ok(self.commit.clone())
            } else {
                Err(format!("unexpected {path}"))
            }
        }
    }

    /// `git <args>` in `dir` with `input` on stdin; stdout, trimmed.
    fn git_in(dir: &std::path::Path, args: &[&str], input: &str) -> String {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut c = Command::new(crate::git::GIT)
            .env_clear()
            .envs(crate::env::CHILD_ENV)
            .envs([
                ("GIT_AUTHOR_NAME", "Test"),
                ("GIT_AUTHOR_EMAIL", "test@example.com"),
                ("GIT_AUTHOR_DATE", "@1800000000 +0000"),
                ("GIT_COMMITTER_NAME", "Test"),
                ("GIT_COMMITTER_EMAIL", "test@example.com"),
                ("GIT_COMMITTER_DATE", "@1800000000 +0000"),
            ])
            .arg("--git-dir")
            .arg(dir)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success(), "git {args:?}");
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    }

    /// W-1a: every part of "a carded SAILER merge" is checked on its own.
    #[test]
    fn only_a_signed_sailer_merge_with_a_green_sailer_ci_ok_passes() {
        let d = crate::test_dir("courier-sailer");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let dir = d.join("up.git");
        Git::none()
            .run(&["init", "-q", "--bare", dir.to_str().unwrap()])
            .unwrap();
        let git = Git::bare(&dir);
        let t0 = git_in(&dir, &["mktree"], "");
        let blob = git_in(&dir, &["hash-object", "-w", "--stdin"], "name: v2\n");
        let t1 = git_in(&dir, &["mktree"], &format!("100644 blob {blob}\tw.yml\n"));
        let commit = |tree: &str, parents: &[&str], msg: &str| {
            let mut a = vec!["commit-tree", tree];
            for p in parents {
                a.extend(["-p", p]);
            }
            a.extend(["-m", msg]);
            git_in(&dir, &a, "")
        };
        let base = commit(&t0, &[], "base");
        let head = commit(&t1, &[&base], "change the watchdog");
        let twin = commit(&t1, &[&base], "the same tree, another commit");
        let good = commit(&t1, &[&base, &head], &format!("Merge PR #7 ({head})"));
        let signed = json!({ "author": { "login": SAILER_LOGIN },
            "committer": { "login": "web-flow" }, "commit": { "verification": { "verified": true } } });
        let green = json!({ "app": { "id": SAILER_APP_ID }, "name": "ci-ok",
            "status": "completed", "conclusion": "success" });
        let check = |c: &str, commit: &Value, run: &Value| {
            let mut api = Answers {
                commit: commit.clone(),
                run: run.clone(),
            };
            check_sailer_merge(&git, &mut api, "o/r", c)
        };
        assert_eq!(check(&good, &signed, &green), Ok(()));
        // The subject: "Merge PR #<digits> (<the head>)".
        for subject in [
            format!("Merge PR #7a ({head})"),
            format!("Merge PR #x7 ({head})"),
            format!("Merge PR # ({head})"),
            format!("Merge PR #7 ({head}"),
            format!("Merged PR #7 ({head})"),
        ] {
            let c = commit(&t1, &[&base, &head], &subject);
            let e = check(&c, &signed, &green).unwrap_err();
            assert!(
                e.ends_with("is not a SAILER merge (subject)"),
                "{subject}: {e}"
            );
        }
        // The parents: exactly two, the second being the head the subject names.
        for (parents, names) in [
            (vec![base.as_str(), head.as_str()], twin.as_str()),
            (
                vec![base.as_str(), head.as_str(), twin.as_str()],
                head.as_str(),
            ),
            (vec![base.as_str(), twin.as_str()], head.as_str()),
        ] {
            let c = commit(&t1, &parents, &format!("Merge PR #7 ({names})"));
            let e = check(&c, &signed, &green).unwrap_err();
            assert!(e.ends_with("is not a SAILER merge (parents)"), "{e}");
        }
        // The tree: the merged head's.
        let c = commit(&t0, &[&base, &head], &format!("Merge PR #7 ({head})"));
        let e = check(&c, &signed, &green).unwrap_err();
        assert!(e.ends_with("its tree is not the merged head's tree"), "{e}");
        // Authored by SAILER, committed by GitHub, verified: each on its own.
        for (field, value) in [
            ("/author/login", json!("someone")),
            ("/committer/login", json!("someone")),
            ("/commit/verification/verified", json!(false)),
        ] {
            let mut v = signed.clone();
            *v.pointer_mut(field).unwrap() = value;
            let e = check(&good, &v, &green).unwrap_err();
            assert!(
                e.ends_with("not merged by the SAILER App and signed by GitHub"),
                "{field}: {e}"
            );
        }
        // The head's ci-ok: SAILER's app, the name, completed, success: each on its own.
        for (field, value) in [
            ("/app/id", json!(1)),
            ("/name", json!("ci")),
            ("/status", json!("in_progress")),
            ("/conclusion", json!("failure")),
        ] {
            let mut v = green.clone();
            *v.pointer_mut(field).unwrap() = value;
            let e = check(&good, &signed, &v).unwrap_err();
            assert!(
                e.ends_with("its head has no successful ci-ok from the SAILER App"),
                "{field}: {e}"
            );
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn pins_round_trip_and_damage_is_refused() {
        let p = pin(3, &"c".repeat(64), 1);
        let t = render(&p);
        assert_eq!(parse(&t).unwrap(), p);
        for bad in [
            String::new(),
            t.replace("\"v\":1", "\"v\":2"),
            t.replace(&"a".repeat(40), "zz"),
            t.replace(&"c".repeat(64), "c"),
            t.replace(ABSENT, "nothing"),
            t.trim_end().to_string(),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }
}
