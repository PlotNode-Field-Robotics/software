//! `published.log`: an append-only, hash-chained record of what the courier
//! published (and how many findings blocked a request). Hashes only: texts,
//! branch names and request files appear as sha256, never as text; the only
//! plain values are the action, the time, public repository names, commit
//! ids and PR/issue numbers.
//!
//! Each line is a JSON object with `seq` (1, 2, ...) and `prev` (sha256 of
//! the previous line's bytes; 64 zeros for the first). Any edit, insertion,
//! deletion or reordering breaks the chain, and the courier refuses to run
//! until the log is repaired by hand. On macOS the file also gets the
//! user append-only flag (`chflags uappend`) when it is created.
//!
//! Anchors (C-4): a chain alone cannot show that its last lines were cut
//! off, or that the whole file was deleted. So the head is kept twice more:
//! - `published.head`, next to the log, rewritten after every append: the
//!   line count and the hash of the last line. Once it exists, a missing,
//!   shorter, longer or different log is an error;
//! - every PR body the courier publishes ends with
//!   `<!-- courier-log seq=N head=<sha256> -->` ([`trailer`]), the head at
//!   the time of the PR. This copy is informational only: PR bodies can be
//!   edited on GitHub, so the courier never acts on them (N-6). A human can
//!   compare it with the log ([`check_point`]).
//!
//! Only the courier user can reach the log and `published.head` (C-2). Any
//! failure to write the log after something was published is a hard stop:
//! the courier freezes (see `run`).

use crate::util::{is_oid, is_sha256_hex, sha256_hex, utc_rfc3339};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Something worth recording. Every free-form value is hashed by [`Event::fields`].
pub enum Event<'a> {
    Push {
        repo: &'a str,
        commit: &'a str,
        branch: &'a str,
        request_sha256: &'a str,
        bundle_sha256: &'a str,
        forced: bool,
    },
    Pr {
        created: bool,
        repo: &'a str,
        number: u64,
        commit: &'a str,
        title: &'a str,
        body: &'a str,
        request_sha256: &'a str,
    },
    Comment {
        repo: &'a str,
        issue: u64,
        comment_id: u64,
        text: &'a str,
        request_sha256: &'a str,
    },
    Blocked {
        findings: usize,
        request_sha256: &'a str,
    },
}

impl Event<'_> {
    pub fn fields(&self) -> Map<String, Value> {
        let h = |s: &str| Value::String(sha256_hex(s.as_bytes()));
        let v = match self {
            Event::Push {
                repo,
                commit,
                branch,
                request_sha256,
                bundle_sha256,
                forced,
            } => json!({
                "action": "push",
                "repo": repo,
                "commit": commit,
                "branch_sha256": h(branch),
                "request_sha256": request_sha256,
                "bundle_sha256": bundle_sha256,
                "forced": forced,
            }),
            Event::Pr {
                created,
                repo,
                number,
                commit,
                title,
                body,
                request_sha256,
            } => json!({
                "action": if *created { "pr-open" } else { "pr-update" },
                "repo": repo,
                "pr": number,
                "commit": commit,
                "title_sha256": h(title),
                "body_sha256": h(body),
                "request_sha256": request_sha256,
            }),
            Event::Comment {
                repo,
                issue,
                comment_id,
                text,
                request_sha256,
            } => json!({
                "action": "comment",
                "repo": repo,
                "issue": issue,
                "comment_id": comment_id,
                "text_sha256": h(text),
                "request_sha256": request_sha256,
            }),
            Event::Blocked {
                findings,
                request_sha256,
            } => json!({
                "action": "blocked",
                "findings": findings,
                "request_sha256": request_sha256,
            }),
        };
        match v {
            Value::Object(m) => m,
            _ => Map::new(),
        }
    }
}

/// The end of a verified chain.
#[derive(Debug, PartialEq, Eq)]
pub struct Head {
    pub lines: u64,
    pub hash: String,
}

const NUMBER_KEYS: [&str; 5] = ["seq", "pr", "issue", "comment_id", "findings"];
const ACTIONS: [&str; 5] = ["push", "pr-open", "pr-update", "comment", "blocked"];

fn check_line(n: u64, line: &str, prev: &str) -> Result<(), String> {
    let bad = |why: &str| format!("published.log line {n}: {why}");
    let v: Value = serde_json::from_str(line).map_err(|_| bad("not JSON"))?;
    let m = v.as_object().ok_or_else(|| bad("not a JSON object"))?;
    if m.get("v") != Some(&json!(1)) {
        return Err(bad("unknown version"));
    }
    if m.get("seq") != Some(&json!(n)) {
        return Err(bad(
            "sequence number out of order (line removed, added or moved)",
        ));
    }
    if m.get("prev").and_then(Value::as_str) != Some(prev) {
        return Err(bad(
            "hash chain broken (an earlier line was changed or removed)",
        ));
    }
    let action = m.get("action").and_then(Value::as_str).unwrap_or("");
    if !ACTIONS.contains(&action) {
        return Err(bad("unknown action"));
    }
    // Hashes only: every value has a known shape.
    for (k, val) in m {
        let ok = match k.as_str() {
            "v" => true, // checked above
            "forced" => val.is_boolean(),
            "prev" => val.as_str().is_some_and(is_sha256_hex),
            "commit" => val.as_str().is_some_and(is_oid),
            "repo" => val.as_str().is_some_and(|r| {
                let p: Vec<&str> = r.split('/').collect();
                p.len() == 2 && p.iter().all(|s| crate::util::safe_name(s))
            }),
            "action" | "time" => val.is_string(),
            k if NUMBER_KEYS.contains(&k) => val.is_u64(),
            k if k.ends_with("_sha256") => val.as_str().is_some_and(is_sha256_hex),
            _ => false,
        };
        if !ok {
            return Err(bad("unexpected field or value shape"));
        }
    }
    Ok(())
}

/// The anchor file next to the log (`published.log` -> `published.head`).
pub fn anchor_path(log: &Path) -> std::path::PathBuf {
    log.with_extension("head")
}

/// The hash of every line of the chain, in order (None: no log file).
fn chain(path: &Path) -> Result<Option<Vec<String>>, String> {
    let text = match fs::read(path) {
        Ok(b) => String::from_utf8(b).map_err(|_| "published.log is not UTF-8".to_string())?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read published.log: {e}")),
    };
    if !text.is_empty() && !text.ends_with('\n') {
        return Err("published.log: last line is incomplete".into());
    }
    let mut hashes: Vec<String> = Vec::new();
    for line in text.lines() {
        let prev = hashes.last().map_or(GENESIS, String::as_str);
        check_line(hashes.len() as u64 + 1, line, prev)?;
        hashes.push(sha256_hex(line.as_bytes()));
    }
    Ok(Some(hashes))
}

fn head_of(hashes: &[String]) -> Head {
    Head {
        lines: hashes.len() as u64,
        hash: hashes.last().map_or(GENESIS, String::as_str).to_string(),
    }
}

/// `published.head`: `{"v":1,"seq":N,"head":"<sha256>"}`.
pub fn render_anchor(h: &Head) -> String {
    format!("{}\n", json!({ "v": 1, "seq": h.lines, "head": h.hash }))
}

pub fn parse_anchor(text: &str) -> Result<Head, String> {
    let bad = || "published.head is damaged".to_string();
    let v: Value = serde_json::from_str(text).map_err(|_| bad())?;
    let m = v.as_object().ok_or_else(bad)?;
    let seq = m.get("seq").and_then(Value::as_u64).ok_or_else(bad)?;
    let hash = m
        .get("head")
        .and_then(Value::as_str)
        .filter(|h| is_sha256_hex(h))
        .ok_or_else(bad)?;
    let h = Head {
        lines: seq,
        hash: hash.to_string(),
    };
    // The exact rendering: this alone also refuses any other version, any
    // extra or repeated key, and any other spacing or order (a text equal to
    // `render_anchor` has exactly the keys v=1, seq and head).
    if render_anchor(&h) != text {
        return Err(bad());
    }
    Ok(h)
}

fn read_anchor(log: &Path) -> Result<Option<Head>, String> {
    match fs::read_to_string(anchor_path(log)) {
        Ok(t) => parse_anchor(&t).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read published.head: {e}")),
    }
}

/// Verify the whole chain against its anchor. No log and no anchor is a
/// fresh, empty log; every other mismatch is an error.
pub fn verify(path: &Path) -> Result<Head, String> {
    let hashes = chain(path)?;
    let anchor = read_anchor(path)?;
    match (hashes, anchor) {
        (None, None) => Ok(head_of(&[])),
        (None, Some(a)) => Err(format!(
            "published.log is missing, but published.head says it had {} line(s) (deleted?)",
            a.lines
        )),
        (Some(h), None) => Err(format!(
            "published.head is missing next to a published.log of {} line(s)",
            h.len()
        )),
        (Some(h), Some(a)) => {
            let head = head_of(&h);
            if head.lines < a.lines {
                return Err(format!(
                    "published.log has {} line(s), published.head says {} (lines were cut off)",
                    head.lines, a.lines
                ));
            }
            if head.lines > a.lines {
                return Err(format!(
                    "published.log has {} line(s), published.head says {} (a write was interrupted; check the extra lines, then fix published.head by hand)",
                    head.lines, a.lines
                ));
            }
            if head.hash != a.hash {
                return Err("published.log's last line is not the one published.head names".into());
            }
            Ok(head)
        }
    }
}

/// An outside anchor (seq, head) must be a line of the verified log.
pub fn check_point(path: &Path, seq: u64, head: &str) -> Result<(), String> {
    verify(path)?;
    let hashes = chain(path)?.unwrap_or_default();
    match usize::try_from(seq)
        .ok()
        .and_then(|i| i.checked_sub(1))
        .and_then(|i| hashes.get(i))
    {
        Some(h) if h == head => Ok(()),
        _ if seq == 0 && head == GENESIS => Ok(()),
        Some(_) => Err(format!(
            "published.log line {seq} is not the line GitHub's newest courier anchor names (rewritten?)"
        )),
        None => Err(format!(
            "GitHub's newest courier anchor names published.log line {seq}, but the log has {} line(s) (cut off or deleted?)",
            hashes.len()
        )),
    }
}

/// The anchor line every published PR body ends with.
pub fn trailer(h: &Head) -> String {
    format!("\n\n<!-- courier-log seq={} head={} -->", h.lines, h.hash)
}

/// Room [`trailer`] needs in a PR body.
pub const TRAILER_RESERVE: usize = 128;

/// The last courier anchor in a PR body, if any.
pub fn parse_trailer(body: &str) -> Option<(u64, String)> {
    const OPEN: &str = "<!-- courier-log seq=";
    let rest = &body[body.rfind(OPEN)? + OPEN.len()..];
    let (seq, rest) = rest.split_once(" head=")?;
    let (head, _) = rest.split_once(" -->")?;
    if !seq.bytes().all(|b| b.is_ascii_digit()) || !is_sha256_hex(head) {
        return None;
    }
    Some((seq.parse().ok()?, head.to_string()))
}

/// macOS's `chflags` (absent on Linux, where there is no user append-only flag).
pub const CHFLAGS: &str = "/usr/bin/chflags";

/// Append one event after verifying the chain, then move the anchor. When
/// this creates the file and `chflags` is given, the file also gets the user
/// append-only flag. Returns a warning (the flag could not be set) that does
/// not stop the run. An error means the event is not (fully) recorded.
pub fn append(
    path: &Path,
    now: u64,
    ev: &Event,
    chflags: Option<&Path>,
) -> Result<Option<String>, String> {
    let head = verify(path)?;
    let mut m = Map::new();
    m.insert("v".into(), json!(1));
    m.insert("seq".into(), json!(head.lines + 1));
    m.insert("time".into(), json!(utc_rfc3339(now)));
    m.insert("prev".into(), json!(head.hash));
    m.extend(ev.fields());
    let line = Value::Object(m).to_string();
    check_line(head.lines + 1, &line, &head.hash)?;
    let created = !path.exists();
    let mut f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot open published.log: {e}"))?;
    f.write_all(format!("{line}\n").as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write published.log: {e}"))?;
    let new_head = Head {
        lines: head.lines + 1,
        hash: sha256_hex(line.as_bytes()),
    };
    crate::layout::replace_private(
        &anchor_path(path),
        render_anchor(&new_head).as_bytes(),
        0o600,
    )
    .map_err(|e| format!("published.log written, but its anchor was not: {e}"))?;
    Ok(match (created, chflags) {
        (true, Some(c)) => set_append_only(path, c),
        _ => None,
    })
}

/// `chflags uappend <path>`: None on success, else a warning.
pub fn set_append_only(path: &Path, chflags: &Path) -> Option<String> {
    let ok = crate::util::retry_busy(|| {
        std::process::Command::new(chflags)
            .env_clear()
            .arg("uappend")
            .arg(path)
            .status()
    })
    .is_ok_and(|s| s.success());
    if ok {
        None
    } else {
        Some("could not set the append-only flag on published.log".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = crate::test_dir(&format!("courier-log-{tag}"));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn c() -> String {
        "c".repeat(40)
    }

    fn events(sha: &str, commit: &str) -> Vec<Event<'static>> {
        let sha: &'static str = Box::leak(sha.to_string().into_boxed_str());
        let commit: &'static str = Box::leak(commit.to_string().into_boxed_str());
        vec![
            Event::Push {
                repo: "bot-x/software",
                commit,
                branch: "wip/secret-branch-name",
                request_sha256: sha,
                bundle_sha256: sha,
                forced: false,
            },
            Event::Pr {
                created: true,
                repo: "Org-X/software",
                number: 12,
                commit,
                title: "plain title text",
                body: "plain body text",
                request_sha256: sha,
            },
            Event::Pr {
                created: false,
                repo: "Org-X/software",
                number: 12,
                commit,
                title: "t2",
                body: "b2",
                request_sha256: sha,
            },
            Event::Comment {
                repo: "Org-X/software",
                issue: 4,
                comment_id: 99,
                text: "plain comment text",
                request_sha256: sha,
            },
            Event::Blocked {
                findings: 3,
                request_sha256: sha,
            },
        ]
    }

    #[test]
    fn appends_chain_and_hashes_only() {
        let d = tmp("chain");
        let p = d.join("published.log");
        assert_eq!(
            verify(&p).unwrap(),
            Head {
                lines: 0,
                hash: GENESIS.into()
            }
        );
        assert!(
            verify(&d).unwrap_err().starts_with("cannot read"),
            "a folder is not an empty log"
        );
        let sha = sha256_hex(b"req");
        for (i, e) in events(&sha, &c()).iter().enumerate() {
            assert_eq!(append(&p, 1_700_000_000 + i as u64, e, None).unwrap(), None);
        }
        let text = fs::read_to_string(&p).unwrap();
        for plain in [
            "secret-branch-name",
            "plain title text",
            "plain body text",
            "plain comment text",
        ] {
            assert!(!text.contains(plain), "{plain} must be hashed");
        }
        assert!(text.contains(&sha256_hex(b"plain title text")));
        assert!(text.contains(&sha256_hex(b"wip/secret-branch-name")));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        let v: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(v["prev"], json!(GENESIS));
        assert_eq!(v["seq"], json!(1));
        assert_eq!(v["action"], json!("push"));
        assert_eq!(v["time"], json!("2023-11-14T22:13:20Z"));
        let v2: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(v2["prev"], json!(sha256_hex(lines[0].as_bytes())));
        assert_eq!(v2["action"], json!("pr-open"));
        assert_eq!(v2["pr"], json!(12));
        let v3: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(v3["action"], json!("pr-update"));
        let v4: Value = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(v4["action"], json!("comment"));
        assert_eq!(v4["comment_id"], json!(99));
        let v5: Value = serde_json::from_str(lines[4]).unwrap();
        assert_eq!(v5["action"], json!("blocked"));
        assert_eq!(v5["findings"], json!(3));
        let head = verify(&p).unwrap();
        assert_eq!(head.lines, 5);
        assert_eq!(head.hash, sha256_hex(lines[4].as_bytes()));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(&d).unwrap();
    }

    fn tamper(name: &str, f: impl Fn(&str) -> String) -> String {
        let d = tmp(name);
        let p = d.join("published.log");
        let sha = sha256_hex(b"req");
        for e in events(&sha, &c()).iter().take(3) {
            append(&p, 1_700_000_000, e, None).unwrap();
        }
        let t = fs::read_to_string(&p).unwrap();
        fs::write(&p, f(&t)).unwrap();
        let e = verify(&p).unwrap_err();
        let sha2 = sha256_hex(b"x");
        let more = append(
            &p,
            1,
            &Event::Blocked {
                findings: 1,
                request_sha256: &sha2,
            },
            None,
        );
        assert!(more.is_err(), "append refuses a broken log");
        fs::remove_dir_all(&d).unwrap();
        e
    }

    #[test]
    fn tampering_is_detected() {
        let e = tamper("edit", |t| t.replacen("\"pr\":12", "\"pr\":13", 1));
        assert!(e.contains("line 3") && e.contains("hash chain"), "{e}");
        let e = tamper("drop-first", |t| {
            t.lines().skip(1).map(|l| format!("{l}\n")).collect()
        });
        assert!(e.contains("line 1") && e.contains("sequence"), "{e}");
        let e = tamper("drop-middle", |t| {
            let l: Vec<&str> = t.lines().collect();
            format!("{}\n{}\n", l[0], l[2])
        });
        assert!(e.contains("line 2"), "{e}");
        let e = tamper("swap", |t| {
            let l: Vec<&str> = t.lines().collect();
            format!("{}\n{}\n{}\n", l[1], l[0], l[2])
        });
        assert!(e.contains("line 1"), "{e}");
        let e = tamper("truncate", |t| t[..t.len() - 5].to_string());
        assert!(e.contains("incomplete"), "{e}");
        let e = tamper("junk", |t| format!("{t}not json\n"));
        assert!(e.contains("line 4") && e.contains("not JSON"), "{e}");
        let e = tamper("array", |t| format!("{t}[1]\n"));
        assert!(e.contains("not a JSON object"), "{e}");
        let e = tamper("utf8", |t| format!("{t}\u{fffd}"));
        assert!(e.contains("line 4") || e.contains("incomplete"), "{e}");
    }

    fn three(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let d = tmp(name);
        let p = d.join("published.log");
        let sha = sha256_hex(b"req");
        for e in events(&sha, &c()).iter().take(3) {
            append(&p, 1_700_000_000, e, None).unwrap();
        }
        (d, p)
    }

    #[test]
    fn the_anchor_catches_cut_off_and_deleted_logs() {
        let (d, p) = three("anchor");
        assert_eq!(anchor_path(&p), d.join("published.head"));
        let head = verify(&p).unwrap();
        assert_eq!(head.lines, 3);
        let a = fs::read_to_string(anchor_path(&p)).unwrap();
        assert_eq!(parse_anchor(&a).unwrap(), head);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(anchor_path(&p)).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let full = fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = full.lines().collect();
        // The last line dropped: the chain alone still verifies.
        fs::write(&p, format!("{}\n{}\n", lines[0], lines[1])).unwrap();
        let e = verify(&p).unwrap_err();
        assert!(e.contains("cut off") && e.contains("2 line(s)"), "{e}");
        // One line more than the anchor says (an interrupted write).
        fs::write(&p, &full).unwrap();
        fs::write(
            anchor_path(&p),
            render_anchor(&Head {
                lines: 2,
                hash: sha256_hex(lines[1].as_bytes()),
            }),
        )
        .unwrap();
        assert!(verify(&p).unwrap_err().contains("interrupted"));
        // Same count, different last line.
        fs::write(
            anchor_path(&p),
            render_anchor(&Head {
                lines: 3,
                hash: GENESIS.into(),
            }),
        )
        .unwrap();
        assert!(verify(&p).unwrap_err().contains("not the one"));
        fs::write(anchor_path(&p), &a).unwrap();
        assert_eq!(verify(&p).unwrap(), head);
        // The log deleted.
        fs::remove_file(&p).unwrap();
        let e = verify(&p).unwrap_err();
        assert!(e.contains("missing") && e.contains("deleted"), "{e}");
        let sha = sha256_hex(b"x");
        let ev = Event::Blocked {
            findings: 1,
            request_sha256: &sha,
        };
        assert!(append(&p, 1, &ev, None).is_err(), "no fresh start");
        // The anchor deleted.
        fs::write(&p, &full).unwrap();
        fs::remove_file(anchor_path(&p)).unwrap();
        assert!(
            verify(&p)
                .unwrap_err()
                .contains("published.head is missing")
        );
        // A damaged anchor.
        for bad in [
            "",
            "{}\n",
            "[1]\n",
            "{\"v\":1,\"seq\":3}\n",
            &a.replace("\"v\":1", "\"v\":2"),
            a.trim_end(),
            &a.replace('}', ",\"x\":1}"),
            &a.replace('}', ",\"v\":1}"),
            &a.replace(':', ": "),
        ] {
            fs::write(anchor_path(&p), bad).unwrap();
            assert!(verify(&p).unwrap_err().contains("damaged"), "{bad:?}");
        }
        // An anchor that is there but cannot be read is an error, never "no
        // anchor" (which, with no log either, would pass as a fresh log).
        fs::remove_file(anchor_path(&p)).unwrap();
        fs::remove_file(&p).unwrap();
        fs::create_dir(anchor_path(&p)).unwrap();
        assert!(
            verify(&p)
                .unwrap_err()
                .contains("cannot read published.head"),
        );
        assert!(
            verify(&d.join("x.log")).is_ok(),
            "nothing at all is a fresh log"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn outside_anchor_points_must_be_lines_of_the_log() {
        let (d, p) = three("point");
        let full = fs::read_to_string(&p).unwrap();
        let h: Vec<String> = full.lines().map(|l| sha256_hex(l.as_bytes())).collect();
        assert!(check_point(&p, 0, GENESIS).is_ok());
        assert!(check_point(&p, 1, &h[0]).is_ok());
        assert!(check_point(&p, 3, &h[2]).is_ok());
        assert!(check_point(&p, 2, &h[2]).unwrap_err().contains("rewritten"));
        assert!(check_point(&p, 4, &h[2]).unwrap_err().contains("cut off"));
        assert!(check_point(&p, 0, &h[0]).is_err());
        let fresh = d.join("fresh.log");
        assert!(
            check_point(&fresh, 1, &h[0])
                .unwrap_err()
                .contains("0 line(s)")
        );
        assert!(check_point(&fresh, 0, GENESIS).is_ok());
        fs::write(&p, "junk\n").unwrap();
        assert!(check_point(&p, 1, &h[0]).unwrap_err().contains("line 1"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn trailers_round_trip() {
        let h = Head {
            lines: 12,
            hash: sha256_hex(b"z"),
        };
        let t = trailer(&h);
        assert!(t.len() <= TRAILER_RESERVE);
        assert!(t.starts_with("\n\n<!-- courier-log seq=12 head="));
        let body = format!("text{t}");
        assert_eq!(parse_trailer(&body), Some((12, h.hash.clone())));
        // The last one counts.
        let two = format!(
            "{body}{}",
            trailer(&Head {
                lines: 13,
                hash: GENESIS.into()
            })
        );
        assert_eq!(parse_trailer(&two), Some((13, GENESIS.into())));
        for bad in [
            "none".to_string(),
            "<!-- courier-log seq=1 head=abc -->".into(),
            format!("<!-- courier-log seq=x head={} -->", h.hash),
            format!("<!-- courier-log seq=1 head={}", h.hash),
            format!("<!-- courier-log seq=1 nohead={} -->", h.hash),
            format!(
                "<!-- courier-log seq=99999999999999999999999 head={} -->",
                h.hash
            ),
        ] {
            assert_eq!(parse_trailer(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_flag_is_set_once_when_the_log_is_created() {
        crate::bounded::run(|| {
            use std::os::unix::fs::PermissionsExt;
            let d = tmp("seal");
            // A stand-in chflags that records its arguments.
            let rec = d.join("args.txt");
            let ok = d.join("chflags-ok");
            fs::write(
                &ok,
                format!("#!/bin/sh\necho \"$@\" >> {}\n", rec.display()),
            )
            .unwrap();
            let bad = d.join("chflags-bad");
            fs::write(&bad, "#!/bin/sh\nexit 1\n").unwrap();
            for f in [&ok, &bad] {
                fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let p = d.join("published.log");
            let sha = sha256_hex(b"r");
            let ev = Event::Blocked {
                findings: 1,
                request_sha256: &sha,
            };
            assert_eq!(append(&p, 1, &ev, Some(&ok)).unwrap(), None);
            assert_eq!(
                fs::read_to_string(&rec).unwrap(),
                format!("uappend {}\n", p.display())
            );
            // Only on creation.
            assert_eq!(append(&p, 2, &ev, Some(&ok)).unwrap(), None);
            assert_eq!(fs::read_to_string(&rec).unwrap().lines().count(), 1);
            let q = d.join("other.log");
            let w = append(&q, 1, &ev, Some(&bad)).unwrap();
            assert_eq!(
                w.as_deref(),
                Some("could not set the append-only flag on published.log")
            );
            assert_eq!(verify(&q).unwrap().lines, 1, "the line is written anyway");
            let r = d.join("third.log");
            assert!(
                append(&r, 1, &ev, Some(&d.join("missing")))
                    .unwrap()
                    .is_some()
            );
            assert_eq!(append(&d.join("fourth.log"), 1, &ev, None).unwrap(), None);
            assert_eq!(
                set_append_only(&p, &bad).as_deref(),
                Some("could not set the append-only flag on published.log")
            );
            assert_eq!(set_append_only(&p, &ok), None);
            fs::remove_dir_all(&d).unwrap();
        });
    }

    #[test]
    fn plain_text_fields_are_refused_by_the_shape_check() {
        let mk = |extra: &str| {
            format!(
                "{{\"v\":1,\"seq\":1,\"prev\":\"{GENESIS}\",\"action\":\"push\",\"time\":\"t\"{extra}}}"
            )
        };
        assert!(check_line(1, &mk(""), GENESIS).is_ok());
        assert!(check_line(1, &mk(",\"title\":\"leak\""), GENESIS).is_err());
        let hexy = format!(",\"title\":\"{}\"", "a".repeat(64));
        assert!(
            check_line(1, &mk(&hexy), GENESIS).is_err(),
            "unknown key, even with a hash value"
        );
        assert!(check_line(1, &mk(",\"title_sha256\":\"leak\""), GENESIS).is_err());
        assert!(
            check_line(
                1,
                &mk(&format!(",\"title_sha256\":\"{}\"", "a".repeat(64))),
                GENESIS
            )
            .is_ok()
        );
        assert!(check_line(1, &mk(",\"commit\":\"notanoid\""), GENESIS).is_err());
        assert!(check_line(1, &mk(&format!(",\"commit\":\"{}\"", c())), GENESIS).is_ok());
        assert!(check_line(1, &mk(",\"repo\":\"a b/c\""), GENESIS).is_err());
        assert!(check_line(1, &mk(",\"repo\":\"abc\""), GENESIS).is_err());
        assert!(check_line(1, &mk(",\"pr\":\"12\""), GENESIS).is_err());
        assert!(check_line(1, &mk(",\"pr\":-1"), GENESIS).is_err());
        assert!(check_line(1, &mk(",\"forced\":\"yes\""), GENESIS).is_err());
        assert!(
            check_line(
                1,
                &mk(",\"time\":5").replace("\"time\":\"t\",", ""),
                GENESIS
            )
            .is_err()
        );
        let wrong_action = mk("").replace("\"push\"", "\"delete\"");
        assert!(
            check_line(1, &wrong_action, GENESIS)
                .unwrap_err()
                .contains("unknown action")
        );
        let v2 = mk("").replace("\"v\":1", "\"v\":2");
        assert!(check_line(1, &v2, GENESIS).unwrap_err().contains("version"));
        let bad_prev = mk("").replace(GENESIS, &"1".repeat(64));
        assert!(
            check_line(1, &bad_prev, GENESIS)
                .unwrap_err()
                .contains("hash chain")
        );
        assert!(
            check_line(2, &mk(""), GENESIS)
                .unwrap_err()
                .contains("sequence")
        );
    }
}
