//! `grid-approval/1` through the real `xtask` binary: `guard-check` prints
//! the D-045 code phrase into the run summary (the judge's guard job and
//! SAILER's guard-approve job both run it), and `check-merge-envelope`
//! takes a reviewer-signed merge request. Fixtures are synthetic.

use flynn::approval::card::{approval_text, render_comment};
use flynn::approval::phrase::code_phrase;
use flynn::approval::{Draft, Envelope, Kind, Role, Weakening, What, Who};
use flynn::signers::AllowedSigners;
use flynn_testkit::{TestKey, git, tempdir};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
const N1: &str = "0123456789abcdef0123456789abcdef";
const REPO: &str = "PlotNode-Field-Robotics/software";
const PROT: &str = "# list\nlocks/\n";

fn xtask(args: &[&str]) -> (Option<i32>, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn put(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_string()
}

fn fp(k: &TestKey) -> String {
    AllowedSigners::parse(&format!(
        "x namespaces=\"grid-approval\" {}",
        k.pub_line("")
    ))
    .unwrap()
    .signers[0]
        .key
        .fingerprint()
}

fn comment(id: u64, body: &str, created: i64, pr: u64) -> serde_json::Value {
    let t = flynn::util::format_utc(created);
    serde_json::json!({"id": id, "user": {"id": 5, "type": "User", "login": "mcp-bot"},
        "author_association": "NONE", "body": body, "created_at": t, "updated_at": t,
        "issue_url": format!("https://api.github.com/repos/o/r/issues/{pr}")})
}

#[test]
fn guard_check_prints_the_code_phrase_for_both_formats() {
    let d = tempdir("approval-guard-cli");
    let j = TestKey::sk(1);
    git(&d, &["init", "-q"]);
    put(&d, "locks/protected-paths.txt", PROT);
    put(&d, "locks/actions.lock", "a@1 v1\n");
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "base"]);
    let base = git(&d, &["rev-parse", "HEAD"]);
    put(&d, "locks/actions.lock", "a@1 v1\nb@1 v1\n");
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "head"]);
    let head = git(&d, &["rev-parse", "HEAD"]);
    let w = tempdir("approval-guard-cli-work");
    let prot = put(&w, "protected.txt", PROT);
    let changed = put(&w, "changed.txt", "locks/actions.lock\n");
    let signers = put(
        &w,
        "allowed_signers",
        &format!(
            "flynn namespaces=\"grid-guard,grid-miracle\" {}\njoshua namespaces=\"grid-approval\" {}\n",
            j.pub_line(""),
            j.pub_line("")
        ),
    );
    let empty = put(&w, "empty.json", "[]");
    let out = w.join("guard.json").to_str().unwrap().to_string();
    let git_dir = d.join(".git").to_str().unwrap().to_string();
    let g = flynn::git::Git::work_tree(d.to_str().unwrap());
    let c = flynn::manifest::compute(&g, &base, &head).unwrap();
    for envelope in [true, false] {
        let signer = envelope.then(|| fp(&j));
        let (text, _, ns) =
            approval_text(c.clone(), signer.as_deref(), T0, 3600, N1.into()).unwrap();
        let sig = j.sign(text.as_bytes(), ns, 0x21, 1);
        let body = if envelope {
            render_comment(&text, &sig)
        } else {
            flynn::comment::render(&text, &sig)
        };
        let comments = put(
            &w,
            "comments.json",
            &serde_json::to_string(&[comment(21, &body, T0, 7)]).unwrap(),
        );
        let (code, stdout, stderr) = xtask(&[
            "guard-check",
            "--git-dir",
            &git_dir,
            "--base",
            &base,
            "--head",
            &head,
            "--changed",
            &changed,
            "--protected",
            &prot,
            "--pr",
            "7",
            "--comments",
            &comments,
            "--repo-comments",
            &empty,
            "--repo-comments-since",
            &(T0 - 600).to_string(),
            "--bot-id",
            "5",
            "--allowed-signers",
            &signers,
            "--flynn-key-fp",
            &fp(&j),
            "--now",
            &(T0 + 10).to_string(),
            "--out",
            &out,
        ]);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        let format = if envelope {
            "grid-approval/1"
        } else {
            "flynn-guard/1"
        };
        let line = format!(
            "guard-check: code phrase \"{}\" ({format} card); approve guard-approve only if the FLYNN card showed the same",
            code_phrase(text.as_bytes())
        );
        assert!(stdout.lines().any(|l| l == line), "{stdout}");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(v["guarded"], true);
        assert_eq!(v["comment_id"], 21);
        assert_eq!(v["format"], format);
        assert_eq!(v["code_phrase"], code_phrase(text.as_bytes()));
    }
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&w);
}

#[test]
fn check_merge_envelope_prints_the_accepted_comment() {
    let w = tempdir("approval-merge-cli");
    let (j, rev, builder) = (TestKey::sk(1), TestKey::plain(2), TestKey::plain(3));
    let head = "0123456789abcdef0123456789abcdef01234567";
    let what = What::merge_request(REPO, 9, head, &fp(&builder));
    let e = Envelope::new(
        Draft {
            kind: Kind::MergeRequest,
            what,
            scope: REPO.into(),
            who: Who {
                signer: fp(&rev),
                role: Role::Reviewer,
            },
            policy: BTreeMap::from([(
                "protected-paths".to_string(),
                flynn::util::sha256_tag(PROT.as_bytes()),
            )]),
            weakening: Weakening::default(),
        },
        T0,
        3600,
        N1.into(),
    )
    .unwrap();
    let text = e.to_canonical();
    let body = render_comment(&text, &rev.sign(text.as_bytes(), "grid-approval", 0, 0));
    let comments = put(
        &w,
        "comments.json",
        &serde_json::to_string(&[comment(31, &body, T0, 9)]).unwrap(),
    );
    let elsewhere = put(
        &w,
        "elsewhere.json",
        &serde_json::to_string(&[comment(2, &body, T0, 12)]).unwrap(),
    );
    let empty = put(&w, "empty.json", "[]");
    let prot = put(&w, "protected.txt", PROT);
    let signers = put(
        &w,
        "allowed_signers",
        &format!(
            "joshua namespaces=\"grid-approval\" {}\nreviewer namespaces=\"grid-approval\" {}\n",
            j.pub_line(""),
            rev.pub_line("")
        ),
    );
    let run = |repo_comments: &str, author: &str| {
        xtask(&[
            "check-merge-envelope",
            "--comments",
            &comments,
            "--repo-comments",
            repo_comments,
            "--bot",
            "mcp-bot",
            "--bot-id",
            "5",
            "--allowed-signers",
            &signers,
            "--flynn-key-fp",
            &fp(&j),
            "--protected",
            &prot,
            "--repo",
            REPO,
            "--pr",
            "9",
            "--sha",
            head,
            "--author",
            author,
            "--pushed-at",
            &(T0 - 60).to_string(),
            "--now",
            &(T0 + 60).to_string(),
        ])
    };
    let (code, stdout, stderr) = run(&empty, &fp(&builder));
    assert_eq!((code, stdout.as_str()), (Some(0), "31\n"), "{stderr}");
    // The same envelope already used on another PR: nonce reused.
    let (code, stdout, _) = run(&elsewhere, &fp(&builder));
    assert_eq!(code, Some(1));
    assert!(stdout.contains("[nonce-reused]"), "{stdout}");
    // SAILER read a different author from the trailer: what differs.
    let (code, stdout, _) = run(&empty, &fp(&j));
    assert_eq!(code, Some(1));
    assert!(stdout.contains("[what-mismatch]"), "{stdout}");
    // A missing option fails closed; an unknown one is a usage error.
    let (code, stdout, _) = xtask(&["check-merge-envelope", "--comments", &comments]);
    assert_eq!(code, Some(1));
    assert!(stdout.contains("missing --repo-comments"), "{stdout}");
    let (code, _, _) = xtask(&["check-merge-envelope", "--merge-anyway", "yes"]);
    assert_eq!(code, Some(2));
    let _ = std::fs::remove_dir_all(&w);
}
