use crate::guard::{Input, Outcome, check};
use crate::util::Sha;
use flynn::git::Git;
use flynn::manifest::{self, Manifest};
use flynn::signers::AllowedSigners;
use flynn::{MAX_SKEW, comment};
use flynn_testkit::{TestKey, git, tempdir};
use serde_json::{Value, json};
use std::path::Path;

const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
const BOT: u64 = 4242;
const PROTECTED: &str = "# list\n.github/\nlocks/\n";
const NONCE: &str = "0123456789abcdef0123456789abcdef";

struct Repo {
    dir: std::path::PathBuf,
    base: String,
    head: String,
}

fn write(dir: &Path, p: &str, s: &str) {
    let f = dir.join(p);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(f, s).unwrap();
}

fn repo() -> Repo {
    let dir = tempdir("xt-mut-guard");
    git(&dir, &["init", "-q"]);
    write(&dir, "locks/protected-paths.txt", PROTECTED);
    write(&dir, "locks/actions.lock", "x/y@1 v1\n");
    write(&dir, "src/lib.rs", "// code\n");
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "base"]);
    let base = git(&dir, &["rev-parse", "HEAD"]);
    write(&dir, "locks/actions.lock", "x/y@1 v1\nz/w@1 v1\n");
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "head"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);
    Repo { dir, base, head }
}

fn card(r: &Repo, k: &TestKey, created: i64) -> String {
    let g = Git::work_tree(r.dir.to_str().unwrap());
    let c = manifest::compute(&g, &r.base, &r.head).unwrap();
    let m = Manifest::new(c, created, 72 * 3600, NONCE.into()).unwrap();
    let text = m.to_canonical();
    comment::render(&text, &k.sign(text.as_bytes(), "grid-guard", 0x01, 1))
}

fn comment_json(body: &str, created: i64) -> Value {
    let t = flynn::util::format_utc(created);
    json!({"id": 1, "user": {"id": BOT, "type": "User", "login": "x"},
           "author_association": "NONE", "body": body, "created_at": t, "updated_at": t,
           "issue_url": "https://api.github.com/repos/o/r/issues/7"})
}

fn run_with_since(since: i64) -> Result<Outcome, Vec<String>> {
    let r = repo();
    let k = TestKey::sk(3);
    let allowed = AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        k.pub_line("")
    ))
    .unwrap();
    let body = card(&r, &k, T0);
    let comments = [comment_json(&body, T0 + 60)];
    let g = Git::work_tree(r.dir.to_str().unwrap());
    let changed_raw = git(&r.dir, &["diff", "--name-only", &r.base, &r.head]);
    let changed: Vec<&str> = changed_raw.lines().collect();
    let base = Sha::parse(&r.base).unwrap();
    let head = Sha::parse(&r.head).unwrap();
    let pin = allowed.signers[0].key.fingerprint();
    check(&Input {
        git: &g,
        base: &base,
        head: &head,
        protected_text: PROTECTED,
        changed: &changed,
        pr: 7,
        comments: &comments,
        repo_comments: &[],
        repo_comments_since: since,
        bot_id: BOT,
        allowed: &allowed,
        pinned_fp: &pin,
        now: T0 + 120,
    })
}

#[test]
fn the_repo_comment_window_must_reach_back_to_the_card() {
    // The listing may start exactly MAX_SKEW before the card was made ...
    let o = run_with_since(T0 - MAX_SKEW).unwrap();
    assert!(o.guarded, "{o:?}");
    // ... and any later start cannot rule out an earlier use of the nonce.
    for since in [T0 - MAX_SKEW + 1, T0, T0 + MAX_SKEW + 1] {
        let e = run_with_since(since).unwrap_err();
        assert!(
            e.iter()
                .any(|m| m.contains("repo comment listing starts after")),
            "since {since}: {e:?}"
        );
    }
    // Much earlier is fine.
    assert!(run_with_since(T0 - 8 * 86_400).unwrap().guarded);
}
