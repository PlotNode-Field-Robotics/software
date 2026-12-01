//! Writes the judge self-test fixture (`tests/fixtures/selftest/`): a guard
//! card signed by a TEST key (sk-format software key, never the FLYNN KEY)
//! over the real protected change `BASE..HEAD` in this repository's history,
//! plus a test-key MIRACLE over HEAD's tree. Deterministic (RFC 6979, fixed nonce and times).
//!
//! `cargo run -p flynn --example selftest_fixture -- <repo> <out-dir>`
//! The `fixture_*` tests check the committed files; the `guard` job in
//! judge-selftest.yml checks them against git with the judge's own action.

use flynn::git::Git;
use flynn::manifest::{self, Manifest, NAMESPACE};
use flynn::{comment, miracle, util};
use flynn_testkit::TestKey;
use std::path::Path;

const BASE: &str = "80f1b9ae64d82be016bff95f0e36f5753b9dad61";
const HEAD: &str = "37a99a29003091d88ae2fb48f6e2257d38265a8b";
const T: i64 = 1_796_083_200; // 2026-12-01T00:00:00Z
const NONCE: &str = "5e1f7e575e1f7e575e1f7e575e1f7e57";
const BOT: u64 = 4242;

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let (repo, out) = (Path::new(&argv[1]), Path::new(&argv[2]));
    let w = |p: &str, s: &str| {
        let f = out.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, s).unwrap();
    };
    let key = TestKey::sk(0x5e);
    let git = Git::work_tree(repo.to_str().unwrap());
    let c = manifest::compute(&git, BASE, HEAD).unwrap();
    let m = Manifest::new(c, T, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    let text = m.to_canonical();
    let sig = key.sign(text.as_bytes(), NAMESPACE, 0x21, 1);
    let body = comment::render(&text, &sig);
    let at = util::format_utc(T + 60);
    let comments = serde_json::json!([{
        "id": 1, "user": {"id": BOT, "type": "User", "login": "selftest-bot"},
        "author_association": "NONE", "body": body, "created_at": at, "updated_at": at,
        "issue_url": "https://api.github.com/repos/selftest/selftest/issues/0"
    }]);
    w(
        "comments.json",
        &format!("{}\n", serde_json::to_string_pretty(&comments).unwrap()),
    );
    w(
        "repo-comments.json",
        &format!("{}\n", serde_json::to_string_pretty(&comments).unwrap()),
    );
    w("base", &format!("{BASE}\n"));
    // 25 h after the card: inside its 72 h life, past the 24 h weakening wait.
    w("now", &format!("{}\n", T + 25 * 3600));
    w("repo-comments-since", &format!("{}\n", T - 8 * 86_400));
    let policy = git
        .file_at(BASE, "locks/protected-paths.txt")
        .unwrap()
        .unwrap();
    w(
        "locks/protected-paths.txt",
        std::str::from_utf8(&policy).unwrap(),
    );
    let allowed = format!(
        "# self-test fixture: TEST key only\nselftest namespaces=\"grid-guard,grid-miracle\" {}\n",
        key.pub_line("").trim_end()
    );
    w("locks/allowed_signers", &allowed);
    // A real MIRACLE over HEAD's tree (the guard job checks the state at HEAD).
    let st = miracle::state(&git, git.tree_entries(HEAD).unwrap()).unwrap();
    let baseline = include_str!("../../../locks/ruleset-baseline.json");
    let toml = miracle::render(
        &st,
        allowed.as_bytes(),
        Some(&key.pub_line("")),
        "selftest/selftest",
        baseline,
    )
    .unwrap();
    w("locks/miracle.toml", &toml);
    w(
        "locks/miracle.toml.sig",
        &key.sign(toml.as_bytes(), miracle::NAMESPACE, 0x21, 2),
    );
    w(
        "flynn-key-fp",
        &format!(
            "{}\n",
            miracle::flynn_fingerprint(&key.pub_line("")).unwrap()
        ),
    );
    println!("wrote {} (weakening {})", out.display(), m.weakening);
}
