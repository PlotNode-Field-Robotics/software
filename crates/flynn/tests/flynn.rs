//! FLYNN tests. Signatures come from `flynn-testkit` (software P-256 key,
//! sk-format wrapping, as in crates/sshsig's tests), plus the real Secure
//! Enclave signature from experiment E5 (crates/sshsig/tests/fixtures).

use flynn::git::Git;
use flynn::manifest::{self, Approval, Manifest, NAMESPACE};
use flynn::signers::AllowedSigners;
use flynn::{card, comment, miracle, util};
use flynn_testkit::{TestKey, git, tempdir};
use std::path::{Path, PathBuf};

const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
const NONCE: &str = "00112233445566778899aabbccddeeff";

fn write(dir: &Path, p: &str, s: &str) {
    let f = dir.join(p);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(f, s).unwrap();
}

fn baseline() -> &'static str {
    include_str!("../../../locks/ruleset-baseline.json")
}

/// A repo with a protected list, a workflow, locks and code at `base`.
fn base_repo() -> (PathBuf, String) {
    let d = tempdir("t");
    git(&d, &["init", "-q"]);
    write(
        &d,
        "locks/protected-paths.txt",
        ".github/\nlocks/\ntools/\n*/build.rs\n",
    );
    write(
        &d,
        ".github/workflows/a.yml",
        "name: a\non: push\njobs: {}\n",
    );
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@2 v2\n");
    write(&d, "locks/allowed_signers", "# none yet\n");
    write(&d, "locks/ruleset-baseline.json", baseline());
    write(&d, "tools/old.sh", "echo old\n");
    write(&d, "src/lib.rs", "pub fn f() {}\n");
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "base"]);
    let base = git(&d, &["rev-parse", "HEAD"]);
    (d, base)
}

fn commit(d: &Path, msg: &str) -> String {
    git(d, &["add", "-A"]);
    git(d, &["commit", "-q", "-m", msg]);
    git(d, &["rev-parse", "HEAD"])
}

fn g(d: &Path) -> Git {
    Git::work_tree(d.to_str().unwrap())
}

#[test]
fn additive_change_is_not_weakening() {
    let (d, base) = base_repo();
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@2 v2\ne/f@3 v3\n");
    write(&d, "x/build.rs", "fn main() {}\n");
    write(&d, "src/lib.rs", "pub fn g() {}\n");
    let head = commit(&d, "add");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    assert_eq!(c.approval, Approval::Guard);
    assert!(!c.weakening, "{:?}", c.weakening_reasons);
    let paths: Vec<&str> = c.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["locks/actions.lock", "x/build.rs"]);
    assert_eq!(c.files[1].mode, "100644");
    assert_eq!(c.files[1].new, util::sha256_tag(b"fn main() {}\n"));
    // Deterministic.
    assert_eq!(c, manifest::compute(&g(&d), &base, &head).unwrap());
}

#[test]
fn weakening_rules() {
    let (d, base) = base_repo();
    std::fs::remove_file(d.join("tools/old.sh")).unwrap();
    write(
        &d,
        "locks/protected-paths.txt",
        ".github/\nlocks/\n*/build.rs\n",
    );
    write(
        &d,
        ".github/workflows/a.yml",
        "name: a\non: [push]\njobs: {}\n",
    );
    let head = commit(&d, "weaken");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    assert!(c.weakening);
    let r = c.weakening_reasons.join("\n");
    assert!(r.contains("tools/old.sh: deleted"), "{r}");
    assert!(
        r.contains("locks/protected-paths.txt: 1 line(s) removed"),
        "{r}"
    );
    assert!(
        r.contains(".github/workflows/a.yml: 1 line(s) removed"),
        "{r}"
    );
    let del = c.files.iter().find(|f| f.path == "tools/old.sh").unwrap();
    assert_eq!((del.mode.as_str(), del.new.as_str()), ("000000", "deleted"));
}

#[test]
fn trust_root_change_is_a_miracle_approval() {
    let (d, base) = base_repo();
    write(&d, "locks/allowed_signers", "# none yet\n# still none\n");
    let head = commit(&d, "signers");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    assert_eq!(c.approval, Approval::Miracle);
}

#[test]
fn compute_refuses_bad_ranges() {
    let (d, base) = base_repo();
    write(&d, "src/lib.rs", "pub fn h() {}\n");
    let head = commit(&d, "code only");
    let e = manifest::compute(&g(&d), &base, &head).unwrap_err();
    assert!(e.contains("no protected path changes"), "{e}");
    let e = manifest::compute(&g(&d), &head, &base).unwrap_err();
    assert!(e.contains("not an ancestor"), "{e}");
    assert!(manifest::compute(&g(&d), "nope", &head).is_err());
    assert!(manifest::compute(&g(&d), "--output=x", &head).is_err());
}

fn signed_manifest(d: &Path, base: &str) -> (String, Manifest) {
    write(d, "locks/actions.lock", "a/b@1 v1\nc/d@9 v9\n");
    let head = commit(d, "bump");
    let c = manifest::compute(&g(d), base, &head).unwrap();
    let m = Manifest::new(c, T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    (head, m)
}

#[test]
fn manifest_canonical_round_trip_and_validation() {
    let (d, base) = base_repo();
    let (_, m) = signed_manifest(&d, &base);
    let text = m.to_canonical();
    assert_eq!(Manifest::parse(&text).unwrap(), m);
    assert!(text.ends_with("}\n"));
    assert_eq!(m.expires, "2026-12-04T10:00:00Z");
    // Not canonical.
    assert!(Manifest::parse(&text.replace("\n", "\r\n")).is_err());
    assert!(Manifest::parse(text.trim_end()).is_err());
    // Unknown field.
    let extra = text.replacen("\"format\"", "\"zzz\": 1,\n  \"format\"", 1);
    assert!(Manifest::parse(&extra).is_err());
    // Field rules.
    let mut bad = m.clone();
    bad.weakening = !bad.weakening;
    assert!(Manifest::parse(&bad.to_canonical()).is_err());
    let mut bad = m.clone();
    bad.approval = Approval::Miracle;
    assert!(Manifest::parse(&bad.to_canonical()).is_err());
    let mut bad = m.clone();
    bad.expires = util::format_utc(T0 + 8 * 86_400);
    assert!(Manifest::parse(&bad.to_canonical()).is_err());
    let mut bad = m.clone();
    bad.nonce = "XYZ".into();
    assert!(Manifest::parse(&bad.to_canonical()).is_err());
    assert!(Manifest::new(m.computed(), T0, 8 * 86_400, NONCE.into()).is_err());
}

fn allowed(k: &TestKey) -> AllowedSigners {
    AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard\" {}\n",
        k.pub_line("")
    ))
    .unwrap()
}

#[test]
fn check_card_accepts_exact_change_only() {
    let (d, base) = base_repo();
    let (head, m) = signed_manifest(&d, &base);
    let k = TestKey::sk(7);
    let text = m.to_canonical();
    let sig = k.sign(text.as_bytes(), NAMESPACE, 0x21, 3);
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let ok = flynn::check_card(&text, &sig, &allowed(&k), &c, T0 + 10).unwrap();
    assert_eq!(ok.verified.flags, 0x21);
    assert_eq!(ok.verified.principals, "flynn");
    // Wrong namespace.
    let sig2 = k.sign(text.as_bytes(), "grid-e5", 0x21, 3);
    let e = flynn::check_card(&text, &sig2, &allowed(&k), &c, T0 + 10).unwrap_err();
    assert!(e.join(" ").contains("namespace"), "{e:?}");
    // Repo moved on: card no longer matches.
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@9 v9\nx/y@1 v1\n");
    let head2 = commit(&d, "more");
    let c2 = manifest::compute(&g(&d), &base, &head2).unwrap();
    let e = flynn::check_card(&text, &sig, &allowed(&k), &c2, T0 + 10).unwrap_err();
    assert!(e.iter().any(|x| x.starts_with("head:")), "{e:?}");
    // Expired.
    let e = flynn::check_card(&text, &sig, &allowed(&k), &c, T0 + 72 * 3600).unwrap_err();
    assert!(e.join(" ").contains("expired"));
}

#[test]
fn allowed_signers_format() {
    let k = TestKey::sk(1);
    let line = k.pub_line("");
    let a = AllowedSigners::parse(&format!(
        "# c\n\nflynn {line}\nother namespaces=\"x,grid-guard\" {line}\n"
    ))
    .unwrap();
    assert_eq!(a.signers.len(), 2);
    assert!(a.signers[0].namespaces.is_none());
    assert_eq!(
        a.signers[1].namespaces.as_deref().unwrap(),
        ["x", "grid-guard"]
    );
    for bad in [
        format!("flynn cert-authority {line}"),
        format!("flynn valid-after=\"20260101\" {line}"),
        "flynn".to_string(),
        "flynn ssh-ed25519 AAAA".to_string(),
    ] {
        assert!(AllowedSigners::parse(&bad).is_err(), "{bad}");
    }
    // A key restricted to another namespace cannot sign guard cards.
    let a = AllowedSigners::parse(&format!("flynn namespaces=\"git\" {line}")).unwrap();
    let sig = k.sign(b"m", NAMESPACE, 0x01, 1);
    assert!(
        a.verify(b"m", &sig, NAMESPACE)
            .unwrap_err()
            .contains("not allowed")
    );
}

#[test]
fn real_secure_enclave_signature_verifies_without_uv() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sshsig/tests/fixtures");
    let pubk = std::fs::read_to_string(dir.join("e5.pub")).unwrap();
    let msg = std::fs::read(dir.join("e5.msg")).unwrap();
    let sig = std::fs::read_to_string(dir.join("e5.sig")).unwrap();
    // allowed_signers takes `principal type key`; e5.pub is `type key comment`.
    let mut it = pubk.split_whitespace();
    let line = format!("joshua {} {}", it.next().unwrap(), it.next().unwrap());
    let a = AllowedSigners::parse(&line).unwrap();
    let v = a.verify(&msg, &sig, "grid-e5").unwrap();
    assert_eq!(v.flags, 0x21, "UP set, UV clear");
    assert!(
        a.verify(&msg, &sig, NAMESPACE).is_err(),
        "namespace is bound"
    );
    assert!(a.verify(b"other", &sig, "grid-e5").is_err());
}

#[test]
fn card_renders_plain_language() {
    let (d, base) = base_repo();
    std::fs::remove_file(d.join("tools/old.sh")).unwrap();
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@9 v9\n");
    write(
        &d,
        "locks/protected-paths.txt",
        ".github/\nlocks/\ntools/\n*/build.rs\ncrates/flynn/\n",
    );
    let head = commit(&d, "card");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let m = Manifest::new(c, T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    let text = card::render(&m, Some(&g(&d)));
    for want in [
        "FLYNN KEY GUARD CARD",
        "MATCHES this repository",
        "WEAKENING: YES",
        "close the pull request",
        "- c/d@2 v2",
        "+ c/d@9 v9",
        "+ crates/flynn/",
        "(deleted file)",
        "Any new commit voids it",
        "policy version changes",
    ] {
        assert!(text.contains(want), "missing {want:?} in:\n{text}");
    }
    // A manifest that does not match the repo is flagged.
    let mut wrong = m.clone();
    wrong.files[0].new = util::sha256_tag(b"something else");
    assert!(card::render(&wrong, Some(&g(&d))).contains("DOES NOT MATCH"));
}

fn miracle_repo(k: &TestKey) -> PathBuf {
    let (d, _) = base_repo();
    write(
        &d,
        "locks/allowed_signers",
        &format!("flynn namespaces=\"grid-guard\" {}\n", k.pub_line("")),
    );
    commit(&d, "signers");
    d
}

#[test]
fn miracle_compute_sign_verify() {
    let k = TestKey::sk(11);
    let d = miracle_repo(&k);
    let placeholder = miracle::compute(&d, None, miracle::DEFAULT_REPO).unwrap();
    assert!(placeholder.contains("PLACEHOLDER"));
    let pubk = k.pub_line("host-comment-dropped");
    let t = miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).unwrap();
    assert!(!t.contains("host-comment-dropped"));
    assert_eq!(
        t,
        miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).unwrap()
    );
    let f = miracle::parse(&t).unwrap();
    assert_eq!(f["format"], miracle::FORMAT);
    assert_eq!(f["portal.workflow"], ".github/workflows/attest.yml");
    assert_eq!(f["portal.ref"], "refs/heads/main");
    assert_eq!(f["portal.predicate_type"], "https://slsa.dev/provenance/v1");
    assert_eq!(f["not_built.yori_seed"], "not-built-stage-0");
    assert_eq!(f["not_built.zoo"], "not-built-stage-0");
    assert_eq!(f["ruleset.name"], "main-tower");
    assert!(f.contains_key("locks.locks/actions.lock"));
    assert_eq!(f["guard.paths_count"], "6");
    // Guard-path hash changes when any protected file changes.
    write(&d, "tools/old.sh", "echo changed\n");
    let t2 = miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).unwrap();
    assert_ne!(
        miracle::parse(&t2).unwrap()["guard.paths_sha256"],
        f["guard.paths_sha256"]
    );

    // Sign and verify (stage-0 check).
    let locks = d.join("locks");
    std::fs::write(locks.join("miracle.toml"), &t).unwrap();
    assert!(miracle::verify(&locks).unwrap_err().contains("not signed"));
    std::fs::write(
        locks.join("miracle.toml.sig"),
        k.sign(t.as_bytes(), NAMESPACE, 0x21, 1),
    )
    .unwrap();
    assert!(miracle::verify(&locks).unwrap().starts_with("MIRACLE ok"));
    // allowed_signers changed after signing.
    let other = TestKey::sk(12);
    let both = format!(
        "flynn namespaces=\"grid-guard\" {}\nx namespaces=\"grid-guard\" {}\n",
        k.pub_line(""),
        other.pub_line("")
    );
    write(&d, "locks/allowed_signers", &both);
    assert!(
        miracle::verify(&locks)
            .unwrap_err()
            .contains("allowed_signers changed")
    );
    // Signed by another listed key than the one the MIRACLE names.
    let t3 = miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).unwrap();
    std::fs::write(locks.join("miracle.toml"), &t3).unwrap();
    std::fs::write(
        locks.join("miracle.toml.sig"),
        other.sign(t3.as_bytes(), NAMESPACE, 0x21, 1),
    )
    .unwrap();
    assert!(
        miracle::verify(&locks)
            .unwrap_err()
            .contains("other than the FLYNN KEY")
    );
    // UP must be set.
    std::fs::write(
        locks.join("miracle.toml.sig"),
        k.sign(t3.as_bytes(), NAMESPACE, 0x00, 1),
    )
    .unwrap();
    assert!(miracle::verify(&locks).is_err());
}

#[test]
fn miracle_refuses_unknown_or_plain_key_and_placeholder_fails_closed() {
    let k = TestKey::sk(11);
    let d = miracle_repo(&k);
    let e = miracle::compute(
        &d,
        Some(&TestKey::sk(99).pub_line("")),
        miracle::DEFAULT_REPO,
    )
    .unwrap_err();
    assert!(e.contains("not in locks/allowed_signers"), "{e}");
    let e = miracle::compute(
        &d,
        Some(&TestKey::plain(11).pub_line("")),
        miracle::DEFAULT_REPO,
    )
    .unwrap_err();
    assert!(e.contains("security-key"), "{e}");
    let t = miracle::compute(&d, None, miracle::DEFAULT_REPO).unwrap();
    std::fs::write(d.join("locks/miracle.toml"), &t).unwrap();
    assert!(
        miracle::verify(&d.join("locks"))
            .unwrap_err()
            .contains("placeholder")
    );
}

#[test]
fn checked_in_miracle_is_placeholder_or_valid() {
    // Until the FLYNN KEY signs it on the Mac, locks/miracle.toml carries the
    // placeholder and no signature; once signed, it must verify.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let t = std::fs::read_to_string(root.join("locks/miracle.toml")).unwrap();
    let f = miracle::parse(&t).unwrap();
    assert_eq!(
        f["ruleset.baseline_sha256"],
        util::sha256_hex(baseline().as_bytes())
    );
    assert_eq!(f["portal.repo"], miracle::DEFAULT_REPO);
    if f["flynn.public_key"].starts_with("PLACEHOLDER") {
        assert!(!root.join("locks/miracle.toml.sig").exists());
    } else {
        miracle::verify(&root.join("locks")).unwrap();
    }
}

#[test]
fn selftest_fixture_is_consistent() {
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/selftest");
    let rd = |p: &str| std::fs::read_to_string(fx.join(p)).unwrap();
    let comments: serde_json::Value = serde_json::from_str(&rd("comments.json")).unwrap();
    let body = comments[0]["body"].as_str().unwrap();
    let (text, sig) = comment::parse(body).unwrap();
    let m = Manifest::parse(&text).unwrap();
    assert_eq!(m.base, rd("base").trim());
    assert!(m.weakening, "the self-test exercises the 24 h wait");
    assert_eq!(
        m.policy,
        util::sha256_tag(rd("locks/protected-paths.txt").as_bytes())
    );
    let now: i64 = rd("now").trim().parse().unwrap();
    assert!(now < m.expires_unix() && now >= m.created_unix() + 24 * 3600);
    let a = AllowedSigners::parse(&rd("locks/allowed_signers")).unwrap();
    assert_eq!(
        a.verify(text.as_bytes(), &sig, NAMESPACE).unwrap().flags,
        0x21
    );
    assert!(
        miracle::verify(&fx.join("locks"))
            .unwrap()
            .starts_with("MIRACLE ok")
    );
    // Its key is a test key, never the FLYNN KEY on main.
    let main = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../locks/allowed_signers"),
    )
    .unwrap();
    let fixture_key = a.signers[0].key.fingerprint();
    let main_keys = AllowedSigners::parse(&main).unwrap();
    assert!(
        main_keys
            .signers
            .iter()
            .all(|s| s.key.fingerprint() != fixture_key)
    );
}

fn bin(args: &[&str], dir: &Path) -> (bool, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_flynn"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn cli_manifest_card_verify_comment() {
    let (d, base) = base_repo();
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@9 v9\n");
    let head = commit(&d, "bump");
    let (ok, out, err) = bin(
        &[
            "manifest", "--base", &base, "--head", "HEAD", "--out", "m.json",
        ],
        &d,
    );
    assert!(ok, "{err}");
    assert!(out.is_empty() && err.contains("approval guard"));
    let text = std::fs::read_to_string(d.join("m.json")).unwrap();
    let m = Manifest::parse(&text).unwrap();
    assert_eq!(m.head, head);
    let now = util::now_unix().unwrap();
    assert!(m.created_unix() <= now && m.expires_unix() == m.created_unix() + 72 * 3600);
    let (ok, out, _) = bin(&["card", "m.json"], &d);
    assert!(ok && out.contains("MATCHES this repository"), "{out}");

    let k = TestKey::sk(21);
    std::fs::write(
        d.join("m.json.sig"),
        k.sign(text.as_bytes(), NAMESPACE, 0x21, 1),
    )
    .unwrap();
    std::fs::write(d.join("signers"), format!("flynn {}\n", k.pub_line(""))).unwrap();
    let (ok, out, err) = bin(
        &[
            "verify",
            "--allowed-signers",
            "signers",
            "m.json",
            "m.json.sig",
        ],
        &d,
    );
    assert!(ok, "{err}");
    assert!(
        out.contains("good signature by flynn") && out.contains("not required"),
        "{out}"
    );
    std::fs::write(
        d.join("signers"),
        format!("flynn {}\n", TestKey::sk(22).pub_line("")),
    )
    .unwrap();
    let (ok, _, err) = bin(
        &[
            "verify",
            "--allowed-signers",
            "signers",
            "m.json",
            "m.json.sig",
        ],
        &d,
    );
    assert!(!ok && err.contains("not in allowed_signers"), "{err}");

    let (ok, out, _) = bin(&["comment", "m.json", "m.json.sig"], &d);
    assert!(ok);
    let (mt, _) = comment::parse(&out).unwrap();
    assert_eq!(mt, text);

    let (ok, _, err) = bin(&["manifest", "--base", &base], &d);
    assert!(!ok && err.contains("missing --head"));
    let (ok, _, err) = bin(&["sign", "m.json", "--key", "nope.pub"], &d);
    if !Path::new("/usr/lib/ssh-keychain.dylib").exists() {
        assert!(!ok && err.contains("needs macOS"), "{err}");
    }
}

#[test]
fn cli_miracle_writes_placeholder() {
    let k = TestKey::sk(11);
    let d = miracle_repo(&k);
    let (ok, out, err) = bin(&["miracle"], &d);
    assert!(ok, "{err}");
    assert!(out.contains("locks/miracle.toml"));
    let t = std::fs::read_to_string(d.join("locks/miracle.toml")).unwrap();
    assert!(t.contains("PLACEHOLDER"));
    let (ok, _, err) = bin(&["sign", "locks/miracle.toml", "--key", "k.pub"], &d);
    assert!(!ok && err.contains("placeholder"), "{err}");
    let (ok, _, err) = bin(&["verify-miracle"], &d);
    assert!(!ok && err.contains("placeholder"), "{err}");
}
