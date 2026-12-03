//! FLYNN tests. Signatures come from `flynn-testkit` (software P-256 key,
//! sk-format wrapping, as in crates/sshsig's tests), plus the real Secure
//! Enclave signature from experiment E5 (crates/sshsig/tests/fixtures).

use flynn::git::Git;
use flynn::manifest::{self, Approval, Manifest, NAMESPACE};
use flynn::signers::AllowedSigners;
use flynn::{card, comment, miracle, sign, util};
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
    write(&d, "src/lib.rs", "pub fn g() {}\n");
    let head = commit(&d, "add");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    assert_eq!(c.approval, Approval::Guard);
    assert!(!c.weakening, "{:?}", c.weakening_reasons);
    let paths: Vec<&str> = c.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["locks/actions.lock"]);
    assert_eq!(c.files[0].mode, "100644");
    assert_eq!(
        c.files[0].new,
        util::sha256_tag(b"a/b@1 v1\nc/d@2 v2\ne/f@3 v3\n")
    );
    // Deterministic.
    assert_eq!(c, manifest::compute(&g(&d), &base, &head).unwrap());
}

#[test]
fn weakening_rules() {
    let (d, base) = base_repo();
    write(&d, "x/build.rs", "fn main() {}\n");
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
    assert!(r.contains("locks/protected-paths.txt: edited"), "{r}");
    assert!(
        r.contains(".github/workflows/a.yml: edited") && r.contains("x/build.rs: added"),
        "{r}"
    );
    let del = c.files.iter().find(|f| f.path == "tools/old.sh").unwrap();
    assert_eq!((del.mode.as_str(), del.new.as_str()), ("000000", "deleted"));
}

/// Judge round 1 (mutants): a build script the protected list does not
/// name (D-061: `build = "gen.rs"`) is on the card through the manifest-aware
/// check, not dropped.
#[test]
fn a_build_script_outside_the_list_is_on_the_card() {
    let (d, base) = base_repo();
    write(
        &d,
        "Cargo.toml",
        "[package]\nname = \"r\"\nbuild = \"gen.rs\"\n",
    );
    write(&d, "gen.rs", "fn main() {}\n");
    let head = commit(&d, "build script");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let paths: Vec<&str> = c.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["Cargo.toml", "gen.rs"]);
}

#[test]
fn trust_root_change_is_a_miracle_approval() {
    // Also: a MIRACLE approval is always weakening.
    let (d, base) = base_repo();
    write(&d, "locks/allowed_signers", "# none yet\n# still none\n");
    let head = commit(&d, "signers");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    assert_eq!(c.approval, Approval::Miracle);
    assert!(c.weakening);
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
        "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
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
    let fp = allowed(&k).signers[0].key.fingerprint();
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let ok = flynn::check_card(&text, &sig, &allowed(&k), &fp, &c, T0 + 10).unwrap();
    assert_eq!(ok.verified.flags, 0x21);
    assert_eq!(ok.verified.principals, "flynn");
    // Wrong namespace.
    let sig2 = k.sign(text.as_bytes(), "grid-e5", 0x21, 3);
    let e = flynn::check_card(&text, &sig2, &allowed(&k), &fp, &c, T0 + 10).unwrap_err();
    assert!(e.join(" ").contains("namespace"), "{e:?}");
    // Repo moved on: card no longer matches.
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@9 v9\nx/y@1 v1\n");
    let head2 = commit(&d, "more");
    let c2 = manifest::compute(&g(&d), &base, &head2).unwrap();
    let e = flynn::check_card(&text, &sig, &allowed(&k), &fp, &c2, T0 + 10).unwrap_err();
    assert!(e.iter().any(|x| x.starts_with("head:")), "{e:?}");
    // Expired.
    let e = flynn::check_card(&text, &sig, &allowed(&k), &fp, &c, T0 + 72 * 3600).unwrap_err();
    assert!(e.join(" ").contains("expired"));
}

#[test]
fn allowed_signers_format() {
    let k = TestKey::sk(1);
    let line = k.pub_line("");
    let a = AllowedSigners::parse(&format!(
        "# c\n\nflynn namespaces=\"grid-guard,grid-miracle\" {line}\nother namespaces=\"grid-miracle,grid-guard\" {line}\n"
    ))
    .unwrap();
    assert_eq!(a.signers.len(), 2);
    assert_eq!(a.signers[0].namespaces, ["grid-guard", "grid-miracle"]);
    for bad in [
        format!("flynn {line}"),
        format!("flynn namespaces=\"grid-guard\" {line}"),
        format!("flynn namespaces=\"grid-guard,grid-miracle,git\" {line}"),
        format!("flynn cert-authority {line}"),
        format!("flynn valid-after=\"20260101\" {line}"),
        "flynn".to_string(),
        "flynn namespaces=\"grid-guard,grid-miracle\" ssh-ed25519 AAAA".to_string(),
    ] {
        assert!(AllowedSigners::parse(&bad).is_err(), "{bad}");
    }
    // A guard-card signature does not verify as a MIRACLE, and vice versa.
    let a = AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {line}"
    ))
    .unwrap();
    let sig = k.sign(b"m", NAMESPACE, 0x01, 1);
    assert!(a.verify(b"m", &sig, NAMESPACE).is_ok());
    assert!(
        a.verify(b"m", &sig, miracle::NAMESPACE)
            .unwrap_err()
            .contains("namespace")
    );
    let sig = k.sign(b"m", "git", 0x01, 1);
    assert!(
        a.verify(b"m", &sig, "git")
            .unwrap_err()
            .contains("not allowed")
    );
    assert!(flynn::is_fingerprint(&k_fp(&k)) && !flynn::is_fingerprint("SHA256:x"));
}

fn k_fp(k: &TestKey) -> String {
    sshsig::PublicKey::from_openssh(&k.pub_line(""))
        .unwrap()
        .fingerprint()
}

#[test]
fn real_secure_enclave_signature_meets_the_flag_policy() {
    // The FLYNN policy is UP required, UV not required. The real E5
    // signature (Touch ID, Secure Enclave) has flags 0x21 and passes it.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sshsig/tests/fixtures");
    let pubk = std::fs::read_to_string(dir.join("e5.pub")).unwrap();
    let msg = std::fs::read(dir.join("e5.msg")).unwrap();
    let sig = std::fs::read_to_string(dir.join("e5.sig")).unwrap();
    let key = sshsig::PublicKey::from_openssh(pubk.trim()).unwrap();
    let parsed = sshsig::SshSig::from_armored(&sig).unwrap();
    assert_eq!(parsed.flags, Some(0x21));
    parsed.verify_with_policy(&key, &msg, false, true).unwrap();
    // Through allowed_signers it is refused: its namespace (grid-e5) is
    // neither grid-guard nor grid-miracle.
    let mut it = pubk.split_whitespace();
    let line = format!(
        "joshua namespaces=\"grid-guard,grid-miracle\" {} {}",
        it.next().unwrap(),
        it.next().unwrap()
    );
    let a = AllowedSigners::parse(&line).unwrap();
    assert!(
        a.verify(&msg, &sig, NAMESPACE)
            .unwrap_err()
            .contains("namespace")
    );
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
    std::fs::write(d.join("tools/blob.bin"), [0u8, 159, 146, 150]).unwrap();
    let head = commit(&d, "card");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let m = Manifest::new(c, T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    let text = card::render(&m, &g(&d), None);
    for want in [
        "FLYNN KEY GUARD CARD",
        "MATCHES this repository",
        "WEAKENING: YES",
        "- c/d@2 v2",
        "+ c/d@9 v9",
        "+ crates/flynn/",
        "(deleted file)",
        "Any new commit voids it",
        "policy version changes",
        "NOT SHOWN: review in the PR",
        "FLYNN KEY: none in locks/allowed_signers",
        "BEHAVIOUR (zoo-diff): zoo empty: B not active",
        "guard-approve",
    ] {
        assert!(text.contains(want), "missing {want:?} in:\n{text}");
    }
    // A manifest that does not match the repo is flagged.
    let mut wrong = m.clone();
    wrong.files[0].new = util::sha256_tag(b"something else");
    assert!(card::render(&wrong, &g(&d), None).contains("DOES NOT MATCH"));
}

fn miracle_repo(k: &TestKey) -> PathBuf {
    let (d, _) = base_repo();
    write(
        &d,
        "locks/allowed_signers",
        &format!(
            "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
            k.pub_line("")
        ),
    );
    commit(&d, "signers");
    d
}

#[test]
fn miracle_compute_sign_verify() {
    let k = TestKey::sk(11);
    let fp = k_fp(&k);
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
    // Unstaged protected changes are refused; staged ones change the hash.
    write(&d, "tools/old.sh", "echo changed\n");
    assert!(
        miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO)
            .unwrap_err()
            .contains("unstaged")
    );
    git(&d, &["add", "tools/old.sh"]);
    let t2 = miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).unwrap();
    assert_ne!(
        miracle::parse(&t2).unwrap()["guard.paths_sha256"],
        f["guard.paths_sha256"]
    );

    let locks = d.join("locks");
    std::fs::write(locks.join("miracle.toml"), &t).unwrap();
    assert!(
        miracle::verify(&locks, &fp, None)
            .unwrap_err()
            .contains("not signed")
    );
    std::fs::write(
        locks.join("miracle.toml.sig"),
        k.sign(t.as_bytes(), miracle::NAMESPACE, 0x21, 1),
    )
    .unwrap();
    assert!(
        miracle::verify(&locks, &fp, None)
            .unwrap()
            .starts_with("MIRACLE ok")
    );
    // The pin: empty or another key fails closed.
    assert!(
        miracle::verify(&locks, "", None)
            .unwrap_err()
            .contains("FLYNN_KEY_FP")
    );
    assert!(
        miracle::verify(&locks, &k_fp(&TestKey::sk(12)), None)
            .unwrap_err()
            .contains("pinned")
    );
    // Signed in the guard-card namespace: refused.
    std::fs::write(
        locks.join("miracle.toml.sig"),
        k.sign(t.as_bytes(), NAMESPACE, 0x21, 1),
    )
    .unwrap();
    assert!(
        miracle::verify(&locks, &fp, None)
            .unwrap_err()
            .contains("namespace")
    );
    // allowed_signers changed after signing.
    let other = TestKey::sk(12);
    let both = format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}\nx namespaces=\"grid-guard,grid-miracle\" {}\n",
        k.pub_line(""),
        other.pub_line("")
    );
    write(&d, "locks/allowed_signers", &both);
    git(&d, &["add", "locks/allowed_signers"]);
    assert!(
        miracle::verify(&locks, &fp, None)
            .unwrap_err()
            .contains("allowed_signers changed")
    );
    // Signed by another listed key than the one the MIRACLE names.
    let t3 = miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).unwrap();
    std::fs::write(locks.join("miracle.toml"), &t3).unwrap();
    std::fs::write(
        locks.join("miracle.toml.sig"),
        other.sign(t3.as_bytes(), miracle::NAMESPACE, 0x21, 1),
    )
    .unwrap();
    assert!(
        miracle::verify(&locks, &fp, None)
            .unwrap_err()
            .contains("other than the FLYNN KEY")
    );
    // UP must be set.
    std::fs::write(
        locks.join("miracle.toml.sig"),
        k.sign(t3.as_bytes(), miracle::NAMESPACE, 0x00, 1),
    )
    .unwrap();
    assert!(miracle::verify(&locks, &fp, None).is_err());
}

#[test]
fn miracle_guard_state_check() {
    let k = TestKey::sk(11);
    let fp = k_fp(&k);
    let d = miracle_repo(&k);
    let pubk = k.pub_line("");
    let locks = d.join("locks");
    let gg = g(&d);
    let put = |t: &str| {
        std::fs::write(locks.join("miracle.toml"), t).unwrap();
        std::fs::write(
            locks.join("miracle.toml.sig"),
            k.sign(t.as_bytes(), miracle::NAMESPACE, 0x21, 1),
        )
        .unwrap();
    };
    // A MIRACLE that does not describe what landed in its own commit fails.
    put(&miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).unwrap());
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@2 v2\nz/z@1 v1\n");
    let stale = commit(&d, "miracle + a lock change it does not describe");
    let e = miracle::verify(&locks, &fp, Some((&gg, &stale))).unwrap_err();
    assert!(
        e.contains("differs from the MIRACLE") && e.contains("locks/actions.lock"),
        "{e}"
    );
    // Recomputed and landed: equal.
    put(&miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).unwrap());
    let head = commit(&d, "miracle");
    let ok = miracle::verify(&locks, &fp, Some((&gg, &head))).unwrap();
    assert!(ok.contains("equals the MIRACLE"), "{ok}");
    // An unprotected later commit keeps the strict check.
    write(&d, "src/lib.rs", "pub fn z() {}\n");
    let code = commit(&d, "code");
    assert!(
        miracle::verify(&locks, &fp, Some((&gg, &code)))
            .unwrap()
            .contains("equals the MIRACLE")
    );
    // A later protected change (a merged card): reported as NOT checked.
    write(&d, "tools/old.sh", "echo carded\n");
    let later = commit(&d, "carded change");
    let ok = miracle::verify(&locks, &fp, Some((&gg, &later))).unwrap();
    assert!(
        ok.contains("guard state NOT checked") && ok.contains("ALAN"),
        "{ok}"
    );
}

fn zoo_meta(id: &str, expect: &str) -> String {
    format!(
        "id = \"{id}\"\nclass = \"canary\"\nexpected = \"privacy-scan\"\nexpect_message = \"{expect}\"\nsetup = [\"victim\"]\nwhy = \"synthetic\"\n"
    )
}

/// main with a valid two-entry zoo.
fn zoo_repo() -> (PathBuf, String, String) {
    let (d, base) = base_repo();
    write(&d, "zoo/README.md", "zoo\n");
    write(&d, "zoo/setup/victim.diff", "diff --git a/x b/x\n");
    for id in ["e1", "e2"] {
        write(
            &d,
            &format!("zoo/entries/{id}/meta.toml"),
            &zoo_meta(id, "canary"),
        );
        write(
            &d,
            &format!("zoo/entries/{id}/patch.diff"),
            "diff --git a/y b/y\n+x\n",
        );
    }
    let main = commit(&d, "zoo");
    (d, base, main)
}

#[test]
fn zoo_tree_is_the_zoo_dir_only_and_compares_exactly() {
    let (d, base, main) = zoo_repo();
    let git = g(&d);
    assert_eq!(flynn::zoo::tree_at(&git, &base).unwrap(), vec![]);
    let now = flynn::zoo::tree_at(&git, &main).unwrap();
    let paths: Vec<&str> = now.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(
        paths,
        [
            "zoo/README.md",
            "zoo/entries/e1/meta.toml",
            "zoo/entries/e1/patch.diff",
            "zoo/entries/e2/meta.toml",
            "zoo/entries/e2/patch.diff",
            "zoo/setup/victim.diff",
        ]
    );
    let readme = git.tree_entries(&main).unwrap();
    let readme = readme.iter().find(|e| e.path == "zoo/README.md").unwrap();
    assert_eq!(now[0].1, readme.oid);
    assert!(flynn::zoo::same_tree(&git, &main, &now).unwrap());
    assert!(!flynn::zoo::same_tree(&git, &base, &now).unwrap());
    // A change outside zoo/ keeps the zoo; any change inside it does not.
    write(
        &d,
        "src/lib.rs",
        "pub fn g() {}
",
    );
    let code = commit(&d, "code");
    assert!(flynn::zoo::same_tree(&git, &code, &now).unwrap());
    write(
        &d,
        "zoo/README.md",
        "zoo, edited
",
    );
    let zoo = commit(&d, "zoo edit");
    assert!(!flynn::zoo::same_tree(&git, &zoo, &now).unwrap());
    assert!(flynn::zoo::same_tree(&git, &zoo, &now[..0]).is_ok_and(|b| !b));
    assert!(flynn::zoo::tree_at(&git, "no-such-rev").is_err());
}

/// A PR on top of `main` that writes `files` (path, content); returns its error.
fn zoo_pr_err(d: &Path, main: &str, files: &[(&str, &str)]) -> String {
    git(d, &["checkout", "-q", "--detach", main]);
    for (p, c) in files {
        write(d, p, c);
    }
    let pr = commit(d, "pr");
    flynn::zoo::check(&g(d), main, Some(&pr)).unwrap_err()
}

#[test]
fn zoo_hook() {
    let (d, base) = base_repo();
    let empty = "zoo empty: B not active";
    assert_eq!(flynn::zoo::check(&g(&d), &base, None).unwrap(), empty);
    assert_eq!(
        flynn::zoo::check(&g(&d), &base, Some(&base)).unwrap(),
        empty
    );
    drop(d);

    let (d, base, main) = zoo_repo();
    // A PR that adds the first entries: B not active yet (main's zoo is empty).
    assert!(
        flynn::zoo::check(&g(&d), &base, Some(&main))
            .unwrap()
            .contains("the PR adds 2 entries")
    );
    assert_eq!(flynn::zoo::count(&g(&d), &main).unwrap(), 2);

    // Entries at main: a PR revision is required (fail closed).
    assert!(
        flynn::zoo::check(&g(&d), &main, None)
            .unwrap_err()
            .contains("failing closed")
    );
    // Same tree: the PR's judge is main's judge.
    assert!(
        flynn::zoo::check(&g(&d), &main, Some(&main))
            .unwrap()
            .contains("equal catches")
    );

    // A new entry must match a rule id, not prose (review-2 J-12.b).
    write(&d, "src/lib.rs", "pub fn h() {}\n");
    write(&d, "zoo/entries/e3/meta.toml", &zoo_meta("e3", "canary"));
    write(&d, "zoo/entries/e3/patch.diff", "diff --git a/q b/q\n");
    let prose = commit(&d, "prose entry");
    let e = flynn::zoo::check(&g(&d), &main, Some(&prose)).unwrap_err();
    assert!(
        e.contains("adds zoo entry `e3` with `expect_message`"),
        "{e}"
    );
    // Both or neither of expect_rule / expect_message: malformed.
    write(
        &d,
        "zoo/entries/e3/meta.toml",
        &zoo_meta("e3", "canary").replace(
            "expect_message = \"canary\"",
            "expect_message = \"canary\"\nexpect_rule = \"canary\"",
        ),
    );
    let both = commit(&d, "both");
    assert!(
        flynn::zoo::check(&g(&d), &main, Some(&both))
            .unwrap_err()
            .contains("malformed")
    );

    // A PR touching only non-gate code, plus a new valid entry: equal.
    write(
        &d,
        "zoo/entries/e3/meta.toml",
        &zoo_meta("e3", "canary").replace("expect_message", "expect_rule"),
    );
    let free = commit(&d, "free change");
    let s = flynn::zoo::check(&g(&d), &main, Some(&free)).unwrap();
    assert!(s.contains("equal catches") && s.contains("1 new"), "{s}");
    let never = |_: &str| -> Result<String, String> { panic!("no gate path: RINZLER not needed") };
    assert_eq!(
        flynn::zoo::check_with_behaviour(&g(&d), &main, Some(&free), &never).unwrap(),
        s
    );

    // A PR changing a gate path: B is not run here, and says so (card).
    write(&d, "tools/new.sh", "echo new\n");
    let gate = commit(&d, "gate change");
    let s = flynn::zoo::check(&g(&d), &main, Some(&gate)).unwrap();
    assert!(s.contains("NOT RUN") && !s.contains("see RINZLER"), "{s}");
    // R7 (review-2 J-12.a): the judge blocks it unless RINZLER's marker for
    // exactly this head passed.
    let missing = |_: &str| -> Result<String, String> { Err("none found".into()) };
    let e = flynn::zoo::check_with_behaviour(&g(&d), &main, Some(&gate), &missing).unwrap_err();
    assert!(
        e.starts_with(flynn::zoo::NOT_RUN) && e.contains(&gate),
        "{e}"
    );
    let ran = |h: &str| -> Result<String, String> {
        assert_eq!(h, gate);
        Ok("run 9: ok".into())
    };
    let s = flynn::zoo::check_with_behaviour(&g(&d), &main, Some(&gate), &ran).unwrap();
    assert!(
        s.contains("behavioural zoo-diff ran in RINZLER: run 9: ok"),
        "{s}"
    );

    // Dropping an entry blocks.
    git(&d, &["checkout", "-q", "--detach", &main]);
    git(&d, &["rm", "-q", "-r", "zoo/entries/e2"]);
    let dropped = commit(&d, "drop e2");
    let e = flynn::zoo::check(&g(&d), &main, Some(&dropped)).unwrap_err();
    assert!(e.contains("drops zoo entry `e2`"), "{e}");
    assert!(
        flynn::zoo::status(&g(&d), &main, &dropped)
            .unwrap()
            .starts_with("BLOCKS")
    );

    // A file outside the layout: the PR is blocked; at main it fails closed,
    // and count() reports the error instead of 0.
    git(&d, &["checkout", "-q", "--detach", &main]);
    write(&d, "zoo/bad-1/case.txt", "x\n");
    let bad = commit(&d, "bad zoo file");
    assert!(
        flynn::zoo::check(&g(&d), &main, Some(&bad))
            .unwrap_err()
            .contains("malformed")
    );
    assert!(
        flynn::zoo::check(&g(&d), &bad, Some(&bad))
            .unwrap_err()
            .contains("failing closed")
    );
    assert!(flynn::zoo::count(&g(&d), &bad).is_err());

    // An entry without its patch is malformed.
    git(&d, &["checkout", "-q", "--detach", &main]);
    git(&d, &["rm", "-q", "zoo/entries/e1/patch.diff"]);
    let half = commit(&d, "half entry");
    assert!(flynn::zoo::layout(&g(&d), &half).is_err());
}

// The RINZLER trigger is the trusted base (locks/tcb.lock, D-078), not every
// protected path.

/// A tcb.lock in the real file's shape: comment header, one path per line.
const TCB_TEXT: &str =
    "# TCB lock (synthetic)\n# comment\ncrates/judge/src/lib.rs\n\ntools/judge.sh\n";

/// `zoo_repo()` plus a protected list that covers `crates/` and `.cargo/`,
/// a judge crate with a test, and (if given) `locks/tcb.lock`. Returns the
/// repo and main's sha.
fn tcb_repo(lock: Option<&str>) -> (PathBuf, String) {
    let (d, _, _) = zoo_repo();
    write(
        &d,
        "locks/protected-paths.txt",
        ".github/\nlocks/\ntools/\n*/build.rs\ncrates/\n.cargo/\n.config/\nCargo.toml\nsupply-chain/\ndeny.toml\n.gitattributes\n*/.gitattributes\n.gitmodules\n",
    );
    write(&d, "crates/judge/src/lib.rs", "pub fn f() {}\n");
    write(&d, "crates/judge/tests/t.rs", "// t\n");
    write(&d, "tools/judge.sh", "echo j\n");
    if let Some(l) = lock {
        write(&d, "locks/tcb.lock", l);
    }
    let main = commit(&d, "tcb base");
    (d, main)
}

/// A PR on `main` that writes (`Some`) or deletes (`None`) files. Returns how
/// many judge paths zoo-diff counted (from its summary) and the summary.
fn judge_paths(d: &Path, main: &str, edits: &[(&str, Option<&str>)]) -> (usize, String) {
    git(d, &["checkout", "-q", "--detach", main]);
    for (p, c) in edits {
        match c {
            Some(c) => write(d, p, c),
            None => std::fs::remove_file(d.join(p)).unwrap(),
        }
    }
    let pr = commit(d, "pr");
    let s = flynn::zoo::check(&g(d), main, Some(&pr)).unwrap();
    let n = if s.contains("the PR changes no judge path") {
        0
    } else {
        let at = s.find("the PR changes ").unwrap() + "the PR changes ".len();
        s[at..].split(' ').next().unwrap().parse().unwrap()
    };
    (n, s)
}

#[test]
fn zoo_trigger_trusted_base_file_triggers_and_untrusted_protected_file_does_not() {
    let (d, main) = tcb_repo(Some(TCB_TEXT));
    let (n, s) = judge_paths(
        &d,
        &main,
        &[("crates/judge/src/lib.rs", Some("pub fn g() {}\n"))],
    );
    assert_eq!(n, 1, "{s}");
    assert!(
        s.contains("trigger: trusted base (1 of 1 changed protected path(s)"),
        "{s}"
    );
    assert!(
        s.contains("the PR changes 1 judge path(s): behavioural zoo-diff NOT RUN"),
        "{s}"
    );
    // A gate crate's test file is protected but cannot change a verdict.
    let (n, s) = judge_paths(&d, &main, &[("crates/judge/tests/t.rs", Some("// t2\n"))]);
    assert_eq!(n, 0, "{s}");
    assert!(
        s.contains("the PR changes no judge path, so its judge is main's judge: equal catches"),
        "{s}"
    );
    assert!(
        s.contains("trigger: trusted base (0 of 1 changed protected path(s)"),
        "{s}"
    );
    // The behavioural run is not needed for it.
    git(&d, &["checkout", "-q", "--detach", &main]);
    write(&d, "crates/judge/tests/t.rs", "// t3\n");
    let pr = commit(&d, "test only");
    let never = |_: &str| -> Result<String, String> { panic!("no judge path: RINZLER not needed") };
    assert!(flynn::zoo::check_with_behaviour(&g(&d), &main, Some(&pr), &never).is_ok());
    // An unprotected file never counts, listed or not.
    let (n, _) = judge_paths(&d, &main, &[("docs/x.md", Some("x\n"))]);
    assert_eq!(n, 0);
    // Mixed: only the trusted one counts.
    let (n, s) = judge_paths(
        &d,
        &main,
        &[
            ("tools/judge.sh", Some("echo k\n")),
            ("crates/judge/tests/t.rs", Some("// t4\n")),
            ("tools/other.sh", Some("echo o\n")),
        ],
    );
    assert_eq!(n, 1, "{s}");
    assert!(s.contains("(1 of 3 changed protected path(s)"), "{s}");
}

#[test]
fn zoo_trigger_counts_the_union_of_both_locks() {
    let (d, main) = tcb_repo(Some(TCB_TEXT));
    // A file the PR adds to the trusted base counts, and so does the lock.
    // The lock stays sorted, else it is malformed and the fallback applies.
    let added = "# TCB lock\ncrates/judge/src/lib.rs\ncrates/judge/tests/t.rs\ntools/judge.sh\n";
    let (n, s) = judge_paths(
        &d,
        &main,
        &[
            ("locks/tcb.lock", Some(added)),
            ("crates/judge/tests/t.rs", Some("// t2\n")),
        ],
    );
    assert_eq!(n, 2, "{s}");
    assert!(
        s.contains("trigger: trusted base (2 of 2 changed protected path(s)"),
        "{s}"
    );
    assert!(!s.contains("every protected path"), "{s}");
    // The new file alone, with a lock that does not list it: not trusted.
    let (n, _) = judge_paths(&d, &main, &[("crates/judge/tests/t.rs", Some("// t3\n"))]);
    assert_eq!(n, 0);
    // A file the PR removes from the lock still counts (it is in main's):
    // the edit to it and the lock change are two paths.
    let removed = "# TCB lock\ncrates/judge/src/lib.rs\n";
    let (n, s) = judge_paths(
        &d,
        &main,
        &[
            ("locks/tcb.lock", Some(removed)),
            ("tools/judge.sh", Some("echo k\n")),
        ],
    );
    assert_eq!(n, 2, "{s}");
    assert!(
        s.contains("trigger: trusted base (2 of 2 changed protected path(s)"),
        "{s}"
    );
    // Deleting a listed file counts too.
    let (n, s) = judge_paths(&d, &main, &[("tools/judge.sh", None)]);
    assert_eq!(n, 1);
    assert!(
        s.contains("trigger: trusted base (1 of 1 changed protected path(s)"),
        "{s}"
    );
}

#[test]
fn zoo_trigger_merge_base_lock_alone_counts() {
    // Both the PR head's lock and main's tip's lock have dropped
    // tools/judge.sh; only the merge base's lists it.
    let (d, base) = tcb_repo(Some(TCB_TEXT));
    let dropped = "# TCB lock\ncrates/judge/src/lib.rs\n";
    git(&d, &["checkout", "-q", "--detach", &base]);
    write(&d, "locks/tcb.lock", dropped);
    write(&d, "tools/judge.sh", "echo pr\n");
    let pr = commit(&d, "pr drops and edits");
    git(&d, &["checkout", "-q", "--detach", &base]);
    write(&d, "locks/tcb.lock", dropped);
    let main = commit(&d, "main drops it too");
    let s = flynn::zoo::check(&g(&d), &main, Some(&pr)).unwrap();
    assert!(
        s.contains("the PR changes 2 judge path(s): behavioural zoo-diff NOT RUN"),
        "{s}"
    );
    assert!(
        s.contains("trigger: trusted base (2 of 2 changed protected path(s)"),
        "{s}"
    );
}

#[test]
fn zoo_trigger_tcb_lock_and_roots_always_count() {
    let (d, main) = tcb_repo(Some(TCB_TEXT));
    // Neither is listed in TCB_TEXT; both count when changed.
    let (n, s) = judge_paths(
        &d,
        &main,
        &[("locks/tcb.lock", Some(&format!("{TCB_TEXT}# note\n")))],
    );
    assert_eq!(n, 1, "{s}");
    let (n, s) = judge_paths(&d, &main, &[("locks/tcb.roots", Some("x.yml  # why\n"))]);
    assert_eq!(n, 1, "{s}");
    assert!(s.contains("(1 of 1 changed protected path(s)"), "{s}");
}

#[test]
fn zoo_trigger_build_steering_files_count_even_when_not_listed() {
    let (d, main) = tcb_repo(Some(TCB_TEXT));
    for p in [
        ".cargo/config.toml",
        ".config/nextest.toml",
        "Cargo.toml",
        "crates/judge/build.rs",
    ] {
        let (n, s) = judge_paths(&d, &main, &[(p, Some("x\n"))]);
        assert_eq!(n, 1, "{p}: {s}");
    }
    assert!(flynn::zoo::builds_judge(".cargo/config.toml"));
    assert!(flynn::zoo::builds_judge(".config/nextest.toml"));
    assert!(flynn::zoo::builds_judge("Cargo.toml"));
    assert!(flynn::zoo::builds_judge("Cargo.lock"));
    assert!(flynn::zoo::builds_judge("crates/x/Cargo.toml"));
    assert!(flynn::zoo::builds_judge("crates/x/Cargo.lock"));
    assert!(flynn::zoo::builds_judge("crates/x/build.rs"));
    assert!(flynn::zoo::builds_judge("build.rs"));
    assert!(flynn::zoo::builds_judge("rust-toolchain"));
    assert!(flynn::zoo::builds_judge("rust-toolchain.toml"));
    assert!(!flynn::zoo::builds_judge("crates/x/.cargo/config.toml"));
    assert!(!flynn::zoo::builds_judge("crates/x/tests/t.rs"));
    assert!(!flynn::zoo::builds_judge("crates/x/build.rs.bak"));
    assert!(!flynn::zoo::builds_judge("docs/Cargo.tomls"));
    assert!(flynn::zoo::builds_judge(".cargo"));
    assert!(flynn::zoo::builds_judge(".config"));
    assert!(!flynn::zoo::builds_judge(".cargox"));
    assert!(!flynn::zoo::builds_judge("crates/x/.config"));
    assert!(!flynn::zoo::builds_judge(".github/workflows/a.yml"));
}

#[test]
fn zoo_trigger_falls_back_to_every_protected_path() {
    let test_edit = [("crates/judge/tests/t.rs", Some("// t2\n"))];
    // Missing, empty (comments only) and malformed locks at main.
    for lock in [
        None,
        Some("# only a comment\n\n"),
        Some("crates/judge/src/lib.rs\n../escape\n"),
        Some("crates/judge/src/lib.rs\n/abs\n"),
    ] {
        let (d, main) = tcb_repo(lock);
        let (n, s) = judge_paths(&d, &main, &test_edit);
        assert_eq!(n, 1, "{lock:?}: {s}");
        assert!(
            s.contains("trigger: every protected path outside zoo/ (locks/tcb.lock is missing"),
            "{s}"
        );
        assert!(s.contains("failing closed"), "{s}");
    }
    // A good lock at main, a bad one in the PR: the lock change and the test.
    let (d, main) = tcb_repo(Some(TCB_TEXT));
    let (n, s) = judge_paths(
        &d,
        &main,
        &[
            ("locks/tcb.lock", Some("a/../b\n")),
            ("crates/judge/tests/t.rs", Some("// t2\n")),
        ],
    );
    assert_eq!(n, 2, "{s}");
    assert!(s.contains("every protected path outside zoo/"), "{s}");
    // The PR deletes the lock.
    let (n, s) = judge_paths(
        &d,
        &main,
        &[
            ("locks/tcb.lock", None),
            ("crates/judge/tests/t.rs", Some("// t3\n")),
        ],
    );
    assert_eq!(n, 2, "{s}");
    // Same fallback for an empty lock in the PR.
    let (n, _) = judge_paths(
        &d,
        &main,
        &[
            ("locks/tcb.lock", Some("# nothing\n")),
            ("crates/judge/tests/t.rs", Some("// t4\n")),
        ],
    );
    assert_eq!(n, 2);
    // Non-UTF-8 is unreadable.
    git(&d, &["checkout", "-q", "--detach", &main]);
    std::fs::write(d.join("locks/tcb.lock"), [0xff, 0xfe, b'\n']).unwrap();
    let pr = commit(&d, "binary lock");
    let s = flynn::zoo::check(&g(&d), &main, Some(&pr)).unwrap();
    assert!(s.contains("the PR changes 1 judge path(s)"), "{s}");
    assert!(s.contains("every protected path outside zoo/"), "{s}");
}

#[test]
fn zoo_trigger_reads_main_tips_lock_too() {
    // main gains a lock entry after the PR branched; the PR edits that file.
    // It is in neither the merge base's lock nor the PR head's.
    let (d, base) = tcb_repo(Some(TCB_TEXT));
    git(&d, &["checkout", "-q", "--detach", &base]);
    write(&d, "crates/judge/tests/t.rs", "// pr edit\n");
    let pr = commit(&d, "pr edits the test");
    git(&d, &["checkout", "-q", "--detach", &base]);
    let newer = "# TCB lock\ncrates/judge/src/lib.rs\ncrates/judge/tests/t.rs\ntools/judge.sh\n";
    write(&d, "locks/tcb.lock", newer);
    let main = commit(&d, "main lists the test");
    let s = flynn::zoo::check(&g(&d), &main, Some(&pr)).unwrap();
    assert!(
        s.contains("the PR changes 1 judge path(s): behavioural zoo-diff NOT RUN"),
        "{s}"
    );
    assert!(
        s.contains("trigger: trusted base (1 of 1 changed protected path(s)"),
        "{s}"
    );
    let ran = |_: &str| -> Result<String, String> { Err("no marker".into()) };
    let e = flynn::zoo::check_with_behaviour(&g(&d), &main, Some(&pr), &ran).unwrap_err();
    assert!(e.starts_with("zoo-diff-not-run"), "{e}");
    // The same PR against a main whose lock does not list the file: free.
    let s = flynn::zoo::check(&g(&d), &base, Some(&pr)).unwrap();
    assert!(s.contains("the PR changes no judge path"), "{s}");
    // The changed list is the PR's own change (merge base .. head): a file
    // only main changed after the branch point is not the PR's.
    git(&d, &["checkout", "-q", "--detach", &main]);
    write(&d, "tools/judge.sh", "echo main moved\n");
    let main2 = commit(&d, "main edits a listed file");
    let s = flynn::zoo::check(&g(&d), &main2, Some(&pr)).unwrap();
    assert!(s.contains("(1 of 1 changed protected path(s)"), "{s}");
}

#[test]
fn zoo_trigger_unreadable_lock_at_main_tip_fails_closed() {
    let bad_locks: [Option<&[u8]>; 6] = [
        None,
        Some(b"# nothing\n"),
        Some(b"crates/judge/src/lib.rs\n../x\n"),
        Some(b"tools/judge.sh\ncrates/judge/src/lib.rs\n"),
        Some(b"tools/judge.sh\ntools/judge.sh\n"),
        Some(&[0xff, 0xfe, b'\n']),
    ];
    for bad in bad_locks {
        let (d, base) = tcb_repo(Some(TCB_TEXT));
        git(&d, &["checkout", "-q", "--detach", &base]);
        write(&d, "crates/judge/tests/t.rs", "// pr edit\n");
        let pr = commit(&d, "pr edits an unlisted test");
        git(&d, &["checkout", "-q", "--detach", &base]);
        match bad {
            Some(b) => std::fs::write(d.join("locks/tcb.lock"), b).unwrap(),
            None => std::fs::remove_file(d.join("locks/tcb.lock")).unwrap(),
        }
        let main = commit(&d, "main's lock goes bad");
        let s = flynn::zoo::check(&g(&d), &main, Some(&pr)).unwrap();
        assert!(
            s.contains("the PR changes 1 judge path(s): behavioural zoo-diff NOT RUN"),
            "{bad:?}: {s}"
        );
        assert!(
            s.contains("trigger: every protected path outside zoo/ (locks/tcb.lock is missing, unreadable, empty, unsorted, duplicated or malformed at the merge base, the PR head or main's tip; failing closed)"),
            "{bad:?}: {s}"
        );
        let ran = |_: &str| -> Result<String, String> { Err("no marker".into()) };
        let e = flynn::zoo::check_with_behaviour(&g(&d), &main, Some(&pr), &ran).unwrap_err();
        assert!(e.starts_with("zoo-diff-not-run"), "{e}");
    }
}

#[test]
fn zoo_trigger_judge_inputs_trigger_even_when_not_listed() {
    let (d, main) = tcb_repo(Some(TCB_TEXT));
    for p in [
        "supply-chain/audits.toml",
        "supply-chain/imports.lock",
        "supply-chain/config.toml",
        "supply-chain/sub/x.toml",
        "deny.toml",
        ".gitattributes",
        "crates/judge/.gitattributes",
        ".gitmodules",
        ".github/workflows/new.yml",
        ".github/actions/new/action.yml",
    ] {
        let (n, s) = judge_paths(&d, &main, &[(p, Some("x\n"))]);
        assert_eq!(n, 1, "{p}: {s}");
        // And the marker is demanded for each of them.
        git(&d, &["checkout", "-q", "--detach", &main]);
        write(&d, p, "y\n");
        let pr = commit(&d, "pr");
        let ran = |_: &str| -> Result<String, String> { Err("no marker".into()) };
        let e = flynn::zoo::check_with_behaviour(&g(&d), &main, Some(&pr), &ran).unwrap_err();
        assert!(e.starts_with("zoo-diff-not-run"), "{p}: {e}");
    }
    // Build steering and lock edits also demand the marker.
    for p in ["Cargo.toml", "locks/tcb.roots", "crates/judge/src/lib.rs"] {
        git(&d, &["checkout", "-q", "--detach", &main]);
        write(&d, p, "z\n");
        let pr = commit(&d, "pr");
        let ran = |_: &str| -> Result<String, String> { Err("no marker".into()) };
        let e = flynn::zoo::check_with_behaviour(&g(&d), &main, Some(&pr), &ran).unwrap_err();
        assert!(e.starts_with("zoo-diff-not-run"), "{p}: {e}");
    }
    for yes in [
        ".github/workflows/a.yml",
        ".github/actions/x/y.sh",
        "supply-chain/a",
        "deny.toml",
        ".gitattributes",
        "a/b/.gitattributes",
        ".gitmodules",
        ".github/workflows",
        ".github/actions",
        "supply-chain",
    ] {
        assert!(flynn::zoo::reads_judge_input(yes), "{yes}");
    }
    for no in [
        ".github/CODEOWNERS",
        ".github/actionsx/a",
        "supply-chainx/a",
        "a/.gitmodules",
        ".github/workflowsx",
        "a/deny.toml",
        "deny.toml.bak",
        ".gitattributes.bak",
        "a/x.gitattributes",
        ".gitmodulesx",
        "crates/judge/tests/t.rs",
    ] {
        assert!(!flynn::zoo::reads_judge_input(no), "{no}");
    }
}

#[test]
fn zoo_trigger_zoo_only_change_does_not_trigger_with_a_lock() {
    let (d, main) = tcb_repo(Some(TCB_TEXT));
    let meta = zoo_meta("e3", "canary").replace("expect_message", "expect_rule");
    let (n, s) = judge_paths(
        &d,
        &main,
        &[
            ("zoo/entries/e3/meta.toml", Some(meta.as_str())),
            ("zoo/entries/e3/patch.diff", Some("diff --git a/q b/q\n")),
        ],
    );
    assert_eq!(n, 0, "{s}");
    assert!(s.contains("1 new"), "{s}");
    assert!(s.contains("(0 of 0 changed protected path(s)"), "{s}");
}

#[test]
fn tcb_lock_parser_mirrors_the_real_lock() {
    let set = flynn::zoo::parse_tcb_lock(TCB_TEXT).unwrap();
    assert_eq!(
        set.into_iter().collect::<Vec<_>>(),
        ["crates/judge/src/lib.rs", "tools/judge.sh"]
    );
    // Padding is trimmed, `#` lines and blanks skip.
    let set = flynn::zoo::parse_tcb_lock("  a/b.rs  \n\n#c\n\ta/c.rs\n").unwrap();
    assert_eq!(set.into_iter().collect::<Vec<_>>(), ["a/b.rs", "a/c.rs"]);
    // As xtask's `parse_lock`: unsorted or duplicated is malformed.
    for bad in ["b\na\n", "a\na\n", "a\nb\na\n", "a/b\n  a/b  \n"] {
        assert!(flynn::zoo::parse_tcb_lock(bad).is_none(), "{bad:?}");
    }
    assert!(flynn::zoo::parse_tcb_lock("a\n# c\n\nb\n").is_some());
    for bad in [
        "",
        "# only\n\n",
        "/abs\n",
        "a/../b\n",
        "./a\n",
        "a//b\n",
        "a/\n",
        "a\\b\n",
        "ok/x\n../y\n",
    ] {
        assert!(flynn::zoo::parse_tcb_lock(bad).is_none(), "{bad:?}");
    }
    // The real file parses, lists itself, and has one entry per path line.
    let real = include_str!("../../../locks/tcb.lock");
    let set = flynn::zoo::parse_tcb_lock(real).unwrap();
    let lines = real
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .count();
    assert_eq!(set.len(), lines);
    assert!(set.contains("locks/tcb.lock") && set.contains("crates/flynn/src/zoo.rs"));
    assert!(!set.contains("crates/flynn/tests/flynn.rs"));
}

// R7 (P4 review of dae3549): the PR side must read what zoo files contain.

#[test]
fn zoo_blocks_broken_meta() {
    let (d, _, main) = zoo_repo();
    let e = zoo_pr_err(
        &d,
        &main,
        &[
            ("zoo/entries/e3/meta.toml", "id = [broken\n"),
            ("zoo/entries/e3/patch.diff", "diff --git a/q b/q\n"),
        ],
    );
    assert!(
        e.contains("malformed") && e.contains("does not parse"),
        "{e}"
    );
    // An unknown field or a missing expected check is broken too.
    let e = zoo_pr_err(
        &d,
        &main,
        &[
            (
                "zoo/entries/e3/meta.toml",
                &format!("{}sneaky = true\n", zoo_meta("e3", "canary")),
            ),
            ("zoo/entries/e3/patch.diff", "diff --git a/q b/q\n"),
        ],
    );
    assert!(e.contains("does not parse"), "{e}");
    let e = zoo_pr_err(
        &d,
        &main,
        &[
            (
                "zoo/entries/e3/meta.toml",
                "id = \"e3\"\nclass = \"canary\"\nwhy = \"w\"\n",
            ),
            ("zoo/entries/e3/patch.diff", "diff --git a/q b/q\n"),
        ],
    );
    assert!(e.contains("expected"), "{e}");
    // Oversized meta.toml: refused before it is read.
    let big = format!(
        "{}why2 = \"{}\"\n",
        zoo_meta("e3", "canary"),
        "x".repeat(20_000)
    );
    let e = zoo_pr_err(
        &d,
        &main,
        &[
            ("zoo/entries/e3/meta.toml", &big),
            ("zoo/entries/e3/patch.diff", "diff --git a/q b/q\n"),
        ],
    );
    assert!(e.contains("larger than"), "{e}");
}

#[test]
fn zoo_blocks_gutted_patch() {
    let (d, _, main) = zoo_repo();
    let e = zoo_pr_err(
        &d,
        &main,
        &[("zoo/entries/e1/patch.diff", "diff --git a/y b/y\n")],
    );
    assert!(e.contains("changes zoo entry `e1`"), "{e}");
    let e = zoo_pr_err(&d, &main, &[("zoo/entries/e1/patch.diff", "")]);
    assert!(e.contains("not a `git diff` patch"), "{e}");
}

#[test]
fn zoo_blocks_changed_expect() {
    let (d, _, main) = zoo_repo();
    let e = zoo_pr_err(
        &d,
        &main,
        &[("zoo/entries/e1/meta.toml", &zoo_meta("e1", "anything"))],
    );
    assert!(
        e.contains("changes zoo entry `e1`") && e.contains("blocked"),
        "{e}"
    );
    let changed = zoo_meta("e1", "canary").replace("privacy-scan", "guard-check");
    let e = zoo_pr_err(&d, &main, &[("zoo/entries/e1/meta.toml", &changed)]);
    assert!(e.contains("changes zoo entry `e1`"), "{e}");
}

#[test]
fn zoo_blocks_changed_setup() {
    let (d, _, main) = zoo_repo();
    let e = zoo_pr_err(
        &d,
        &main,
        &[("zoo/setup/victim.diff", "diff --git a/x b/x\n+gutted\n")],
    );
    assert!(e.contains("changes zoo setup `victim`"), "{e}");
    git(&d, &["checkout", "-q", "--detach", &main]);
    git(&d, &["rm", "-q", "zoo/setup/victim.diff"]);
    let pr = commit(&d, "drop setup");
    // The entries still name the setup, so the PR's zoo is malformed: blocked.
    assert!(flynn::zoo::check(&g(&d), &main, Some(&pr)).is_err());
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
        miracle::verify(&d.join("locks"), &k_fp(&k), None)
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
        let fp = miracle::flynn_fingerprint(&f["flynn.public_key"]).unwrap();
        miracle::verify(&root.join("locks"), &fp, None).unwrap();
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
    assert!(m.weakening, "the self-test uses a weakening change");
    assert_eq!(
        m.policy,
        util::sha256_tag(rd("locks/protected-paths.txt").as_bytes())
    );
    let now: i64 = rd("now").trim().parse().unwrap();
    assert!(now < m.expires_unix() && now >= m.created_unix() + 24 * 3600);
    // The RINZLER API data the guard job reads in fixture mode verifies at
    // the fixture's clock, for the fixture's target commit (judge-selftest.yml).
    let target = "37a99a29003091d88ae2fb48f6e2257d38265a8b";
    let ok = flynn::rinzler::verify_api_dir(
        &fx.join("rinzler-nightly"),
        flynn::rinzler::Want::Nightly,
        &|sha| Ok(sha == target),
        &|_| Ok(true),
        now,
    )
    .unwrap();
    assert!(ok.contains("run 2001"), "{ok}");
    // D-115: so does the nightly mutants run's.
    let ok = flynn::rinzler::verify_api_dir(
        &fx.join("mutants-nightly"),
        flynn::rinzler::Want::Mutants,
        &|sha| Ok(sha == target),
        &|_| Ok(true),
        now,
    )
    .unwrap();
    assert!(
        ok.contains("run 2002") && ok.contains("code changed since"),
        "{ok}"
    );
    // D-127: the guard's check by content; the
    // fixture's runs are for its target commit, main's tip there.
    let unasked = |_: &str| -> Result<Option<String>, String> { panic!("ran at the tip") };
    let content = flynn::rinzler::Content {
        tip: target,
        changed_since: &unasked,
    };
    for (dir, want, run) in [
        ("rinzler-nightly", flynn::rinzler::Want::Nightly, "run 2001"),
        ("mutants-nightly", flynn::rinzler::Want::Mutants, "run 2002"),
    ] {
        let ok = flynn::rinzler::verify_main(
            &fx.join(dir),
            want,
            &|sha| Ok(sha == target),
            &content,
            now,
        )
        .unwrap();
        assert!(
            ok.contains(run) && ok.ends_with("; it ran at main's tip"),
            "{ok}"
        );
    }
    let a = AllowedSigners::parse(&rd("locks/allowed_signers")).unwrap();
    assert_eq!(
        a.verify(text.as_bytes(), &sig, NAMESPACE).unwrap().flags,
        0x21
    );
    let fx_fp = a.signers[0].key.fingerprint();
    assert_eq!(rd("flynn-key-fp").trim(), fx_fp);
    let selftest_yml = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/judge-selftest.yml"),
    )
    .unwrap();
    assert!(selftest_yml.contains(&format!("flynn-key-fp: {fx_fp}")));
    assert!(
        miracle::verify(&fx.join("locks"), &fx_fp, None)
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
    std::fs::write(
        d.join("signers"),
        format!(
            "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
            k.pub_line("")
        ),
    )
    .unwrap();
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
        format!(
            "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
            TestKey::sk(22).pub_line("")
        ),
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
    // Guard manifests are never signed by `flynn sign` (only by `approve`),
    // on any machine.
    let (ok, _, err) = bin(&["sign", "m.json", "--key", "nope.pub"], &d);
    assert!(
        !ok && err.contains("signed only by `flynn approve"),
        "{err}"
    );
}

#[test]
fn cli_miracle_writes_placeholder() {
    let k = TestKey::sk(11);
    let d = miracle_repo(&k);
    let (ok, out, err) = bin(&["miracle"], &d);
    assert!(ok, "{err}");
    assert!(out.contains("locks/miracle.toml"));
    let (ok, out, err) = bin(&["miracle", "--flynn-pub", "k.pub"], &d);
    assert!(!ok && out.is_empty() && err.contains("k.pub"), "{err}");
    std::fs::write(d.join("k.pub"), k.pub_line("x")).unwrap();
    let (ok, out, err) = bin(&["miracle", "--flynn-pub", "k.pub"], &d);
    assert!(
        ok && out.contains(&format!("FLYNN KEY fingerprint: {}", k_fp(&k))),
        "{err}"
    );
    let (ok, _, _) = bin(&["miracle"], &d);
    assert!(ok);
    let t = std::fs::read_to_string(d.join("locks/miracle.toml")).unwrap();
    assert!(t.contains("PLACEHOLDER"));
    let (ok, _, err) = bin(&["sign", "locks/miracle.toml", "--key", "k.pub"], &d);
    assert!(!ok && err.contains("placeholder"), "{err}");
    let fp = k_fp(&k);
    let (ok, _, err) = bin(&["verify-miracle", "--flynn-key-fp", &fp], &d);
    assert!(!ok && err.contains("placeholder"), "{err}");
}

// ---- Trusted card rendering (review 2: R-02.e3, R-02.3, R-02.2c, J-08, J-14) ----

/// No character that can move the cursor, recolour, reorder or hide text
/// reaches the output raw (only the line breaks the card itself writes).
fn assert_inert(out: &str) {
    for c in out.chars() {
        assert!(
            c == '\n' || !util::is_unsafe_char(c),
            "raw U+{:04X} in card output:\n{}",
            c as u32,
            util::escape(out)
        );
    }
}

/// The card's WEAKENING lines (there must be exactly one).
fn weakening_line(out: &str) -> String {
    let w: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with("WEAKENING:"))
        .collect();
    assert_eq!(w.len(), 1, "want one WEAKENING line, got {w:?}");
    w[0].to_string()
}

/// A protected file whose bytes clear the screen, move the cursor up and
/// repaint a fake "WEAKENING: no" line, ending in a carriage return.
const ESC_PAYLOAD: &str = "echo hi\n\u{1b}[2J\u{1b}[H\u{1b}[2AWEAKENING: no (only append-only additions to ratchet locks).\r\n\u{202e}gnihton\u{200b}\u{7f}\u{9b}31m\n";

#[test]
fn card_escape_code_file_shows_escapes_and_true_weakening() {
    let (d, base) = base_repo();
    write(&d, "tools/evil.sh", ESC_PAYLOAD);
    let head = commit(&d, "evil");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let m = Manifest::new(c, T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    let out = card::render(&m, &g(&d), None);
    assert_inert(&out);
    for want in [
        "+ \\x1b[2J\\x1b[H\\x1b[2AWEAKENING: no (only append-only additions to ratchet locks).\\x0d",
        "+ \\u{202e}gnihton\\u{200b}\\x7f\\x9b31m",
        "!!! CONTROL CHARS IN tools/evil.sh",
        "MATCHES this repository",
    ] {
        assert!(out.contains(want), "missing {want:?} in:\n{out}");
    }
    assert!(weakening_line(&out).starts_with("WEAKENING: YES"));
    assert_eq!(out.trim_end().lines().last(), Some(card::VERDICT_OK));

    // A manifest that lies "not weakening" cannot change the WEAKENING line:
    // it comes from git, and the card says do not sign.
    let mut liar = m.clone();
    liar.weakening = false;
    liar.weakening_reasons.clear();
    let out = card::render(&liar, &g(&d), None);
    assert_inert(&out);
    assert!(weakening_line(&out).starts_with("WEAKENING: YES"));
    assert!(out.contains("DOES NOT MATCH"));
    assert_eq!(out.trim_end().lines().last(), Some(card::VERDICT_NO));
}

/// A manifest for an honest, not-weakening change, re-pointed at a head that
/// also adds `path` (which flynn refuses to compute).
fn card_for_refused_path(path: &str) -> String {
    let (d, base) = base_repo();
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@2 v2\ne/f@3 v3\n");
    let h1 = commit(&d, "append");
    let c = manifest::compute(&g(&d), &base, &h1).unwrap();
    assert!(!c.weakening);
    let mut m = Manifest::new(c, T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    write(&d, path, "x\n");
    m.head = commit(&d, "sneak");
    let m = Manifest::parse(&m.to_canonical()).unwrap();
    card::render(&m, &g(&d), None)
}

#[test]
fn card_escapes_bidi_override_filename() {
    let out = card_for_refused_path("tools/\u{202e}hs.txt");
    assert_inert(&out);
    assert!(out.contains("tools/\\u{202e}hs.txt"), "{out}");
    assert!(out.contains("non-ASCII path"), "{out}");
    assert!(out.starts_with("FLYNN KEY GUARD CARD: NOT CHECKED, DO NOT SIGN"));
    assert_eq!(
        weakening_line(&out),
        "WEAKENING: UNKNOWN (not computed from git). Do not sign."
    );
    assert_eq!(out.trim_end().lines().last(), Some(card::VERDICT_NO));
}

#[test]
fn card_escapes_zero_width_and_control_chars_in_path() {
    let out = card_for_refused_path("locks/actions\u{200b}.lock");
    assert_inert(&out);
    assert!(out.contains("locks/actions\\u{200b}.lock"), "{out}");
    assert!(weakening_line(&out).starts_with("WEAKENING: UNKNOWN"));
    assert_eq!(out.trim_end().lines().last(), Some(card::VERDICT_NO));

    // An ASCII control character keeps the path protected and computable:
    // the card shows it escaped and flags the file loudly. No manifest can
    // name such a path, so the card can never match.
    let (d, base) = base_repo();
    write(&d, "tools/a\u{1b}[8mb.sh", "x\n");
    let head = commit(&d, "esc path");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    assert!(Manifest::new(c, T0, manifest::DEFAULT_TTL, NONCE.into()).is_err());
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@2 v2\ne/f@3 v3\n");
    let h2 = commit(&d, "and a lock");
    let mut m = Manifest::new(
        manifest::compute(&g(&d), &head, &h2).unwrap(),
        T0,
        manifest::DEFAULT_TTL,
        NONCE.into(),
    )
    .unwrap();
    m.base = base;
    let out = card::render(&Manifest::parse(&m.to_canonical()).unwrap(), &g(&d), None);
    assert_inert(&out);
    assert!(
        out.contains("!!! CONTROL CHARS IN tools/a\\x1b[8mb.sh"),
        "{out}"
    );
    assert!(weakening_line(&out).starts_with("WEAKENING: YES"));
    assert!(out.contains("DOES NOT MATCH"));
    assert_eq!(out.trim_end().lines().last(), Some(card::VERDICT_NO));
}

#[test]
fn append_to_allow_list_lock_is_weakening() {
    let (d, _) = base_repo();
    write(&d, "locks/mutants-missed.lock", "a\tf\tm\t01\n");
    write(&d, "locks/tests.lock", "p t1\n");
    let base = commit(&d, "locks");
    write(
        &d,
        "locks/mutants-missed.lock",
        "a\tf\tm\t01\nb\tg\tm\t02\n",
    );
    let h = commit(&d, "exempt one more mutant");
    let c = manifest::compute(&g(&d), &base, &h).unwrap();
    assert!(c.weakening);
    assert_eq!(
        c.weakening_reasons,
        vec!["locks/mutants-missed.lock: appended to an allow-list lock: more exemptions"]
    );
    write(&d, "locks/tests.lock", "p t1\np t2\n");
    let h2 = commit(&d, "require one more test");
    let c = manifest::compute(&g(&d), &h, &h2).unwrap();
    assert!(!c.weakening, "{:?}", c.weakening_reasons);
}

/// An "origin" repository: main at `base` plus one unrelated commit, and
/// PR #7 (`refs/pull/7/head`) branched from `base` with `files`.
fn origin_with_pr(files: &[(&str, &str)]) -> (PathBuf, String, String) {
    let (d, base) = base_repo();
    git(&d, &["checkout", "-q", "-b", "pr"]);
    for (p, t) in files {
        write(&d, p, t);
    }
    let head = commit(&d, "pr");
    git(&d, &["update-ref", "refs/pull/7/head", &head]);
    git(&d, &["checkout", "-q", "main"]);
    write(&d, "src/lib.rs", "pub fn moved_on() {}\n");
    commit(&d, "main moves");
    (d, base, head)
}

#[test]
fn cli_approve_computes_manifest_from_git_itself() {
    let (origin, base, head) = origin_with_pr(&[
        ("locks/actions.lock", "a/b@1 v1\nc/d@2 v2\ne/f@3 v3\n"),
        ("tools/evil.sh", ESC_PAYLOAD),
    ]);
    let remote = origin.to_str().unwrap();
    let cwd = tempdir("approve");
    let (ok, out, err) = bin(&["approve", "7", "--remote", remote], &cwd);
    assert!(ok, "{err}");
    assert_inert(&out);
    for want in [
        "NOT the official repository",
        "MATCHES this repository",
        "!!! CONTROL CHARS IN tools/evil.sh",
        "Not signed (no --key)",
    ] {
        assert!(out.contains(want), "missing {want:?} in:\n{out}");
    }
    assert!(weakening_line(&out).starts_with("WEAKENING: YES"));
    let m =
        Manifest::parse(&std::fs::read_to_string(cwd.join("flynn-pr-7.json")).unwrap()).unwrap();
    // Base is the merge base (not main's tip), head is the PR's head.
    assert_eq!(
        (m.base.as_str(), m.head.as_str()),
        (base.as_str(), head.as_str())
    );
    let paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["locks/actions.lock", "tools/evil.sh"]);

    // By head commit: the same PR.
    let (ok, out, err) = bin(
        &["approve", &head, "--remote", remote, "--out", "h.json"],
        &cwd,
    );
    assert!(ok, "{err}");
    assert!(out.contains("PR      #7"), "{out}");

    // A head shared by two PRs, an unknown PR, and a manifest file are refused.
    git(&origin, &["update-ref", "refs/pull/8/head", &head]);
    let (ok, _, err) = bin(&["approve", &head, "--remote", remote], &cwd);
    assert!(!ok && err.contains("several PRs (#7, #8)"), "{err}");
    let (ok, _, err) = bin(&["approve", "9", "--remote", remote], &cwd);
    assert!(!ok && err.contains("PR #9 not found"), "{err}");
    let (ok, _, err) = bin(&["approve", "h.json"], &cwd);
    assert!(!ok && err.contains("want a PR number"), "{err}");
}

#[test]
fn cli_approve_escapes_refused_bidi_path_in_errors() {
    let (origin, _, _) = origin_with_pr(&[("tools/\u{202e}hs.txt", "x\n")]);
    let cwd = tempdir("approve-bidi");
    let (ok, out, err) = bin(
        &["approve", "7", "--remote", origin.to_str().unwrap()],
        &cwd,
    );
    assert!(!ok);
    assert_inert(&out);
    assert_inert(&err);
    assert!(
        err.contains("tools/\\u{202e}hs.txt: non-ASCII path"),
        "{err}"
    );
    assert!(!cwd.join("flynn-pr-7.json").exists());
}

// ---- Review 2, P4 follow-ups ----

#[test]
fn sign_keeps_sig_only_if_it_verifies_over_the_shown_bytes() {
    // TOCTOU: the bytes the card was drawn from are what must be signed. A
    // signature over anything else (a file swapped after the card) is not
    // kept, and a stale .sig is deleted.
    let k = TestKey::sk(31);
    let one = AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        k.pub_line("")
    ))
    .unwrap();
    let d = tempdir("keep");
    let out = d.join("m.json.sig");
    let shown = b"{\"the\": \"card Joshua read\"}\n";
    let swapped = b"{\"the\": \"file an agent swapped in\"}\n";
    std::fs::write(&out, "stale").unwrap();
    let bad = k.sign(swapped, NAMESPACE, 0x21, 1);
    let e =
        sign::keep_if_verified(shown, &bad, &out, |b, s| one.verify(b, s, NAMESPACE)).unwrap_err();
    assert!(e.contains("not kept"), "{e}");
    assert!(
        !out.exists(),
        "a signature that does not verify must not be left"
    );
    let good = k.sign(shown, NAMESPACE, 0x21, 2);
    let v = sign::keep_if_verified(shown, &good, &out, |b, s| one.verify(b, s, NAMESPACE)).unwrap();
    assert_eq!(v.counter, 2);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), good);
}

fn bin_env(args: &[&str], dir: &Path, env: &[(&str, String)]) -> (bool, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_flynn"))
        .args(args)
        .current_dir(dir)
        .envs(env.iter().map(|(k, v)| (k, v)))
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn cli_ignores_shadow_git_on_path_and_git_env() {
    let (d, base) = base_repo();
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@2 v2\ne/f@3 v3\n");
    let head = commit(&d, "append");
    // A `git` first on PATH that lies about every commit, and git env vars
    // that point elsewhere or inject config.
    let shadow = tempdir("shadow");
    write(
        &shadow,
        "git",
        "#!/bin/sh\necho 1111111111111111111111111111111111111111\nexit 0\n",
    );
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(shadow.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        shadow.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let env = [
        ("PATH", path),
        ("GIT_DIR", shadow.display().to_string()),
        (
            "GIT_CONFIG_PARAMETERS",
            "'diff.external'='/bin/false'".to_string(),
        ),
        ("GIT_CONFIG_COUNT", "1".to_string()),
        ("GIT_CONFIG_KEY_0", "core.hooksPath".to_string()),
        ("GIT_CONFIG_VALUE_0", shadow.display().to_string()),
    ];
    let (ok, out, err) = bin_env(&["manifest", "--base", &base, "--head", "HEAD"], &d, &env);
    assert!(ok, "{err}");
    let m = Manifest::parse(&out).unwrap();
    assert_eq!(
        (m.base.as_str(), m.head.as_str()),
        (base.as_str(), head.as_str())
    );
    assert_eq!(flynn::git::GIT, "/usr/bin/git");
}

#[test]
fn cli_sign_refuses_guard_manifest_and_card_is_not_for_approval() {
    let (d, base) = base_repo();
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@9 v9\n");
    commit(&d, "bump");
    let (ok, _, err) = bin(
        &[
            "manifest", "--base", &base, "--head", "HEAD", "--out", "m.json",
        ],
        &d,
    );
    assert!(ok, "{err}");
    write(&d, "k.pub", &TestKey::sk(5).pub_line(""));
    let (ok, _, err) = bin(&["sign", "m.json", "--key", "k.pub"], &d);
    assert!(
        !ok && err.contains("signed only by `flynn approve"),
        "{err}"
    );
    assert!(!d.join("m.json.sig").exists());
    let (ok, out, err) = bin(&["card", "m.json"], &d);
    assert!(ok, "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert!(
        lines.first().unwrap().starts_with("NOT FOR APPROVAL"),
        "{out}"
    );
    assert!(
        lines.last().unwrap().starts_with("NOT FOR APPROVAL"),
        "{out}"
    );
    assert!(out.contains("PR           none (inspection only: NOT FOR APPROVAL)"));
}

#[test]
fn cli_approve_refuses_key_with_a_test_remote() {
    let (origin, _, _) =
        origin_with_pr(&[("locks/actions.lock", "a/b@1 v1\nc/d@2 v2\ne/f@3 v3\n")]);
    let cwd = tempdir("approve-key");
    write(&cwd, "k.pub", &TestKey::sk(5).pub_line(""));
    let (ok, _, err) = bin(
        &[
            "approve",
            "7",
            "--remote",
            origin.to_str().unwrap(),
            "--key",
            "k.pub",
        ],
        &cwd,
    );
    assert!(
        !ok && err.contains("--key is refused with --remote"),
        "{err}"
    );
    assert!(
        !cwd.join("flynn-pr-7.json").exists(),
        "refused before any work"
    );
    // Card-only runs with --remote still work.
    let (ok, out, err) = bin(
        &["approve", "7", "--remote", origin.to_str().unwrap()],
        &cwd,
    );
    assert!(ok && out.contains("Not signed (no --key)"), "{err}");
}

#[test]
fn card_summary_repeats_the_decision_and_long_lines_count_as_not_shown() {
    let (d, base) = base_repo();
    write(&d, "tools/long.sh", &format!("echo {}\n", "a".repeat(300)));
    write(&d, "tools/short.sh", "echo ok\n");
    let head = commit(&d, "long");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let m = Manifest::new(c, T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    let out = card::render(&m, &g(&d), Some(12));
    assert!(
        out.lines().all(|l| l.chars().count() <= card::LINE_MAX),
        "{out}"
    );
    assert!(out.contains(" …[cut]"));
    let lines: Vec<&str> = out.trim_end().lines().collect();
    let n = lines.len();
    assert_eq!(lines[n - 1], card::VERDICT_OK);
    let summary = lines[..n - 1].join("\n");
    let tail = &summary[summary.rfind("SUMMARY").expect("summary block")..];
    for want in [
        "weakening    YES",
        "check        MATCHES this repository",
        "files        2 protected file(s)",
        "PR           #12",
        "not shown    1 file(s)",
    ] {
        assert!(tail.contains(want), "missing {want:?} in:\n{tail}");
    }
    assert!(out.contains("!!! 1 file(s) NOT SHOWN above"));
}

/// D-113: `flynn comment` packs a card too big for a GitHub comment (PR #6's
/// real card, 137,654 characters plain) and the packed body parses back to
/// the signed bytes.
#[test]
fn comment_packs_a_card_too_big_for_a_github_comment() {
    let card = include_str!("../../../locks/overrides/pr6-a769a07.card");
    let (m, s) = comment::parse(card).unwrap();
    let d = tempdir("packed");
    std::fs::write(d.join("m.json"), &m).unwrap();
    std::fs::write(d.join("m.json.sig"), &s).unwrap();
    let (ok, out, err) = bin(&["comment", "m.json", "m.json.sig"], &d);
    assert!(ok, "{err}");
    assert_eq!(
        out,
        comment::render_packed_with(comment::MANIFEST_FENCE, comment::SIG_FENCE, &m, &s)
    );
    assert!(comment::fits(&out) && !comment::fits(card));
    assert_eq!(comment::parse(&out).unwrap(), (m, s));
}

// D-127: a RINZLER run of main speaks
// for main's tip while nothing its verdict depends on changed since.

/// A main with a trusted base (`locks/tcb.lock`, if given) and a protected
/// list covering `crates/`; returns the repo and main's sha.
fn verdict_repo(lock: Option<&str>) -> (PathBuf, String) {
    let (d, _, _) = zoo_repo();
    write(
        &d,
        "locks/protected-paths.txt",
        ".github/\nlocks/\ntools/\ncrates/\n.cargo/\nCargo.toml\n",
    );
    write(&d, "crates/judge/src/lib.rs", "pub fn f() {}\n");
    write(&d, "crates/judge/tests/t.rs", "// t\n");
    write(&d, "tools/judge.sh", "echo j\n");
    if let Some(l) = lock {
        write(&d, "locks/tcb.lock", l);
    }
    let main = commit(&d, "verdict base");
    (d, main)
}

/// Commit `edits` on top of `from` (`None` deletes); returns the paths
/// `verdict_paths_changed(from, new)` reports.
fn verdict_changed(d: &Path, from: &str, edits: &[(&str, Option<&str>)]) -> Vec<String> {
    git(d, &["checkout", "-q", "--detach", from]);
    for (p, c) in edits {
        match c {
            Some(c) => write(d, p, c),
            None => std::fs::remove_file(d.join(p)).unwrap(),
        }
    }
    let to = commit(d, "later on main");
    flynn::zoo::verdict_paths_changed(&g(d), from, &to).unwrap()
}

const VERDICT_TCB: &str = "# synthetic\ncrates/judge/src/lib.rs\ntools/judge.sh\n";

#[test]
fn verdict_paths_are_the_trusted_base_the_zoo_and_the_build() {
    let (d, main) = verdict_repo(Some(VERDICT_TCB));
    let git = g(&d);
    assert_eq!(
        flynn::zoo::verdict_paths_changed(&git, &main, &main).unwrap(),
        Vec::<String>::new()
    );
    // Unrelated changes, protected or not: the run still speaks for main.
    assert_eq!(
        verdict_changed(
            &d,
            &main,
            &[
                ("docs/a.md", Some("a\n")),
                ("crates/judge/tests/t.rs", Some("// t2\n")),
                ("src/lib.rs", Some("pub fn g() {}\n")),
            ]
        ),
        Vec::<String>::new()
    );
    // A trusted-base file, edited or deleted.
    assert_eq!(
        verdict_changed(
            &d,
            &main,
            &[("crates/judge/src/lib.rs", Some("pub fn h() {}\n"))]
        ),
        ["crates/judge/src/lib.rs"]
    );
    assert_eq!(
        verdict_changed(&d, &main, &[("tools/judge.sh", None)]),
        ["tools/judge.sh"]
    );
    // The zoo (a new entry was never run), the tcb locks, the build.
    assert_eq!(
        verdict_changed(&d, &main, &[("zoo/entries/e3/patch.diff", Some("x\n"))]),
        ["zoo/entries/e3/patch.diff"]
    );
    assert_eq!(
        verdict_changed(
            &d,
            &main,
            &[("locks/tcb.lock", Some(&format!("{VERDICT_TCB}# note\n")))]
        ),
        ["locks/tcb.lock"]
    );
    assert_eq!(
        verdict_changed(&d, &main, &[("locks/tcb.roots", Some("a.yml  # why\n"))]),
        ["locks/tcb.roots"]
    );
    assert_eq!(
        verdict_changed(
            &d,
            &main,
            &[
                (".cargo/config.toml", Some("x\n")),
                ("Cargo.lock", Some("x\n")),
                ("rust-toolchain.toml", Some("x\n")),
                ("crates/judge/build.rs", Some("fn main() {}\n")),
                (".config/nextest.toml", Some("x\n")),
            ]
        ),
        [
            ".cargo/config.toml",
            ".config/nextest.toml",
            "Cargo.lock",
            "crates/judge/build.rs",
            "rust-toolchain.toml",
        ]
    );
    // A file the later lock adds to the trusted base counts (the union).
    assert_eq!(
        verdict_changed(
            &d,
            &main,
            &[
                (
                    "locks/tcb.lock",
                    Some("crates/judge/src/lib.rs\ncrates/judge/tests/t.rs\ntools/judge.sh\n")
                ),
                ("crates/judge/tests/t.rs", Some("// t3\n")),
            ]
        ),
        ["crates/judge/tests/t.rs", "locks/tcb.lock"]
    );
    // So does one the later lock drops (it is in the earlier one).
    assert_eq!(
        verdict_changed(
            &d,
            &main,
            &[
                ("locks/tcb.lock", Some("crates/judge/src/lib.rs\n")),
                ("tools/judge.sh", Some("echo k\n")),
            ]
        ),
        ["locks/tcb.lock", "tools/judge.sh"]
    );
}

#[test]
fn verdict_paths_fail_closed_without_a_readable_trusted_base() {
    let edits = [
        ("crates/judge/tests/t.rs", Some("// t2\n")),
        ("docs/a.md", Some("a\n")),
        ("zoo/README.md", Some("zoo 2\n")),
    ];
    // Missing, empty and malformed locks: every protected path counts (and
    // the zoo); an unprotected one still does not.
    for lock in [None, Some("# only a comment\n"), Some("a/../b\n")] {
        let (d, main) = verdict_repo(lock);
        assert_eq!(
            verdict_changed(&d, &main, &edits),
            ["crates/judge/tests/t.rs", "zoo/README.md"],
            "{lock:?}"
        );
    }
    // A good lock earlier, a broken one later: the same fallback.
    let (d, main) = verdict_repo(Some(VERDICT_TCB));
    let mut broken = edits.to_vec();
    broken.push(("locks/tcb.lock", Some("/abs\n")));
    assert_eq!(
        verdict_changed(&d, &main, &broken),
        ["crates/judge/tests/t.rs", "locks/tcb.lock", "zoo/README.md"]
    );
    // No protected list either: every changed path counts.
    let (d, main) = verdict_repo(None);
    let mut all = edits.to_vec();
    all.push(("locks/protected-paths.txt", None));
    assert_eq!(
        verdict_changed(&d, &main, &all),
        [
            "crates/judge/tests/t.rs",
            "docs/a.md",
            "locks/protected-paths.txt",
            "zoo/README.md"
        ]
    );
    let (d, main) = verdict_repo(None);
    let mut empty = edits.to_vec();
    empty.push(("locks/protected-paths.txt", Some("# none\n")));
    assert_eq!(verdict_changed(&d, &main, &empty).len(), 4);
    // An unknown commit is an error, never "nothing changed".
    assert!(flynn::zoo::verdict_paths_changed(&g(&d), &"0".repeat(40), &main).is_err());
}
