//! The testkit signs what fixtures rely on; check it against the real
//! verifier (`sshsig`) and pin its helpers.

use flynn_testkit::{ALG_ECDSA, APP, TestKey, alg_sk, git, tempdir};
use sshsig::{PublicKey, SshSig};

const NS: &str = "grid-guard";

fn sk_name() -> String {
    format!("sk-ecdsa-sha2-nistp256{}openssh.com", '@')
}

#[test]
fn algorithm_names() {
    assert_eq!(alg_sk(), sk_name());
    assert_eq!(ALG_ECDSA, "ecdsa-sha2-nistp256");
    assert_eq!(APP, "ssh:");
}

#[test]
fn sk_key_public_forms_agree() {
    let k = TestKey::sk(3);
    assert!(k.sk);
    let line = k.pub_line("note");
    assert!(line.starts_with(&format!("{} ", sk_name())), "{line}");
    assert!(line.ends_with(" note"));
    let from_line = PublicKey::from_openssh(&line).unwrap();
    let from_blob = PublicKey::from_blob(&k.pub_blob()).unwrap();
    assert_eq!(from_line, from_blob);
    assert_eq!(from_blob.alg, sk_name());
    assert_eq!(from_blob.application.as_deref(), Some("ssh:"));
    assert_eq!(from_blob.point.len(), 65);
    assert_eq!(from_blob.point[0], 4);
    assert_eq!(from_blob.blob, k.pub_blob());
}

#[test]
fn plain_key_is_not_sk() {
    let k = TestKey::plain(3);
    assert!(!k.sk);
    let line = k.pub_line("");
    assert!(line.starts_with("ecdsa-sha2-nistp256 "), "{line}");
    let pk = PublicKey::from_blob(&k.pub_blob()).unwrap();
    assert_eq!(pk.alg, "ecdsa-sha2-nistp256");
    assert_eq!(pk.application, None);
    // same seed, same point: only the wrapping differs
    assert_eq!(
        pk.point,
        PublicKey::from_blob(&TestKey::sk(3).pub_blob())
            .unwrap()
            .point
    );
    assert_ne!(pk.blob, TestKey::sk(3).pub_blob());
    // plain signatures carry no sk flags and verify without the sk wrapper
    let sig = SshSig::from_armored(&k.sign(b"msg", NS, 0x21, 9)).unwrap();
    assert_eq!(sig.user_present(), None);
    assert_eq!(sig.user_verified(), None);
    sig.verify(&pk, b"msg").unwrap();
    assert!(sig.verify(&pk, b"other").is_err());
}

#[test]
fn different_seeds_are_different_keys() {
    assert_ne!(TestKey::sk(1).pub_blob(), TestKey::sk(2).pub_blob());
    let (first, again) = (TestKey::sk(1).pub_blob(), TestKey::sk(1).pub_blob());
    assert_eq!(first, again);
}

#[test]
fn sk_signature_verifies_and_carries_flags() {
    let k = TestKey::sk(5);
    let pk = PublicKey::from_blob(&k.pub_blob()).unwrap();
    let armored = k.sign(b"hello", NS, 0x05, 77);
    assert!(armored.starts_with("-----BEGIN SSH SIGNATURE-----\n"));
    assert!(armored.ends_with("-----END SSH SIGNATURE-----\n"));
    for l in armored.lines().filter(|l| !l.starts_with("-----")) {
        assert!(l.len() <= 70);
    }
    let sig = SshSig::from_armored(&armored).unwrap();
    assert_eq!(sig.namespace, NS);
    assert_eq!(sig.public_key, pk);
    assert_eq!(sig.flags, Some(0x05));
    assert_eq!(sig.counter, Some(77));
    assert_eq!(sig.user_present(), Some(true));
    assert_eq!(sig.user_verified(), Some(true));
    sig.verify(&pk, b"hello").unwrap();
    assert!(sig.verify(&pk, b"hellp").is_err());
    // flags are inside the signed bytes: a different flags byte is a different signature
    let up_only = SshSig::from_armored(&k.sign(b"hello", NS, 0x01, 77)).unwrap();
    assert_eq!(up_only.user_verified(), Some(false));
    up_only.verify(&pk, b"hello").unwrap();
    // the namespace is recorded in the signature
    let other = SshSig::from_armored(&k.sign(b"hello", "grid-e5", 0x05, 77)).unwrap();
    assert_eq!(other.namespace, "grid-e5");
    // deterministic (RFC 6979)
    assert_eq!(armored, k.sign(b"hello", NS, 0x05, 77));
    assert_ne!(armored, k.sign(b"hello", NS, 0x05, 78));
}

#[test]
fn git_helper_returns_trimmed_stdout() {
    let d = tempdir("tk-git");
    assert_eq!(git(&d, &["init", "-q"]), "");
    assert_eq!(git(&d, &["rev-parse", "--is-inside-work-tree"]), "true");
    std::fs::write(d.join("f"), "x").unwrap();
    git(&d, &["add", "f"]);
    git(&d, &["commit", "-q", "-m", "m"]);
    let head = git(&d, &["rev-parse", "HEAD"]);
    assert_eq!(head.len(), 40);
    assert!(head.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(git(&d, &["log", "-1", "--format=%s"]), "m");
    // fixed identity and date, so fixtures are reproducible
    assert_eq!(
        git(&d, &["log", "-1", "--format=%an <%ae> %aI"]),
        "Test <test@example.com> 2026-01-01T00:00:00+00:00"
    );
}

#[test]
fn tempdir_is_fresh_unique_and_tagged() {
    let a = tempdir("tag-a");
    let b = tempdir("tag-a");
    assert_ne!(a, b);
    for p in [&a, &b] {
        assert!(p.is_dir());
        assert!(p.starts_with(std::env::temp_dir()));
        assert!(
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .contains("flynn-tag-a-")
        );
        assert_eq!(std::fs::read_dir(p).unwrap().count(), 0);
    }
}
