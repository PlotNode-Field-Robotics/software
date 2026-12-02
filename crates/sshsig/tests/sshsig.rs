//! Fixtures are synthetic: a software P-256 key signs, and the result is
//! wrapped per PROTOCOL.sshsig / PROTOCOL.u2f (sk signature = ecdsa(r,s) +
//! flags + counter over sha256(app)||flags||counter||sha256(data)).
//! Real sk signatures need hardware and cannot be produced in CI.

use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256, Sha512};
use sshsig::{Error, PublicKey, SshSig};

fn s(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn mpint(b: &[u8]) -> Vec<u8> {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    let mut v = b[i..].to_vec();
    if v.first().is_some_and(|&x| x & 0x80 != 0) {
        v.insert(0, 0);
    }
    v
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32].into()).unwrap()
}

fn pub_blob(k: &SigningKey, sk: bool) -> Vec<u8> {
    let pt = k.verifying_key().to_encoded_point(false);
    let mut b = Vec::new();
    s(
        &mut b,
        if sk {
            sshsig::ALG_SK
        } else {
            sshsig::ALG_ECDSA
        }
        .as_bytes(),
    );
    s(&mut b, b"nistp256");
    s(&mut b, pt.as_bytes());
    if sk {
        s(&mut b, b"ssh:");
    }
    b
}

fn openssh_line(blob: &[u8], sk: bool) -> String {
    let ty = if sk {
        sshsig::ALG_SK
    } else {
        sshsig::ALG_ECDSA
    };
    format!(
        "{ty} {} test",
        base64::engine::general_purpose::STANDARD.encode(blob)
    )
}

struct Opts {
    sk: bool,
    flags: u8,
    counter: u32,
    hash: &'static str,
    ns: &'static str,
}

fn make(k: &SigningKey, msg: &[u8], o: &Opts) -> String {
    let digest = if o.hash == "sha256" {
        Sha256::digest(msg).to_vec()
    } else {
        Sha512::digest(msg).to_vec()
    };
    let mut signed = b"SSHSIG".to_vec();
    s(&mut signed, o.ns.as_bytes());
    s(&mut signed, b"");
    s(&mut signed, o.hash.as_bytes());
    s(&mut signed, &digest);
    let to_sign = if o.sk {
        let mut m = Sha256::digest(b"ssh:").to_vec();
        m.push(o.flags);
        m.extend_from_slice(&o.counter.to_be_bytes());
        m.extend_from_slice(&Sha256::digest(&signed));
        m
    } else {
        signed
    };
    let sig: Signature = k.sign(&to_sign);
    let (r, sc) = sig.split_bytes();
    let mut rs = Vec::new();
    s(&mut rs, &mpint(&r));
    s(&mut rs, &mpint(&sc));
    let mut data = Vec::new();
    s(&mut data, &rs);
    if o.sk {
        data.push(o.flags);
        data.extend_from_slice(&o.counter.to_be_bytes());
    }
    // sk layout is: string type, string(r,s), flags, counter (no extra nesting)
    let mut sigblob = Vec::new();
    s(
        &mut sigblob,
        if o.sk {
            sshsig::ALG_SK
        } else {
            sshsig::ALG_ECDSA
        }
        .as_bytes(),
    );
    sigblob.extend_from_slice(&data);
    let mut raw = b"SSHSIG".to_vec();
    raw.extend_from_slice(&1u32.to_be_bytes());
    s(&mut raw, &pub_blob(k, o.sk));
    s(&mut raw, o.ns.as_bytes());
    s(&mut raw, b"");
    s(&mut raw, o.hash.as_bytes());
    s(&mut raw, &sigblob);
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
    let mut out = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for c in b64.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(c).unwrap());
        out.push('\n');
    }
    out.push_str("-----END SSH SIGNATURE-----\n");
    out
}

const MSG: &[u8] = b"grid-e5 test message\n";

fn sk_opts(flags: u8) -> Opts {
    Opts {
        sk: true,
        flags,
        counter: 7,
        hash: "sha256",
        ns: "grid-e5",
    }
}

fn pk(k: &SigningKey, sk: bool) -> PublicKey {
    PublicKey::from_openssh(&openssh_line(&pub_blob(k, sk), sk)).unwrap()
}

#[test]
fn plain_ecdsa_verifies_and_has_no_flags() {
    let k = key(1);
    let o = Opts {
        sk: false,
        flags: 0,
        counter: 0,
        hash: "sha256",
        ns: "grid-e5",
    };
    let sig = SshSig::from_armored(&make(&k, MSG, &o)).unwrap();
    assert_eq!(sig.flags, None);
    assert_eq!(sig.user_verified(), None);
    sig.verify(&pk(&k, false), MSG).unwrap();
    assert_eq!(
        sig.verify_with_policy(&pk(&k, false), MSG, true, false),
        Err(Error::UvRequired)
    );
}

#[test]
fn sk_flags_and_counter_are_reported() {
    let k = key(2);
    let sig = SshSig::from_armored(&make(&k, MSG, &sk_opts(0x05))).unwrap();
    assert_eq!(sig.flags, Some(0x05));
    assert_eq!(sig.counter, Some(7));
    assert_eq!(sig.user_present(), Some(true));
    assert_eq!(sig.user_verified(), Some(true));
    assert_eq!(sig.namespace, "grid-e5");
    sig.verify_with_policy(&pk(&k, true), MSG, true, true)
        .unwrap();
}

#[test]
fn sk_up_only_fails_require_uv() {
    let k = key(3);
    let sig = SshSig::from_armored(&make(&k, MSG, &sk_opts(0x01))).unwrap();
    assert_eq!(sig.user_verified(), Some(false));
    sig.verify_with_policy(&pk(&k, true), MSG, false, true)
        .unwrap();
    assert_eq!(
        sig.verify_with_policy(&pk(&k, true), MSG, true, false),
        Err(Error::UvRequired)
    );
}

#[test]
fn sk_sha512_verifies() {
    let k = key(4);
    let o = Opts {
        hash: "sha512",
        ..sk_opts(0x05)
    };
    SshSig::from_armored(&make(&k, MSG, &o))
        .unwrap()
        .verify(&pk(&k, true), MSG)
        .unwrap();
}

#[test]
fn tampered_message_fails() {
    let k = key(5);
    let sig = SshSig::from_armored(&make(&k, MSG, &sk_opts(0x05))).unwrap();
    assert_eq!(
        sig.verify(&pk(&k, true), b"other"),
        Err(Error::BadSignature)
    );
}

#[test]
fn flipping_flags_after_signing_fails() {
    // Flags are covered by the signature: a downgraded/upgraded flag must not verify.
    let k = key(6);
    let mut sig = SshSig::from_armored(&make(&k, MSG, &sk_opts(0x01))).unwrap();
    sig.flags = Some(0x05);
    assert_eq!(sig.verify(&pk(&k, true), MSG), Err(Error::BadSignature));
}

#[test]
fn counter_is_covered_by_signature() {
    let k = key(7);
    let mut sig = SshSig::from_armored(&make(&k, MSG, &sk_opts(0x05))).unwrap();
    sig.counter = Some(8);
    assert_eq!(sig.verify(&pk(&k, true), MSG), Err(Error::BadSignature));
}

#[test]
fn wrong_key_is_mismatch() {
    let sig = SshSig::from_armored(&make(&key(8), MSG, &sk_opts(0x05))).unwrap();
    assert_eq!(sig.verify(&pk(&key(9), true), MSG), Err(Error::KeyMismatch));
}

#[test]
fn malformed_inputs_are_rejected() {
    assert!(matches!(
        SshSig::from_armored("hello"),
        Err(Error::Armor(_))
    ));
    assert!(matches!(
        SshSig::from_armored("-----BEGIN SSH SIGNATURE-----\nAAAA\n"),
        Err(Error::Armor(_))
    ));
    assert!(matches!(
        SshSig::from_armored("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"),
        Err(Error::Format(_))
    ));
    let good = make(&key(10), MSG, &sk_opts(0x05));
    let truncated: String =
        good.lines().take(2).collect::<Vec<_>>().join("\n") + "\n-----END SSH SIGNATURE-----\n";
    assert!(SshSig::from_armored(&truncated).is_err());
}

#[test]
fn unsupported_key_type_is_rejected() {
    assert!(matches!(
        PublicKey::from_openssh("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA test"),
        Err(Error::Unsupported(_)) | Err(Error::Format(_))
    ));
}

#[test]
fn cli_inspect_and_verify() {
    let k = key(11);
    let dir = std::env::temp_dir().join(format!("sshsig-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (sigf, pubf, msgf) = (dir.join("m.sig"), dir.join("k.pub"), dir.join("m"));
    std::fs::write(&sigf, make(&k, MSG, &sk_opts(0x01))).unwrap();
    std::fs::write(&pubf, openssh_line(&pub_blob(&k, true), true)).unwrap();
    std::fs::write(&msgf, MSG).unwrap();
    let bin = env!("CARGO_BIN_EXE_sshsig");
    let out = std::process::Command::new(bin)
        .arg("inspect")
        .arg(&sigf)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(text.contains("flags:       0x01"), "{text}");
    assert!(text.contains("UV (0x04):   false"), "{text}");
    let run = |extra: &[&str]| {
        std::process::Command::new(bin)
            .args(["verify", "--pubkey"])
            .arg(&pubf)
            .arg("--msg")
            .arg(&msgf)
            .arg(&sigf)
            .args(extra)
            .output()
            .unwrap()
    };
    assert!(run(&[]).status.success());
    let strict = run(&["--require-uv"]);
    assert!(!strict.status.success());
    assert!(String::from_utf8_lossy(&strict.stderr).contains("UV"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Regression (R7): real signature from `ssh-keygen -Y sign` through the Apple
/// Secure Enclave provider (macOS 26.5.2, throwaway key, experiment E5).
/// Synthetic fixtures had wrongly nested flags/counter inside an extra string.
#[test]
fn real_secure_enclave_signature_e5() {
    let sig = SshSig::from_armored(include_str!("fixtures/e5.sig")).unwrap();
    let key = PublicKey::from_openssh(include_str!("fixtures/e5.pub")).unwrap();
    let msg = include_bytes!("fixtures/e5.msg");
    assert_eq!(msg.as_slice(), b"grid-e5 fixed test message\n");
    assert_eq!(sig.hash_alg, "sha512");
    assert_eq!(sig.namespace, "grid-e5");
    assert_eq!(sig.flags, Some(0x21));
    assert_eq!(sig.user_present(), Some(true));
    assert_eq!(sig.user_verified(), Some(false));
    assert_eq!(sig.counter, Some(1));
    sig.verify(&key, msg).unwrap();
    assert_eq!(
        sig.verify_with_policy(&key, msg, true, false),
        Err(Error::UvRequired)
    );
}
