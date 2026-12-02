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

// ---- mutation-debt tests ----

fn e5() -> (SshSig, PublicKey, &'static [u8]) {
    (
        SshSig::from_armored(include_str!("fixtures/e5.sig")).unwrap(),
        PublicKey::from_openssh(include_str!("fixtures/e5.pub")).unwrap(),
        include_bytes!("fixtures/e5.msg"),
    )
}

#[test]
fn fingerprint_of_real_key_is_exact() {
    // Independently computed: base64(sha256(blob)) without padding.
    let (_, key, _) = e5();
    assert_eq!(
        key.fingerprint(),
        "SHA256:RtftLvuABBYLu1puvKIPK7VdR8N8f9BBBv+XxLk+Qk8"
    );
}

#[test]
fn user_present_reads_only_the_up_bit() {
    let (mut sig, _, _) = e5();
    for (flags, up, uv) in [
        (0x00, false, false),
        (0x01, true, false),
        (0x04, false, true),
        (0x05, true, true),
        (0x20, false, false),
    ] {
        sig.flags = Some(flags);
        assert_eq!(sig.user_present(), Some(up), "flags {flags:#x}");
        assert_eq!(sig.user_verified(), Some(uv), "flags {flags:#x}");
    }
    sig.flags = None;
    assert_eq!(sig.user_present(), None);
}

/// Build a raw SSHSIG blob (plain ecdsa) with optional trailing junk at each nesting level.
fn raw_plain(
    k: &SigningKey,
    pub_extra: &[u8],
    rs_extra: &[u8],
    sig_extra: &[u8],
    outer_extra: &[u8],
) -> Vec<u8> {
    let mut pubb = pub_blob(k, false);
    pubb.extend_from_slice(pub_extra);
    let mut rs = Vec::new();
    s(&mut rs, &mpint(&[1u8; 32]));
    s(&mut rs, &mpint(&[2u8; 32]));
    rs.extend_from_slice(rs_extra);
    let mut sigblob = Vec::new();
    s(&mut sigblob, sshsig::ALG_ECDSA.as_bytes());
    s(&mut sigblob, &rs);
    sigblob.extend_from_slice(sig_extra);
    let mut raw = b"SSHSIG".to_vec();
    raw.extend_from_slice(&1u32.to_be_bytes());
    s(&mut raw, &pubb);
    s(&mut raw, b"ns");
    s(&mut raw, b"");
    s(&mut raw, b"sha256");
    s(&mut raw, &sigblob);
    raw.extend_from_slice(outer_extra);
    raw
}

#[test]
fn trailing_bytes_are_rejected_at_every_level() {
    let k = key(12);
    // Baseline parses.
    assert!(SshSig::from_blob(&raw_plain(&k, &[], &[], &[], &[])).is_ok());
    assert_eq!(
        SshSig::from_blob(&raw_plain(&k, &[0], &[], &[], &[])).unwrap_err(),
        Error::Format("trailing bytes in public key")
    );
    assert_eq!(
        SshSig::from_blob(&raw_plain(&k, &[], &[0], &[], &[])).unwrap_err(),
        Error::Format("trailing bytes in ecdsa signature")
    );
    assert_eq!(
        SshSig::from_blob(&raw_plain(&k, &[], &[], &[0], &[])).unwrap_err(),
        Error::Format("trailing bytes in signature blob")
    );
    assert_eq!(
        SshSig::from_blob(&raw_plain(&k, &[], &[], &[], &[0])).unwrap_err(),
        Error::Format("trailing bytes after signature")
    );
    // Public key blob alone, plain and sk.
    let mut pb = pub_blob(&k, true);
    assert!(PublicKey::from_blob(&pb).is_ok());
    pb.push(0);
    assert_eq!(
        PublicKey::from_blob(&pb).unwrap_err(),
        Error::Format("trailing bytes in public key")
    );
}

#[test]
fn short_r_with_leading_zero_byte_still_verifies() {
    // Find a message whose deterministic signature has r[0] == 0 (about 1 in
    // 256), so the stripped r is 31 bytes and must be left-padded to 32.
    let k = key(13);
    let o = Opts {
        sk: false,
        flags: 0,
        counter: 0,
        hash: "sha256",
        ns: "grid-e5",
    };
    let mut found = false;
    for i in 0u32..20_000 {
        let msg = format!("short-r-{i}").into_bytes();
        let sig = SshSig::from_armored(&make(&k, &msg, &o)).unwrap();
        if sig.r.len() < 32 || sig.s.len() < 32 {
            assert_eq!(sig.verify(&pk(&k, false), &msg), Ok(()), "msg {i}");
            found = true;
            break;
        }
    }
    assert!(found, "no short r/s found in 20000 tries");
}

#[test]
fn oversized_scalar_is_bad_signature_not_panic() {
    let k = key(14);
    let o = Opts {
        sk: false,
        flags: 0,
        counter: 0,
        hash: "sha256",
        ns: "grid-e5",
    };
    let mut sig = SshSig::from_armored(&make(&k, MSG, &o)).unwrap();
    sig.r = vec![1u8; 33];
    assert_eq!(sig.verify(&pk(&k, false), MSG), Err(Error::BadSignature));
    let mut sig = SshSig::from_armored(&make(&k, MSG, &o)).unwrap();
    sig.s = vec![1u8; 33];
    assert_eq!(sig.verify(&pk(&k, false), MSG), Err(Error::BadSignature));
}

struct Cli {
    dir: std::path::PathBuf,
}

impl Cli {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sshsig-mut-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Cli { dir }
    }
    fn run(&self, args: &[&std::ffi::OsStr]) -> std::process::Output {
        std::process::Command::new(env!("CARGO_BIN_EXE_sshsig"))
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for Cli {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn err(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn cli_require_up_and_argument_parsing() {
    use std::ffi::OsStr;
    let c = Cli::new("args");
    let k = key(15);
    let (up_sig, uv_only_sig, pubf, msgf, other) = (
        c.dir.join("up.sig"),
        c.dir.join("uv.sig"),
        c.dir.join("k.pub"),
        c.dir.join("m"),
        c.dir.join("extra"),
    );
    std::fs::write(&up_sig, make(&k, MSG, &sk_opts(0x01))).unwrap();
    std::fs::write(&uv_only_sig, make(&k, MSG, &sk_opts(0x04))).unwrap();
    std::fs::write(&pubf, openssh_line(&pub_blob(&k, true), true)).unwrap();
    std::fs::write(&msgf, MSG).unwrap();
    std::fs::write(&other, b"x").unwrap();
    let o = |p: &std::path::Path| p.as_os_str().to_owned();
    let (up_s, uv_s, pub_s, msg_s, extra_s) =
        (o(&up_sig), o(&uv_only_sig), o(&pubf), o(&msgf), o(&other));
    let flag = |f: &'static str| OsStr::new(f).to_owned();

    // --require-up accepted and satisfied.
    let ok = c.run(&[
        OsStr::new("verify"),
        &flag("--pubkey"),
        &pub_s,
        &flag("--msg"),
        &msg_s,
        &up_s,
        &flag("--require-up"),
    ]);
    assert!(ok.status.success(), "{}", err(&ok));
    assert_eq!(String::from_utf8_lossy(&ok.stdout), "OK\n");

    // --require-up enforced when UP is clear.
    let bad = c.run(&[
        OsStr::new("verify"),
        &flag("--pubkey"),
        &pub_s,
        &flag("--msg"),
        &msg_s,
        &uv_s,
        &flag("--require-up"),
    ]);
    assert!(!bad.status.success());
    assert!(err(&bad).contains("UP"), "{}", err(&bad));
    // ...and not enforced without the flag.
    let ok2 = c.run(&[
        OsStr::new("verify"),
        &flag("--pubkey"),
        &pub_s,
        &flag("--msg"),
        &msg_s,
        &uv_s,
    ]);
    assert!(ok2.status.success(), "{}", err(&ok2));

    // Unknown flag before the signature path: usage error, not silently taken as the path.
    let unk = c.run(&[
        OsStr::new("verify"),
        &flag("--bogus"),
        &flag("--pubkey"),
        &pub_s,
        &flag("--msg"),
        &msg_s,
        &up_s,
    ]);
    assert!(!unk.status.success());
    assert!(err(&unk).starts_with("usage:"), "{}", err(&unk));
    // Unknown flag after the signature path.
    let unk2 = c.run(&[
        OsStr::new("verify"),
        &flag("--pubkey"),
        &pub_s,
        &flag("--msg"),
        &msg_s,
        &up_s,
        &flag("--bogus"),
    ]);
    assert!(!unk2.status.success());
    assert!(err(&unk2).starts_with("usage:"), "{}", err(&unk2));
    // A second positional argument is a usage error (first one must not be overwritten).
    let two = c.run(&[
        OsStr::new("verify"),
        &flag("--pubkey"),
        &pub_s,
        &flag("--msg"),
        &msg_s,
        &extra_s,
        &up_s,
    ]);
    assert!(!two.status.success());
    assert!(err(&two).starts_with("usage:"), "{}", err(&two));

    // inspect requires exactly one path.
    let none = c.run(&[OsStr::new("inspect")]);
    assert!(!none.status.success());
    assert!(err(&none).starts_with("usage:"), "{}", err(&none));
    let many = c.run(&[OsStr::new("inspect"), &up_s, &uv_s]);
    assert!(!many.status.success());
    assert!(err(&many).starts_with("usage:"), "{}", err(&many));
    let one = c.run(&[OsStr::new("inspect"), &up_s]);
    assert!(one.status.success());
}
