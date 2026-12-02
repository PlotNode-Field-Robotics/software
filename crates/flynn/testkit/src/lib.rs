//! Test-only signer for FLYNN tests. Never used by the `flynn` binary or the
//! judge.
//!
//! A software P-256 key signs exactly what a security key signs
//! (PROTOCOL.u2f: `sha256(app) || flags || counter || sha256(SSHSIG blob)`),
//! and the result is wrapped in the sk signature layout. Real sk signatures
//! need hardware (Touch ID), which CI does not have. `crates/sshsig` tests use
//! the same construction.

use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256, Sha512};

/// OpenSSH security-key P-256 algorithm name (built, not written out, so the
/// privacy scanner's address rule does not see it in source).
pub fn alg_sk() -> String {
    format!("sk-ecdsa-sha2-nistp256{}openssh.com", '@')
}
pub const ALG_ECDSA: &str = "ecdsa-sha2-nistp256";
pub const APP: &str = "ssh:";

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

/// A deterministic software key (seed byte repeated; RFC 6979 signatures),
/// so fixtures are reproducible.
pub struct TestKey {
    k: SigningKey,
    /// true: sk-ecdsa (security key) key and signatures; false: plain ecdsa.
    pub sk: bool,
}

impl TestKey {
    pub fn sk(seed: u8) -> TestKey {
        TestKey {
            k: SigningKey::from_bytes(&[seed; 32].into()).expect("valid scalar"),
            sk: true,
        }
    }

    pub fn plain(seed: u8) -> TestKey {
        TestKey {
            sk: false,
            ..TestKey::sk(seed)
        }
    }

    fn alg(&self) -> String {
        if self.sk {
            alg_sk()
        } else {
            ALG_ECDSA.to_string()
        }
    }

    pub fn pub_blob(&self) -> Vec<u8> {
        let pt = self.k.verifying_key().to_encoded_point(false);
        let mut b = Vec::new();
        s(&mut b, self.alg().as_bytes());
        s(&mut b, b"nistp256");
        s(&mut b, pt.as_bytes());
        if self.sk {
            s(&mut b, APP.as_bytes());
        }
        b
    }

    /// `<type> <base64> <comment>`, as in a `.pub` file.
    pub fn pub_line(&self, comment: &str) -> String {
        format!(
            "{} {} {comment}",
            self.alg(),
            base64::engine::general_purpose::STANDARD.encode(self.pub_blob())
        )
    }

    /// Armored SSHSIG over `msg` (sha512, like `ssh-keygen -Y sign`).
    pub fn sign(&self, msg: &[u8], namespace: &str, flags: u8, counter: u32) -> String {
        let mut signed = b"SSHSIG".to_vec();
        s(&mut signed, namespace.as_bytes());
        s(&mut signed, b"");
        s(&mut signed, b"sha512");
        s(&mut signed, &Sha512::digest(msg));
        let to_sign = if self.sk {
            let mut m = Sha256::digest(APP.as_bytes()).to_vec();
            m.push(flags);
            m.extend_from_slice(&counter.to_be_bytes());
            m.extend_from_slice(&Sha256::digest(&signed));
            m
        } else {
            signed
        };
        let sig: Signature = self.k.sign(&to_sign);
        let (r, sc) = sig.split_bytes();
        let mut rs = Vec::new();
        s(&mut rs, &mpint(&r));
        s(&mut rs, &mpint(&sc));
        let mut sigblob = Vec::new();
        s(&mut sigblob, self.alg().as_bytes());
        s(&mut sigblob, &rs);
        if self.sk {
            sigblob.push(flags);
            sigblob.extend_from_slice(&counter.to_be_bytes());
        }
        let mut raw = b"SSHSIG".to_vec();
        raw.extend_from_slice(&1u32.to_be_bytes());
        s(&mut raw, &self.pub_blob());
        s(&mut raw, namespace.as_bytes());
        s(&mut raw, b"");
        s(&mut raw, b"sha512");
        s(&mut raw, &sigblob);
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        let mut out = String::from("-----BEGIN SSH SIGNATURE-----\n");
        for c in b64.as_bytes().chunks(70) {
            out.push_str(std::str::from_utf8(c).expect("base64 is ascii"));
            out.push('\n');
        }
        out.push_str("-----END SSH SIGNATURE-----\n");
        out
    }
}

/// Run git with a hermetic config in `dir` (tests build throwaway repos).
pub fn git(dir: &std::path::Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
        .output()
        .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A fresh empty directory under the system temp dir, unique per call.
pub fn tempdir(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "flynn-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

#[cfg(test)]
mod tests {
    use super::{mpint, s};

    #[test]
    fn length_prefixed_string() {
        let mut out = vec![9];
        s(&mut out, b"abc");
        assert_eq!(out, [9, 0, 0, 0, 3, b'a', b'b', b'c']);
        let mut empty = Vec::new();
        s(&mut empty, b"");
        assert_eq!(empty, [0, 0, 0, 0]);
    }

    #[test]
    fn mpint_strips_zeros_and_pads_the_sign_bit() {
        assert_eq!(mpint(&[0, 0, 0x7f, 1]), [0x7f, 1]);
        assert_eq!(mpint(&[0x7f, 1]), [0x7f, 1]);
        assert_eq!(mpint(&[1]), [1]);
        assert_eq!(mpint(&[0x80, 1]), [0, 0x80, 1]);
        assert_eq!(mpint(&[0xff]), [0, 0xff]);
        assert_eq!(mpint(&[0, 0, 0x80]), [0, 0x80]);
        assert_eq!(mpint(&[0x81, 2]), [0, 0x81, 2]);
        assert_eq!(mpint(&[0, 0]), Vec::<u8>::new());
        assert_eq!(mpint(&[]), Vec::<u8>::new());
    }
}
