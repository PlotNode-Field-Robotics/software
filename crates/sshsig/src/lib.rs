//! Minimal SSHSIG (PROTOCOL.sshsig) parser and verifier for P-256 keys.
//!
//! Supports `ecdsa-sha2-nistp256` and `sk-ecdsa-sha2-nistp256@openssh.com`
//! public keys and signatures, and reports the security-key flags
//! (UP = 0x01, UV = 0x04) and counter carried by sk signatures.
//!
//! Hand-rolled wire parsing is deliberate: the format is tiny, and the
//! `ssh-key` crate does not expose sk flags/counter for verification.
//! Crypto comes from the RustCrypto `p256` and `sha2` crates.

use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};
use std::fmt;

pub const ALG_ECDSA: &str = "ecdsa-sha2-nistp256";
pub const ALG_SK: &str = "sk-ecdsa-sha2-nistp256@openssh.com";
pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Armor(&'static str),
    Format(&'static str),
    Unsupported(String),
    KeyMismatch,
    BadSignature,
    UvRequired,
    UpRequired,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Armor(s) => write!(f, "armor error: {s}"),
            Error::Format(s) => write!(f, "format error: {s}"),
            Error::Unsupported(s) => write!(f, "unsupported: {s}"),
            Error::KeyMismatch => write!(f, "public key does not match the key in the signature"),
            Error::BadSignature => write!(f, "signature verification failed"),
            Error::UvRequired => write!(f, "UV (user verified) flag not set"),
            Error::UpRequired => write!(f, "UP (user present) flag not set"),
        }
    }
}

impl std::error::Error for Error {}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Format("truncated"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.bytes(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn string(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        self.bytes(n)
    }
    fn text(&mut self) -> Result<&'a str, Error> {
        std::str::from_utf8(self.string()?).map_err(|_| Error::Format("non-utf8 string"))
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A parsed P-256 public key (plain ecdsa or sk-ecdsa).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub alg: String,
    /// SEC1 uncompressed point (65 bytes).
    pub point: Vec<u8>,
    /// sk application string (e.g. `ssh:`); `None` for plain ecdsa.
    pub application: Option<String>,
    /// The raw SSH wire-format public key blob.
    pub blob: Vec<u8>,
}

impl PublicKey {
    /// Parse an SSH wire-format public key blob.
    pub fn from_blob(blob: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(blob);
        let alg = r.text()?.to_string();
        let sk = match alg.as_str() {
            ALG_ECDSA => false,
            ALG_SK => true,
            other => return Err(Error::Unsupported(format!("key type {other}"))),
        };
        if r.text()? != "nistp256" {
            return Err(Error::Unsupported("curve".into()));
        }
        let point = r.string()?.to_vec();
        VerifyingKey::from_sec1_bytes(&point).map_err(|_| Error::Format("invalid P-256 point"))?;
        let application = if sk {
            Some(r.text()?.to_string())
        } else {
            None
        };
        if !r.is_empty() {
            return Err(Error::Format("trailing bytes in public key"));
        }
        Ok(PublicKey {
            alg,
            point,
            application,
            blob: blob.to_vec(),
        })
    }

    /// Parse an OpenSSH public key line: `<type> <base64> [comment]`.
    pub fn from_openssh(line: &str) -> Result<Self, Error> {
        let mut it = line.split_whitespace();
        let ty = it.next().ok_or(Error::Format("empty public key"))?;
        let b64 = it.next().ok_or(Error::Format("missing key data"))?;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| Error::Format("bad base64 in public key"))?;
        let key = Self::from_blob(&blob)?;
        if key.alg != ty {
            return Err(Error::Format("key type label does not match key data"));
        }
        Ok(key)
    }

    /// `SHA256:<base64>` fingerprint, as printed by `ssh-keygen -l`.
    pub fn fingerprint(&self) -> String {
        let h = Sha256::digest(&self.blob);
        format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(h)
        )
    }
}

/// A parsed SSHSIG signature.
#[derive(Debug, Clone)]
pub struct SshSig {
    pub public_key: PublicKey,
    pub namespace: String,
    pub hash_alg: String,
    pub sig_alg: String,
    /// Raw ECDSA r (big-endian, leading zeros stripped).
    pub r: Vec<u8>,
    pub s: Vec<u8>,
    /// sk-only: flags byte and counter.
    pub flags: Option<u8>,
    pub counter: Option<u32>,
}

const MAGIC: &[u8] = b"SSHSIG";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";

impl SshSig {
    /// Parse an armored SSHSIG (`-----BEGIN SSH SIGNATURE-----`).
    pub fn from_armored(text: &str) -> Result<Self, Error> {
        let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
        if lines.next() != Some(BEGIN) {
            return Err(Error::Armor("missing BEGIN line"));
        }
        let mut b64 = String::new();
        let mut ended = false;
        for l in lines {
            if l == END {
                ended = true;
                break;
            }
            b64.push_str(l);
        }
        if !ended {
            return Err(Error::Armor("missing END line"));
        }
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| Error::Armor("bad base64"))?;
        Self::from_blob(&raw)
    }

    pub fn from_blob(raw: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(raw);
        if r.bytes(6)? != MAGIC {
            return Err(Error::Format("bad magic"));
        }
        if r.u32()? != 1 {
            return Err(Error::Unsupported("SSHSIG version".into()));
        }
        let public_key = PublicKey::from_blob(r.string()?)?;
        let namespace = r.text()?.to_string();
        let _reserved = r.string()?;
        let hash_alg = r.text()?.to_string();
        if hash_alg != "sha256" && hash_alg != "sha512" {
            return Err(Error::Unsupported(format!("hash {hash_alg}")));
        }
        let mut sig = Reader(r.string()?);
        if !r.is_empty() {
            return Err(Error::Format("trailing bytes after signature"));
        }
        let sig_alg = sig.text()?.to_string();
        let mut data = Reader(sig.string()?);
        if !sig.is_empty() {
            return Err(Error::Format("trailing bytes in signature blob"));
        }
        let mut rs = Reader(data.string()?);
        let rv = strip(rs.string()?);
        let sv = strip(rs.string()?);
        if !rs.is_empty() {
            return Err(Error::Format("trailing bytes in ecdsa signature"));
        }
        let (flags, counter) = match sig_alg.as_str() {
            ALG_ECDSA => (None, None),
            ALG_SK => (Some(data.u8()?), Some(data.u32()?)),
            other => return Err(Error::Unsupported(format!("signature type {other}"))),
        };
        if !data.is_empty() {
            return Err(Error::Format("trailing bytes in signature data"));
        }
        if sig_alg != public_key.alg {
            return Err(Error::Format("signature type differs from key type"));
        }
        Ok(SshSig {
            public_key,
            namespace,
            hash_alg,
            sig_alg,
            r: rv,
            s: sv,
            flags,
            counter,
        })
    }

    pub fn user_present(&self) -> Option<bool> {
        self.flags.map(|f| f & FLAG_UP != 0)
    }

    pub fn user_verified(&self) -> Option<bool> {
        self.flags.map(|f| f & FLAG_UV != 0)
    }

    /// Verify against `message`, checking that the embedded key equals `key`.
    /// Does not check flags; see [`SshSig::verify_with_policy`].
    pub fn verify(&self, key: &PublicKey, message: &[u8]) -> Result<(), Error> {
        if key.blob != self.public_key.blob {
            return Err(Error::KeyMismatch);
        }
        let mut signed = Vec::new();
        signed.extend_from_slice(MAGIC);
        put_string(&mut signed, self.namespace.as_bytes());
        put_string(&mut signed, b"");
        put_string(&mut signed, self.hash_alg.as_bytes());
        let digest = if self.hash_alg == "sha256" {
            Sha256::digest(message).to_vec()
        } else {
            Sha512::digest(message).to_vec()
        };
        put_string(&mut signed, &digest);

        // What ECDSA actually signs: plain ecdsa signs `signed`; sk wraps it.
        let to_verify = if let (Some(flags), Some(counter), Some(app)) =
            (self.flags, self.counter, key.application.as_deref())
        {
            let mut m = Vec::new();
            m.extend_from_slice(&Sha256::digest(app.as_bytes()));
            m.push(flags);
            m.extend_from_slice(&counter.to_be_bytes());
            m.extend_from_slice(&Sha256::digest(&signed));
            m
        } else {
            signed
        };

        let sig = Signature::from_scalars(pad32(&self.r)?, pad32(&self.s)?)
            .map_err(|_| Error::BadSignature)?;
        let vk = VerifyingKey::from_sec1_bytes(&key.point).map_err(|_| Error::BadSignature)?;
        vk.verify(&to_verify, &sig).map_err(|_| Error::BadSignature)
    }

    /// Verify and enforce flag policy. For plain ecdsa signatures (no flags),
    /// requiring UV or UP fails.
    pub fn verify_with_policy(
        &self,
        key: &PublicKey,
        message: &[u8],
        require_uv: bool,
        require_up: bool,
    ) -> Result<(), Error> {
        self.verify(key, message)?;
        if require_uv && self.user_verified() != Some(true) {
            return Err(Error::UvRequired);
        }
        if require_up && self.user_present() != Some(true) {
            return Err(Error::UpRequired);
        }
        Ok(())
    }
}

fn strip(b: &[u8]) -> Vec<u8> {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b[i..].to_vec()
}

fn pad32(b: &[u8]) -> Result<p256::FieldBytes, Error> {
    if b.len() > 32 {
        return Err(Error::BadSignature);
    }
    let mut out = [0u8; 32];
    out[32 - b.len()..].copy_from_slice(b);
    Ok(out.into())
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}
