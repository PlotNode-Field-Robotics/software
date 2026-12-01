//! `allowed_signers` (ssh-keygen ALLOWED SIGNERS format, a strict subset) and
//! signature verification through `crates/sshsig`.
//!
//! Each non-comment line: `principals namespaces="grid-guard,grid-miracle" <keytype> <base64> [comment]`.
//! The `namespaces=` option is REQUIRED and must name exactly `grid-guard`
//! (guard cards) and `grid-miracle` (the MIRACLE), so the key can never
//! verify anything else (git commits, other SSHSIG uses). Any other option
//! (`cert-authority`, `valid-after`, ...) is rejected, so nothing is silently
//! ignored. Only P-256 keys (plain or security-key) parse.
//!
//! Policy: the signature's namespace must be the one asked for, the key must
//! be listed, and the UP (user present) flag
//! must be set. UV is NOT required: Apple's Secure Enclave provider signs with
//! flags 0x21 (UP set, UV clear) even after Touch ID (experiment E5).
//! Plain ecdsa signatures carry no flags, so they never satisfy UP.

use sshsig::{PublicKey, SshSig};

/// Sorted.
pub const REQUIRED_NAMESPACES: [&str; 2] = ["grid-guard", "grid-miracle"];

#[derive(Debug, Clone)]
pub struct Signer {
    pub principals: String,
    pub namespaces: Vec<String>,
    pub key: PublicKey,
}

#[derive(Debug, Clone, Default)]
pub struct AllowedSigners {
    pub signers: Vec<Signer>,
}

/// What a successful verification found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub principals: String,
    pub fingerprint: String,
    pub flags: u8,
    pub counter: u32,
}

impl AllowedSigners {
    pub fn parse(text: &str) -> Result<AllowedSigners, String> {
        let mut signers = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let n = i + 1;
            let (principals, rest) = line
                .split_once(char::is_whitespace)
                .ok_or(format!("allowed_signers line {n}: no key"))?;
            let rest = rest.trim_start();
            let (namespaces, keypart) = {
                let (opts, k) = rest
                    .split_once(char::is_whitespace)
                    .ok_or(format!("allowed_signers line {n}: no key after options"))?;
                let v = opts
                    .strip_prefix("namespaces=\"")
                    .and_then(|o| o.strip_suffix('"'))
                    .ok_or(format!(
                        "allowed_signers line {n}: needs namespaces=\"grid-guard,grid-miracle\" (the only option supported)"
                    ))?;
                if v.contains('"') {
                    return Err(format!("allowed_signers line {n}: bad namespaces option"));
                }
                let mut ns: Vec<String> = v.split(',').map(|s| s.trim().to_string()).collect();
                ns.sort();
                if ns != REQUIRED_NAMESPACES {
                    return Err(format!(
                        "allowed_signers line {n}: namespaces must be exactly \"grid-guard,grid-miracle\""
                    ));
                }
                (ns, k.trim_start())
            };
            let key = PublicKey::from_openssh(keypart)
                .map_err(|e| format!("allowed_signers line {n}: {e}"))?;
            signers.push(Signer {
                principals: principals.to_string(),
                namespaces,
                key,
            });
        }
        Ok(AllowedSigners { signers })
    }

    /// Verify `sig_armored` over `message` in `namespace`. Requires UP.
    pub fn verify(
        &self,
        message: &[u8],
        sig_armored: &str,
        namespace: &str,
    ) -> Result<Verified, String> {
        if self.signers.is_empty() {
            return Err("allowed_signers lists no keys".into());
        }
        let sig = SshSig::from_armored(sig_armored).map_err(|e| e.to_string())?;
        if sig.namespace != namespace {
            return Err(format!(
                "signature namespace is {:?}, want {namespace:?}",
                crate::util::clean(&sig.namespace, 40)
            ));
        }
        let signer = self
            .signers
            .iter()
            .find(|s| s.key.blob == sig.public_key.blob)
            .ok_or(format!(
                "signing key {} is not in allowed_signers",
                sig.public_key.fingerprint()
            ))?;
        if !signer.namespaces.iter().any(|n| n == namespace) {
            return Err(format!(
                "key {} is not allowed for namespace {namespace}",
                signer.key.fingerprint()
            ));
        }
        sig.verify_with_policy(&signer.key, message, false, true)
            .map_err(|e| e.to_string())?;
        Ok(Verified {
            principals: signer.principals.clone(),
            fingerprint: signer.key.fingerprint(),
            flags: sig.flags.unwrap_or(0),
            counter: sig.counter.unwrap_or(0),
        })
    }
}
