//! `approval::verify`: the one verifier for every `grid-approval/1`
//! envelope. DUMONT (`xtask guard-check`), SAILER's merge job, the FLYNN
//! LIVES checker, ALAN and PORTAL all call this, never their own copy.
//!
//! Order of checks (the first failure is returned, as a [`Refusal`] with a
//! stable id):
//! 1. the bytes are UTF-8 and a canonical, structurally valid envelope;
//! 2. the SSHSIG parses, is in namespace `grid-approval`, and its key is a
//!    pinned key (P-256 only: `crates/sshsig` parses nothing else);
//! 3. `who` names exactly that key and the role it is pinned for, and the
//!    role may sign the kind (recovery: only `rotate`; reviewer: only
//!    `merge-request`; every other kind: joshua);
//! 4. the signature verifies over the exact bytes; Secure Enclave roles
//!    (joshua, recovery) need the UP flag (UV is not required, E5);
//! 5. the binding: kind, scope, policy (which rules) and `what` equal what
//!    the caller computed itself; weakening too, when the caller gives it;
//!    a merge request signed by its own author is refused (D-048);
//! 6. time: not created in the future (beyond [`crate::MAX_SKEW`]), not
//!    expired, and for `rotate` (D-044, 24 h) not before `not_before` and
//!    not before 24 h after the caller first recorded it (`Want::first_seen`,
//!    review-final F5: `created` is the signer's word, so a backdated
//!    envelope would skip the hold). A `rotate` without a first-seen time,
//!    or created more than [`super::FIRST_SEEN_SKEW`] before it, is refused;
//! 7. the nonce was never seen before (the caller's record of used nonces).

use super::{Envelope, Kind, NAMESPACE, Role, Weakening, What};
use crate::MAX_SKEW;
use crate::signers::AllowedSigners;
use sshsig::{PublicKey, SshSig};
use std::collections::BTreeMap;
use std::fmt;

/// One pinned key and the only role it may sign as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKey {
    pub role: Role,
    pub key: PublicKey,
}

/// The pinned key set (D-043 multi-key pin): exactly one `joshua` key (the
/// FLYNN KEY, whose fingerprint must equal the out-of-band pin
/// `FLYNN_KEY_FP`), at most one `recovery` key, any number of `reviewer`
/// keys. Secure Enclave roles must be security-key P-256 keys; reviewer keys
/// plain P-256 (ecdsa). A key may hold only one role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKeys {
    keys: Vec<PinnedKey>,
}

impl PinnedKeys {
    pub fn new(keys: Vec<PinnedKey>, flynn_key_fp: &str) -> Result<PinnedKeys, String> {
        if !crate::is_fingerprint(flynn_key_fp) {
            return Err(
                "FLYNN_KEY_FP is not set (or not a SHA256: fingerprint); failing closed".into(),
            );
        }
        let count = |r: Role| keys.iter().filter(|k| k.role == r).count();
        if count(Role::Joshua) != 1 {
            return Err(format!(
                "the pinned keys must hold exactly one joshua key (found {})",
                count(Role::Joshua)
            ));
        }
        if count(Role::Recovery) > 1 {
            return Err("the pinned keys may hold at most one recovery key".into());
        }
        for (i, k) in keys.iter().enumerate() {
            let want = match k.role {
                Role::Joshua | Role::Recovery => sshsig::ALG_SK,
                Role::Reviewer => sshsig::ALG_ECDSA,
            };
            if k.key.alg != want {
                return Err(format!(
                    "{} key {} has the wrong type (want {})",
                    k.role.as_str(),
                    k.key.fingerprint(),
                    if k.role == Role::Reviewer {
                        "plain P-256 ecdsa"
                    } else {
                        "security-key P-256"
                    }
                ));
            }
            if keys[..i].iter().any(|o| o.key.blob == k.key.blob) {
                return Err(format!(
                    "key {} is pinned twice; a key holds one role",
                    k.key.fingerprint()
                ));
            }
            if k.role == Role::Joshua && k.key.fingerprint() != flynn_key_fp {
                return Err(format!(
                    "the joshua key is {}, but the pinned FLYNN KEY is {flynn_key_fp}",
                    k.key.fingerprint()
                ));
            }
        }
        Ok(PinnedKeys { keys })
    }

    /// The keys of `locks/allowed_signers` whose `namespaces=` include
    /// `grid-approval`. Their principal is the role (`joshua`, `recovery`,
    /// `reviewer`); any other principal on such a line is refused (I10).
    /// Lines for the legacy namespaces only are ignored here.
    pub fn from_allowed_signers(
        a: &AllowedSigners,
        flynn_key_fp: &str,
    ) -> Result<PinnedKeys, String> {
        let mut keys = Vec::new();
        for s in &a.signers {
            if !s.namespaces.iter().any(|n| n == NAMESPACE) {
                continue;
            }
            let role = super::Role::from_principal(&s.principals).ok_or(format!(
                "allowed_signers: a {NAMESPACE} key must have principal joshua, recovery or reviewer, not {:?}",
                crate::util::clean(&s.principals, 40)
            ))?;
            keys.push(PinnedKey {
                role,
                key: s.key.clone(),
            });
        }
        PinnedKeys::new(keys, flynn_key_fp)
    }

    pub fn keys(&self) -> &[PinnedKey] {
        &self.keys
    }

    /// The pinned entry for this exact key blob.
    pub fn find(&self, blob: &[u8]) -> Option<&PinnedKey> {
        self.keys.iter().find(|k| k.key.blob == blob)
    }

    /// The pinned key of `role` (the first, for reviewers).
    pub fn of(&self, role: Role) -> Option<&PinnedKey> {
        self.keys.iter().find(|k| k.role == role)
    }
}

/// What the caller computed itself and the envelope must equal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Want {
    pub kind: Kind,
    pub scope: String,
    pub policy: BTreeMap<String, String>,
    pub what: What,
    /// For guard kinds: the weakening the caller computed (information
    /// only, but the card must show what git says). `None`: not compared.
    pub weakening: Option<Weakening>,
    /// Review-final F5: when the caller first recorded this envelope (Unix
    /// seconds; the judge's or ledger's own clock, appended to its log when
    /// the envelope is posted), never a time the envelope states. Required
    /// for `rotate`: the D-044 hold runs from here.
    pub first_seen: Option<i64>,
}

/// Why an envelope was refused. [`Refusal::id`] is stable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NotUtf8,
    Malformed(String),
    Signature(String),
    Namespace(String),
    UnknownKey(String),
    SignerMismatch {
        envelope: String,
        key: String,
    },
    RoleMismatch {
        envelope: Role,
        pinned: Role,
    },
    RoleLimit {
        role: Role,
        kind: Kind,
    },
    BadSignature(String),
    UpRequired,
    KindMismatch {
        envelope: Kind,
        want: Kind,
    },
    ScopeMismatch,
    PolicyMismatch,
    WhatMismatch,
    WeakeningMismatch,
    AuthorIsSigner,
    Future,
    Expired,
    NotYetValid,
    NonceReused,
    /// Review-final F5: a `rotate` checked without a first-seen time.
    FirstSeenMissing,
    /// Review-final F5: `created` lies outside the first-seen window.
    NotCreatedWhenSeen,
}

impl Refusal {
    pub fn id(&self) -> &'static str {
        match self {
            Refusal::NotUtf8 => "not-utf8",
            Refusal::Malformed(_) => "malformed",
            Refusal::Signature(_) => "signature-format",
            Refusal::Namespace(_) => "namespace",
            Refusal::UnknownKey(_) => "unknown-key",
            Refusal::SignerMismatch { .. } => "signer-mismatch",
            Refusal::RoleMismatch { .. } => "role-mismatch",
            Refusal::RoleLimit { .. } => "role-limit",
            Refusal::BadSignature(_) => "bad-signature",
            Refusal::UpRequired => "up-required",
            Refusal::KindMismatch { .. } => "kind-mismatch",
            Refusal::ScopeMismatch => "scope-mismatch",
            Refusal::PolicyMismatch => "policy-mismatch",
            Refusal::WhatMismatch => "what-mismatch",
            Refusal::WeakeningMismatch => "weakening-mismatch",
            Refusal::AuthorIsSigner => "author-is-signer",
            Refusal::Future => "created-in-future",
            Refusal::Expired => "expired",
            Refusal::NotYetValid => "not-yet-valid",
            Refusal::NonceReused => "nonce-reused",
            Refusal::FirstSeenMissing => "first-seen-missing",
            Refusal::NotCreatedWhenSeen => "created-not-when-seen",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = |s: &str| crate::util::clean(s, 120);
        match self {
            Refusal::NotUtf8 => write!(f, "envelope is not UTF-8"),
            Refusal::Malformed(e) => write!(f, "envelope refused: {}", c(e)),
            Refusal::Signature(e) => write!(f, "signature does not parse: {}", c(e)),
            Refusal::Namespace(n) => {
                write!(f, "signature namespace is {:?}, want {NAMESPACE:?}", c(n))
            }
            Refusal::UnknownKey(fp) => write!(f, "signing key {fp} is not a pinned key"),
            Refusal::SignerMismatch { envelope, key } => write!(
                f,
                "who.signer is {envelope}, but the signature was made by {key}"
            ),
            Refusal::RoleMismatch { envelope, pinned } => write!(
                f,
                "who.role is {}, but the key is pinned as {}",
                envelope.as_str(),
                pinned.as_str()
            ),
            Refusal::RoleLimit { role, kind } => write!(
                f,
                "role {} may not sign kind {}",
                role.as_str(),
                kind.as_str()
            ),
            Refusal::BadSignature(e) => write!(f, "signature: {}", c(e)),
            Refusal::UpRequired => write!(f, "UP (user present) flag not set"),
            Refusal::KindMismatch { envelope, want } => {
                write!(f, "kind is {}, want {}", envelope.as_str(), want.as_str())
            }
            Refusal::ScopeMismatch => write!(f, "scope differs from where it is used"),
            Refusal::PolicyMismatch => {
                write!(f, "policy (which rules) differs from the rules in force")
            }
            Refusal::WhatMismatch => write!(f, "what differs from what the checker computed"),
            Refusal::WeakeningMismatch => {
                write!(f, "weakening differs from what the checker computed")
            }
            Refusal::AuthorIsSigner => {
                write!(f, "the merge request is signed by its own author (D-048)")
            }
            Refusal::Future => write!(f, "created in the future"),
            Refusal::Expired => write!(f, "expired"),
            Refusal::NotYetValid => write!(f, "not valid yet (not_before, D-044)"),
            Refusal::NonceReused => write!(f, "nonce already used"),
            Refusal::FirstSeenMissing => write!(
                f,
                "a rotate envelope needs the time it was first seen (D-044 hold)"
            ),
            Refusal::NotCreatedWhenSeen => write!(
                f,
                "created is not within the first-seen window (a backdated rotate, D-044)"
            ),
        }
    }
}

/// A verified envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approved {
    pub envelope: Envelope,
    pub role: Role,
    pub fingerprint: String,
    pub flags: u8,
    pub counter: u32,
    pub code_phrase: String,
}

/// Verify `bytes` (the envelope text) and `sig` (armored SSHSIG) against the
/// pinned keys, what the caller computed (`want`), the time `now` (Unix
/// seconds) and the record of used nonces (`seen(nonce)` = used before).
pub fn verify(
    bytes: &[u8],
    sig: &str,
    keys: &PinnedKeys,
    want: &Want,
    now: i64,
    seen: &dyn Fn(&str) -> bool,
) -> Result<Approved, Refusal> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refusal::NotUtf8)?;
    let env = Envelope::parse(text).map_err(Refusal::Malformed)?;
    let sig = SshSig::from_armored(sig).map_err(|e| Refusal::Signature(e.to_string()))?;
    if sig.namespace != NAMESPACE {
        return Err(Refusal::Namespace(sig.namespace));
    }
    let pinned = keys
        .find(&sig.public_key.blob)
        .ok_or_else(|| Refusal::UnknownKey(sig.public_key.fingerprint()))?;
    let fp = pinned.key.fingerprint();
    if env.who.signer != fp {
        return Err(Refusal::SignerMismatch {
            envelope: env.who.signer.clone(),
            key: fp,
        });
    }
    if env.who.role != pinned.role {
        return Err(Refusal::RoleMismatch {
            envelope: env.who.role,
            pinned: pinned.role,
        });
    }
    if !env.kind.allowed_roles().contains(&pinned.role) {
        return Err(Refusal::RoleLimit {
            role: pinned.role,
            kind: env.kind,
        });
    }
    sig.verify(&pinned.key, bytes)
        .map_err(|e| Refusal::BadSignature(e.to_string()))?;
    if pinned.role != Role::Reviewer && sig.user_present() != Some(true) {
        return Err(Refusal::UpRequired);
    }
    if env.kind != want.kind {
        return Err(Refusal::KindMismatch {
            envelope: env.kind,
            want: want.kind,
        });
    }
    if env.scope != want.scope {
        return Err(Refusal::ScopeMismatch);
    }
    if env.policy != want.policy {
        return Err(Refusal::PolicyMismatch);
    }
    if env.what != want.what {
        return Err(Refusal::WhatMismatch);
    }
    if want.weakening.as_ref().is_some_and(|w| *w != env.weakening) {
        return Err(Refusal::WeakeningMismatch);
    }
    if env.what.author.as_deref() == Some(fp.as_str()) {
        return Err(Refusal::AuthorIsSigner);
    }
    check_time(&env, now, want.first_seen)?;
    if seen(&env.nonce) {
        return Err(Refusal::NonceReused);
    }
    Ok(Approved {
        code_phrase: super::phrase::code_phrase(bytes),
        role: pinned.role,
        fingerprint: fp,
        flags: sig.flags.unwrap_or(0),
        counter: sig.counter.unwrap_or(0),
        envelope: env,
    })
}

/// Steps 2 and 4 only: the SSHSIG parses, is in namespace `grid-approval`,
/// its key is pinned and it verifies over `bytes`. For indexing stored
/// envelopes (a file nobody signed must not count); never an approval.
pub fn signature_ok(bytes: &[u8], sig: &str, keys: &PinnedKeys) -> bool {
    let Ok(sig) = SshSig::from_armored(sig) else {
        return false;
    };
    sig.namespace == NAMESPACE
        && keys
            .find(&sig.public_key.blob)
            .is_some_and(|k| sig.verify(&k.key, bytes).is_ok())
}

/// The time checks of step 6 (exposed for the property tests).
/// `first_seen`: [`Want::first_seen`].
pub fn check_time(env: &Envelope, now: i64, first_seen: Option<i64>) -> Result<(), Refusal> {
    if env.created_unix() > now.saturating_add(MAX_SKEW) {
        return Err(Refusal::Future);
    }
    if now >= env.expires_unix() {
        return Err(Refusal::Expired);
    }
    if env.kind == Kind::Rotate {
        // Review-final F5: the hold runs from the caller's own record.
        let fs = first_seen.ok_or(Refusal::FirstSeenMissing)?;
        let c = env.created_unix();
        if c < fs.saturating_sub(super::FIRST_SEEN_SKEW) || c > fs.saturating_add(MAX_SKEW) {
            return Err(Refusal::NotCreatedWhenSeen);
        }
        if now < fs.saturating_add(super::ROTATE_HOLD) {
            return Err(Refusal::NotYetValid);
        }
    }
    if now < env.not_before_unix() && env.not_before.is_some() {
        return Err(Refusal::NotYetValid);
    }
    Ok(())
}
