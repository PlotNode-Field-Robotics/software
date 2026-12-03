//! FLYNN KEY guard cards.
//!
//! A change to a gate-protected path (`locks/protected-paths.txt`) lands only
//! when Joshua signs a **guard manifest** for exactly that change with the
//! FLYNN KEY (a Secure Enclave key behind Touch ID). The judge (`xtask
//! guard-check`) recomputes the manifest from git, verifies the signature
//! against `locks/allowed_signers` on main, and lifts the protected-path block
//! for exactly that head commit. See `docs/gate.md`.
//!
//! The `flynn` binary is the Mac side: `approve` (fetch, compute, card,
//! sign), and the parts: `manifest`, `card`, `sign`, `verify`, `comment`,
//! `miracle`.

pub mod approval;
pub mod approve;
pub mod buildscript;
pub mod card;
pub mod checks;
pub mod comment;
pub mod git;
pub mod manifest;
pub mod miracle;
pub mod protected;
pub mod rinzler;
pub mod sign;
pub mod signers;
pub mod util;
pub mod zoo;

use manifest::{Computed, Manifest, NAMESPACE};
use signers::{AllowedSigners, Verified};

/// Clock skew tolerated for a card's `created` time.
pub const MAX_SKEW: i64 = 300;

#[derive(Debug)]
pub struct CardOk {
    pub manifest: Manifest,
    pub verified: Verified,
}

/// `SHA256:<43 base64 chars>`, as printed by `ssh-keygen -l`.
pub fn is_fingerprint(fp: &str) -> bool {
    fp.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// The FLYNN KEY is pinned out of band (repo variable `FLYNN_KEY_FP`, which a
/// PR cannot change): a signature counts only if made by exactly that key.
/// Empty or malformed pin = fail closed.
pub fn check_pin(pinned_fp: &str, v: &Verified) -> Result<(), String> {
    if !is_fingerprint(pinned_fp) {
        return Err(
            "FLYNN_KEY_FP is not set (or not a SHA256: fingerprint); failing closed".into(),
        );
    }
    if v.fingerprint != pinned_fp {
        return Err(format!(
            "signed by {}, but the pinned FLYNN KEY is {pinned_fp}",
            v.fingerprint
        ));
    }
    Ok(())
}

/// Check one card (manifest text + armored signature) against the change the
/// judge computed from git, the signers on main, the pinned FLYNN KEY
/// fingerprint, and the time `now`. Both `flynn-guard/1` and
/// `flynn-guard/2` (fingerprint, maybe with a `waive` block) are accepted;
/// a `waive` block is not looked at here (see [`check_waiver_card`]).
pub fn check_card(
    manifest_text: &str,
    sig: &str,
    allowed: &AllowedSigners,
    pinned_fp: &str,
    computed: &Computed,
    now: i64,
) -> Result<CardOk, Vec<String>> {
    let m = Manifest::parse(manifest_text).map_err(|e| vec![e])?;
    let mut errs = manifest::mismatches(&m, computed);
    if m.created_unix() > now + MAX_SKEW {
        errs.push(format!("card created in the future ({})", m.created));
    }
    if now >= m.expires_unix() {
        errs.push(format!("card expired at {}", m.expires));
    }
    // Verify even when other checks failed, so every reason is reported.
    let verified = allowed
        .verify(manifest_text.as_bytes(), sig, NAMESPACE)
        .and_then(|v| check_pin(pinned_fp, &v).map(|()| v));
    match verified {
        Err(e) => {
            errs.push(format!("signature: {e}"));
            Err(errs)
        }
        Ok(_) if !errs.is_empty() => Err(errs),
        Ok(verified) => Ok(CardOk {
            manifest: m,
            verified,
        }),
    }
}

/// Check a card that waives checks: everything [`check_card`] checks, and
/// it is a `flynn-guard/2` card with a `waive` block made for the check
/// table in force (`checks_digest`, `crate::checks::digest` of
/// `locks/checks.toml` on main). `computed` may be a change of zero files
/// ([`manifest::compute_any`]) for a waiver-only card. Every reason is
/// reported together.
pub fn check_waiver_card(
    manifest_text: &str,
    sig: &str,
    allowed: &AllowedSigners,
    pinned_fp: &str,
    computed: &Computed,
    checks_digest: &str,
    now: i64,
) -> Result<CardOk, Vec<String>> {
    let mut errs = Vec::new();
    if let Ok(m) = Manifest::parse(manifest_text) {
        match &m.waive {
            None => errs.push("the card waives no checks".to_string()),
            Some(w) if w.checks != checks_digest => errs.push(format!(
                "the card was made for check table {}, but {} in force is {}",
                w.checks,
                checks::PATH,
                crate::util::clean(checks_digest, 80)
            )),
            Some(_) => {}
        }
    }
    match check_card(manifest_text, sig, allowed, pinned_fp, computed, now) {
        Ok(ok) if errs.is_empty() => Ok(ok),
        Ok(_) => Err(errs),
        Err(mut e) => {
            e.extend(errs);
            Err(e)
        }
    }
}
