//! FLYNN KEY guard cards.
//!
//! A change to a gate-protected path (`locks/protected-paths.txt`) lands only
//! when Joshua signs a **guard manifest** for exactly that change with the
//! FLYNN KEY (a Secure Enclave key behind Touch ID). The judge (`xtask
//! guard-check`) recomputes the manifest from git, verifies the signature
//! against `locks/allowed_signers` on main, and lifts the protected-path block
//! for exactly that head commit. See `docs/gate.md`.
//!
//! The `flynn` binary is the Mac side: `manifest`, `card`, `sign`, `verify`,
//! `comment`, `miracle`.

pub mod card;
pub mod comment;
pub mod git;
pub mod manifest;
pub mod miracle;
pub mod protected;
pub mod sign;
pub mod signers;
pub mod util;

use manifest::{Computed, Manifest, NAMESPACE};
use signers::{AllowedSigners, Verified};

/// Clock skew tolerated for a card's `created` time.
pub const MAX_SKEW: i64 = 300;

#[derive(Debug)]
pub struct CardOk {
    pub manifest: Manifest,
    pub verified: Verified,
}

/// Check one card (manifest text + armored signature) against the change the
/// judge computed from git, the signers on main, and the time `now`.
pub fn check_card(
    manifest_text: &str,
    sig: &str,
    allowed: &AllowedSigners,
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
    let verified = allowed.verify(manifest_text.as_bytes(), sig, NAMESPACE);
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
