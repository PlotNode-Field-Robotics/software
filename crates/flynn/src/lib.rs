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
pub mod comment;
pub mod git;
pub mod manifest;
pub mod miracle;
pub mod protected;
pub mod quorra;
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
/// fingerprint, and the time `now`.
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

/// Tests whose code has loops run under a time limit (D-058): a mutant that
/// makes a loop never end then fails the test fast instead of keeping the
/// test binary, and so the mutation run, from ending.
#[cfg(test)]
pub(crate) mod bounded {
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Duration;

    /// Far above what a bounded body needs (well under a second), below the
    /// mutation run's test timeout (cargo-mutants' floor is 20 s).
    pub const LIMIT: Duration = Duration::from_secs(8);

    /// Run `body` on its own thread; fail if it has not finished within
    /// `LIMIT`. A panic in `body` (a failed assertion) is passed on as is.
    pub fn run<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
        run_within(LIMIT, body)
    }

    /// [`run`] with another limit.
    pub fn run_within<T: Send + 'static>(
        limit: Duration,
        body: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = mpsc::channel();
        let h = std::thread::spawn(move || {
            let _ = tx.send(body());
        });
        match rx.recv_timeout(limit) {
            Ok(v) => v,
            Err(RecvTimeoutError::Timeout) => {
                panic!("did not finish within {limit:?}: a loop that never ends")
            }
            Err(RecvTimeoutError::Disconnected) => match h.join() {
                Err(p) => std::panic::resume_unwind(p),
                Ok(()) => panic!("the body ended without a result"),
            },
        }
    }

    #[test]
    fn passes_values_and_panics_through() {
        assert_eq!(LIMIT, Duration::from_secs(8));
        assert_eq!(run(|| 7), 7);
        let p = std::panic::catch_unwind(|| run(|| -> u8 { panic!("inner") })).unwrap_err();
        assert_eq!(p.downcast_ref::<&str>(), Some(&"inner"));
    }

    #[test]
    fn a_body_that_never_ends_fails() {
        let p = std::panic::catch_unwind(|| {
            run_within(Duration::from_millis(200), || {
                loop {
                    std::thread::sleep(Duration::from_millis(50));
                }
            })
        })
        .unwrap_err();
        let msg = p.downcast_ref::<String>().unwrap();
        assert_eq!(msg, "did not finish within 200ms: a loop that never ends");
    }
}
