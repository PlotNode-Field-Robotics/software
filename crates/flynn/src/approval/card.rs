//! Guard cards as envelopes, next to today's `flynn-guard/1` cards.
//!
//! - The PR comment of an envelope card is the same shape as today's
//!   ([`crate::comment`]) with renamed fences: [`ENVELOPE_FENCE`] and
//!   [`SIG_FENCE`].
//! - The mapping (§4 of the design page): `format` becomes
//!   `grid-approval/1`, `approval` becomes `kind`, `base`/`head`/`files`
//!   move under `what`, `policy` becomes the named map
//!   `{"protected-paths": ..}`, and `who`, `scope` and `door` are new.
//!   `created`, `expires` and `nonce` keep their meaning.
//! - Until the migration card (`crates/flynn/MIGRATION.md`) the judge
//!   accepts both formats: [`check_envelope_card`] and
//!   [`check_legacy_card`] return the same [`AcceptedCard`].

use super::verify::{PinnedKeys, Want, verify};
use super::{Draft, Envelope, FORMAT, Kind, Role, SOFTWARE_SCOPE, Weakening, What, Who, phrase};
use crate::manifest::{self, Approval, Computed, Manifest};
use crate::signers::AllowedSigners;
use std::collections::BTreeMap;

pub const ENVELOPE_FENCE: &str = "```grid-approval";
pub const SIG_FENCE: &str = "```grid-approval-signature";

/// The PR comment body: the envelope block, then the signature block.
pub fn render_comment(envelope: &str, sig: &str) -> String {
    crate::comment::render_with(ENVELOPE_FENCE, SIG_FENCE, envelope, sig)
}

/// Does this body look like an envelope card (worth reporting why it failed)?
pub fn looks_like_card(body: &str) -> bool {
    let packed = crate::comment::packed_fence(ENVELOPE_FENCE);
    body.replace("\r\n", "\n")
        .lines()
        .any(|l| l.trim_end() == ENVELOPE_FENCE || l.trim_end() == packed)
}

/// Split an envelope card comment into (envelope text, armored signature).
pub fn parse_comment(body: &str) -> Result<(String, String), String> {
    crate::comment::parse_with(ENVELOPE_FENCE, SIG_FENCE, body)
}

pub fn kind_of(a: Approval) -> Kind {
    match a {
        Approval::Guard => Kind::Guard,
        Approval::Miracle => Kind::Miracle,
    }
}

/// `{"protected-paths": <sha256 of locks/protected-paths.txt at base>}`.
pub fn guard_policy(c: &Computed) -> BTreeMap<String, String> {
    BTreeMap::from([("protected-paths".to_string(), c.policy.clone())])
}

/// What the judge computed from git, as the envelope must state it.
pub fn want_for_guard(c: &Computed) -> Want {
    let kind = kind_of(c.approval);
    Want {
        kind,
        scope: SOFTWARE_SCOPE.into(),
        policy: guard_policy(c),
        what: What::change(&c.base, &c.head, c.files.clone(), kind),
        weakening: Some(Weakening {
            flag: c.weakening,
            reasons: c.weakening_reasons.clone(),
        }),
        first_seen: None,
    }
}

/// The draft of a guard card for the change `c`, signed by the FLYNN KEY
/// with fingerprint `signer`.
pub fn guard_draft(c: &Computed, signer: &str) -> Draft {
    let w = want_for_guard(c);
    Draft {
        kind: w.kind,
        what: w.what,
        scope: w.scope,
        who: Who {
            signer: signer.into(),
            role: Role::Joshua,
        },
        policy: w.policy,
        weakening: w.weakening.unwrap_or_default(),
    }
}

/// A `flynn-guard/1` manifest as an envelope (same change, time and nonce).
pub fn from_manifest(m: &Manifest, signer: &str) -> Result<Envelope, String> {
    let d = guard_draft(&m.computed(), signer);
    let created = m.created_unix();
    Envelope::new(d, created, m.expires_unix() - created, m.nonce.clone())
}

/// What `flynn approve` signs for the change `c`: the canonical text, the
/// manifest the card is drawn from, and the SSHSIG namespace. With a
/// `signer` (the FLYNN KEY fingerprint) it is a `grid-approval/1` envelope
/// and the card is drawn from its legacy view (the same change, time and
/// nonce); without, today's `flynn-guard/1` manifest.
pub fn approval_text(
    c: Computed,
    signer: Option<&str>,
    created: i64,
    ttl: i64,
    nonce: String,
) -> Result<(String, Manifest, &'static str), String> {
    match signer {
        Some(fp) => {
            let e = Envelope::new(guard_draft(&c, fp), created, ttl, nonce)?;
            let m = to_manifest(&e).ok_or("internal: a guard envelope has no card view")?;
            Ok((e.to_canonical(), m, super::NAMESPACE))
        }
        None => {
            let m = Manifest::new(c, created, ttl, nonce)?;
            Ok((m.to_canonical(), m, manifest::NAMESPACE))
        }
    }
}

/// The legacy view of a guard or miracle envelope, which the card renderer
/// ([`crate::card::render_with`]) draws. `None` for other kinds or a
/// policy without `protected-paths`.
pub fn to_manifest(e: &Envelope) -> Option<Manifest> {
    let approval = match e.kind {
        Kind::Guard => Approval::Guard,
        Kind::Miracle => Approval::Miracle,
        _ => return None,
    };
    Some(Manifest {
        format: manifest::FORMAT.into(),
        approval,
        base: e.what.base.clone()?,
        head: e.what.head.clone()?,
        policy: e.policy.get("protected-paths")?.clone(),
        weakening: e.weakening.flag,
        weakening_reasons: e.weakening.reasons.clone(),
        files: e.what.files.clone()?,
        change: None,
        waive: None,
        created: e.created.clone(),
        expires: e.expires.clone(),
        nonce: e.nonce.clone(),
    })
}

/// A card the judge accepted, in either format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedCard {
    /// `flynn-guard/1` or `grid-approval/1`.
    pub format: &'static str,
    pub approval: Approval,
    pub weakening: bool,
    pub files: usize,
    pub nonce: String,
    pub created_unix: i64,
    /// `<principal or role> <fingerprint>`.
    pub signer: String,
    /// D-045: the phrase of the signed bytes (both formats).
    pub code_phrase: String,
}

/// An envelope card: verified with [`verify`] against the `grid-approval`
/// keys of `allowed` (the FLYNN KEY pinned to `pinned_fp`), what the judge
/// computed from git, `now` and the record of used nonces (`seen`).
pub fn check_envelope_card(
    body: &str,
    allowed: &AllowedSigners,
    pinned_fp: &str,
    computed: &Computed,
    now: i64,
    seen: &dyn Fn(&str) -> bool,
) -> Result<AcceptedCard, Vec<String>> {
    let (text, sig) = parse_comment(body).map_err(|e| vec![e])?;
    let keys = PinnedKeys::from_allowed_signers(allowed, pinned_fp).map_err(|e| vec![e])?;
    let ok = verify(
        text.as_bytes(),
        &sig,
        &keys,
        &want_for_guard(computed),
        now,
        seen,
    )
    .map_err(|r| vec![format!("{FORMAT} [{}]: {r}", r.id())])?;
    Ok(AcceptedCard {
        format: FORMAT,
        approval: computed.approval,
        weakening: ok.envelope.weakening.flag,
        files: ok.envelope.what.files.as_ref().map_or(0, Vec::len),
        nonce: ok.envelope.nonce.clone(),
        created_unix: ok.envelope.created_unix(),
        signer: format!("{} {}", ok.role.as_str(), ok.fingerprint),
        code_phrase: ok.code_phrase,
    })
}

/// A `flynn-guard/1` card, exactly as before ([`crate::check_card`]). The
/// caller still checks its nonce (the judge's repo-comment scan).
/// `flynn-guard/2` is refused here: the judge takes it up together with
/// its waiver rules, so until then guard-check decides exactly as before.
pub fn check_legacy_card(
    body: &str,
    allowed: &AllowedSigners,
    pinned_fp: &str,
    computed: &Computed,
    now: i64,
) -> Result<AcceptedCard, Vec<String>> {
    let (text, sig) = crate::comment::parse(body).map_err(|e| vec![e])?;
    if Manifest::parse(&text).is_ok_and(|m| m.format != manifest::FORMAT) {
        return Err(vec![format!(
            "{} cards are not accepted by guard-check yet",
            manifest::FORMAT_V2
        )]);
    }
    let ok = crate::check_card(&text, &sig, allowed, pinned_fp, computed, now)?;
    let m = &ok.manifest;
    Ok(AcceptedCard {
        format: manifest::FORMAT,
        approval: m.approval,
        weakening: m.weakening,
        files: m.files.len(),
        nonce: m.nonce.clone(),
        created_unix: m.created_unix(),
        signer: format!("{} {}", ok.verified.principals, ok.verified.fingerprint),
        code_phrase: phrase::code_phrase(text.as_bytes()),
    })
}
