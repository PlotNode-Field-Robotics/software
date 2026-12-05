//! `kind answer` (D-166 #1): one press per QUORRA round.
//!
//! One envelope carries the round's answers (one per question card: the
//! card, the digest of the situation it described, the chosen answer) and
//! the RAM approvals accepted in the same round as one list
//! (`ID:op:rev:phash`, docs/ram.md §2). Signed by the FLYNN KEY only
//! (D-066: no lighter key).
//!
//! - [`render`]: the card text the owner reads, drawn only from the envelope,
//!   so the same envelope always shows the same text (no model writes it).
//! - [`verify_ram_card`]: the check behind a RAM CARD record. It is the one
//!   verifier ([`super::verify::verify`]) with what the RAM states: kind
//!   `answer`, scope [`SOFTWARE_SCOPE`], no rule-set fingerprints, and an
//!   `approves` list equal to the CARD's.
//! - Notes: a "neither" answer may carry `note-sha256` ([`note_sha256`]),
//!   the salted hash of the owner's one line; the line and its secret salt
//!   stay on the Mac.
//! - Storage: a signed envelope lives in `approvals/<digest>.approval`
//!   ([`store_name`]), in the PR-comment form of [`super::card`]; `digest`
//!   is the CARD's `envelope`, [`envelope_digest`] of the signed bytes.

use super::verify::{Approved, PinnedKeys, Refusal, Want, verify};
use super::{Envelope, Kind, SOFTWARE_SCOPE, What, phrase};
use crate::util::{is_hex, is_sha256_tag, sha256_hex, sha256_tag};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Most answers in one envelope (a QUORRA round is about five, D-166 #1).
pub const ANSWERS_MAX: usize = 64;
/// Most RAM approvals in one envelope.
pub const APPROVES_MAX: usize = 256;
/// Longest question-card id or answer choice.
pub const TOKEN_MAX: usize = 64;
/// Longest RAM ID inside an approval.
pub const ID_MAX: usize = 40;
/// Longest RAM op name inside an approval.
pub const OP_MAX: usize = 16;
/// Where signed envelopes are stored in the repository (docs/ram.md §3).
pub const STORE_DIR: &str = "approvals";

/// One answer on one question card.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// The question card's id.
    pub card: String,
    /// `sha256:<hex>` of the situation the card described.
    pub situation: String,
    /// The chosen answer.
    pub choice: String,
    /// Only on a [`NOTE_CHOICE`] answer, and optional (absent = no field, so
    /// an envelope without notes keeps its bytes): [`note_sha256`] of the one
    /// line the owner typed. The line itself stays on the Mac (LORA); the
    /// signed bytes commit to it. The hash is salted with a random secret
    /// kept only on the Mac (the nonce and card are public, so they alone
    /// would not stop a guess at a short line; the secret salt does).
    #[serde(
        rename = "note-sha256",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub note_sha256: Option<String>,
}

/// The answer that may carry a note: "none of these, here is what I mean".
pub const NOTE_CHOICE: &str = crate::quorra::NEITHER;
/// Longest note line, in characters (printable ASCII only).
pub const NOTE_MAX: usize = 200;
/// The domain tag of [`note_sha256`].
pub const NOTE_FORMAT: &str = "quorra-note/2";
/// A note salt: 64 lowercase hex characters (32 random bytes).
pub fn is_salt(s: &str) -> bool {
    is_hex(s, 64)
}

/// A note line the owner may type: 1 to [`NOTE_MAX`] printable ASCII
/// characters, not blank (nothing a terminal could act on, one line).
pub fn is_note(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= NOTE_MAX && super::is_printable(s)
}

/// `sha256:` of `quorra-note/2 LF nonce LF card LF salt LF note LF`: the
/// note hash of `note` on `card` in the envelope with `nonce`. `salt` is a
/// random secret ([`is_salt`]) kept only in the owner's notes file beside the
/// line; the nonce and card are public, so without the salt the hash cannot
/// be used to test guesses at the line. Whoever holds the notes file (LORA)
/// can recompute it.
pub fn note_sha256(nonce: &str, card: &str, salt: &str, note: &str) -> String {
    sha256_tag(format!("{NOTE_FORMAT}\n{nonce}\n{card}\n{salt}\n{note}\n").as_bytes())
}

/// Does `note`, with its `salt`, match the note hash on `card` in `e`?
/// False for a malformed salt, a card with no answer, or no note hash.
pub fn note_matches(e: &Envelope, card: &str, salt: &str, note: &str) -> bool {
    is_salt(salt)
        && e.what
            .answers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|a| a.card == card)
            .and_then(|a| a.note_sha256.as_deref())
            == Some(note_sha256(&e.nonce, card, salt, note).as_str())
}

/// 1 to `max` characters of `[A-Za-z0-9._-]`.
pub fn is_token(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `ID:op:rev:phash`: an ID of `[A-Z0-9-]`, a lowercase op, a revision
/// from 1 without leading zeros, and 64 lowercase hex.
pub fn is_ram_approval(s: &str) -> bool {
    let p: Vec<&str> = s.split(':').collect();
    let [id, op, rev, phash] = p[..] else {
        return false;
    };
    let id_ok = !id.is_empty()
        && id.len() <= ID_MAX
        && id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-');
    let op_ok = !op.is_empty() && op.len() <= OP_MAX && op.bytes().all(|b| b.is_ascii_lowercase());
    let rev_ok = rev.starts_with(|c: char| ('1'..='9').contains(&c)) && rev.parse::<u32>().is_ok();
    id_ok && op_ok && rev_ok && is_hex(phash, 64)
}

/// The rules of `what` for `kind answer`: at least one answer or approval;
/// answers sorted by card with no duplicates; approvals sorted and unique
/// (the RAM's own list order, docs/ram.md §2).
pub fn validate(answers: &[Answer], approves: &[String]) -> Result<(), String> {
    if answers.is_empty() && approves.is_empty() {
        return Err("an answer envelope must carry an answer or an approval".into());
    }
    if answers.len() > ANSWERS_MAX || approves.len() > APPROVES_MAX {
        return Err(format!(
            "an answer envelope carries at most {ANSWERS_MAX} answers and {APPROVES_MAX} approvals"
        ));
    }
    if answers
        .windows(2)
        .any(|w| w[0].card.as_bytes() >= w[1].card.as_bytes())
    {
        return Err("what.answers must be sorted by card with no duplicates".into());
    }
    for a in answers {
        let note_ok = match &a.note_sha256 {
            None => true,
            Some(n) => a.choice == NOTE_CHOICE && is_sha256_tag(n),
        };
        if !is_token(&a.card, TOKEN_MAX)
            || !is_sha256_tag(&a.situation)
            || !is_token(&a.choice, TOKEN_MAX)
            || !note_ok
        {
            return Err(format!(
                "bad answer for card {:?}",
                crate::util::clean(&a.card, 40)
            ));
        }
    }
    if approves
        .windows(2)
        .any(|w| w[0].as_bytes() >= w[1].as_bytes())
    {
        return Err("what.approves must be sorted with no duplicates".into());
    }
    if let Some(bad) = approves.iter().find(|a| !is_ram_approval(a)) {
        return Err(format!(
            "what.approves item {:?} is not ID:op:rev:phash",
            crate::util::clean(bad, 120)
        ));
    }
    Ok(())
}

/// The digest a RAM CARD names in `envelope`: SHA-256 of the signed
/// (canonical) bytes, as 64 lowercase hex. Anyone can check it with
/// `sha256sum`; the bytes name their own format, so no domain tag is needed.
pub fn envelope_digest(canonical: &[u8]) -> String {
    sha256_hex(canonical)
}

/// The file a signed envelope is stored in, under [`STORE_DIR`].
pub fn store_name(digest_hex: &str) -> String {
    format!("{digest_hex}.approval")
}

/// What a RAM CARD with this `approves` list must be signed as. The answers
/// are taken from the envelope itself: the RAM does not hold them (the
/// question cards are QUORRA's, stage 2 S7), and the CARD's `envelope`
/// digest binds them.
pub fn want_for_ram(answers: Vec<Answer>, approves: &[String]) -> Want {
    Want {
        kind: Kind::Answer,
        scope: SOFTWARE_SCOPE.into(),
        policy: BTreeMap::new(),
        what: What::answer(answers, approves.to_vec()),
        weakening: None,
        first_seen: None,
    }
}

/// Verify the envelope behind a RAM CARD whose `approves` list is
/// `approves`. `now`: the time of use (Unix seconds) when the approved
/// record is new; `None` for a record already in the base, whose envelope
/// was time-checked when it landed: it is then checked as of its own
/// `created`. Every other check (namespace, pinned key, role, UP, scope,
/// kind, the exact list, nonce) always runs.
///
/// `None` is safe only when the caller's base is main's own tree: the
/// caller must take "in the base" from main, never from the PR, or an
/// expired envelope could be passed off as an old one.
///
/// The `answers` are bound only through the envelope digest: this check
/// takes them from the envelope. QUORRA checks them against its cards.
pub fn verify_ram_card(
    bytes: &[u8],
    sig: &str,
    keys: &PinnedKeys,
    approves: &[String],
    now: Option<i64>,
    seen: &dyn Fn(&str) -> bool,
) -> Result<Approved, Refusal> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refusal::NotUtf8)?;
    let env = Envelope::parse(text).map_err(Refusal::Malformed)?;
    let at = now.unwrap_or(env.created_unix());
    let answers = env.what.answers.clone().unwrap_or_default();
    verify(bytes, sig, keys, &want_for_ram(answers, approves), at, seen)
}

/// The card the owner reads for an answer envelope: every line drawn from
/// the envelope's validated fields, so it is deterministic and holds only
/// printable ASCII. Ends with the D-045 code phrase, which the phone shows too.
pub fn render(e: &Envelope) -> Result<String, String> {
    if e.kind != Kind::Answer {
        return Err(format!("not an answer envelope (kind {})", e.kind.as_str()));
    }
    e.validate()?;
    let answers = e.what.answers.as_deref().unwrap_or_default();
    let approves = e.what.approves.as_deref().unwrap_or_default();
    let mut s = String::new();
    s.push_str("GRID APPROVAL: answers (grid-approval/1, kind answer)\n");
    s.push_str(&format!("scope        {}\n", e.scope));
    s.push_str(&format!(
        "signer       {} {}\n",
        e.who.role.as_str(),
        e.who.signer
    ));
    // Always empty for this kind (validated): shown so the text says it.
    s.push_str("policy       none\n");
    s.push_str(&format!("created      {}\n", e.created));
    s.push_str(&format!("expires      {}\n", e.expires));
    s.push_str(&format!("nonce        {}\n", e.nonce));
    s.push_str(&format!("ANSWERS      {}\n", answers.len()));
    for a in answers {
        s.push_str(&format!(
            "  {}: {}  (situation {})\n",
            a.card, a.choice, a.situation
        ));
        if let Some(n) = &a.note_sha256 {
            s.push_str(&format!("    note {n}  (your line is kept on this Mac)\n"));
        }
    }
    s.push_str(&format!(
        "APPROVES     {} (accepted as one list)\n",
        approves.len()
    ));
    for a in approves {
        let p: Vec<&str> = a.split(':').collect();
        s.push_str(&format!(
            "  {} {} rev {}  content {}\n",
            p[0], p[1], p[2], p[3]
        ));
    }
    s.push_str(&format!("digest       {}\n", e.what.digest));
    s.push_str(&format!(
        "CODE PHRASE  {}\n",
        phrase::code_phrase(e.to_canonical().as_bytes())
    ));
    Ok(s)
}
