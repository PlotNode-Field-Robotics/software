//! `grid-approval/1`: one envelope for every approval (D-067).
//!
//! Every "yes" (guard card, MIRACLE, merge request, key rotation, ...) is the
//! same canonical JSON document: *what* is approved, *who* approved it,
//! *until when*, a one-time nonce and *which rules* it was checked against.
//! One SSHSIG namespace ([`NAMESPACE`]) covers every kind, because `kind` is
//! inside the signed bytes. See `docs/design/approval-envelope.md` (design
//! repo) and `crates/flynn/MIGRATION.md`.
//!
//! Canonical form (as `flynn-guard/1`): pretty-printed JSON, fields in the
//! fixed order of [`Envelope`], ending in one newline. [`Envelope::parse`]
//! refuses anything that is not byte-for-byte canonical, so one approval has
//! exactly one text: unknown fields, duplicate keys, `null` for an absent
//! field, other whitespace or escapes, and any non-printable-ASCII string all
//! fail. Time (expired, not yet valid) is checked by [`verify::verify`],
//! which takes `now`.
//!
//! Modules:
//! - [`verify`]: the one verifier, pinned keys and role limits;
//! - [`phrase`]: the D-045 code phrase;
//! - [`card`]: PR-comment fences, the legacy (`flynn-guard/1`) mapping and
//!   the judge's card check for both formats;
//! - [`answer`]: `kind answer` (D-166 #1): a round's answers and RAM
//!   approvals in one press, its card text, and the RAM CARD check;
//! - [`enrol`]: D-043 recovery-key enrolment steps and the D-044 notice.

pub mod answer;
pub mod card;
pub mod enrol;
pub mod phrase;
pub mod verify;

use crate::manifest::{DELETED, FileEntry, MAX_TTL};
use crate::util::{format_utc, is_commit, is_hex, is_sha256_tag, parse_utc, sha256_tag};
use crate::{git::NULL_MODE, is_fingerprint};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FORMAT: &str = "grid-approval/1";
/// The single SSHSIG namespace of every envelope.
pub const NAMESPACE: &str = "grid-approval";
/// D-044: a `rotate` envelope is usable no earlier than this after
/// `created`, and (review-final F5) no earlier than this after it was first
/// seen by the verifier's caller: `created` is the signer's word.
pub const ROTATE_HOLD: i64 = 24 * 3600;
/// Review-final F5: a `rotate` envelope's `created` must be at most this
/// many seconds before the time its verifier's caller first recorded it
/// (a backdated envelope is refused, not held for less).
pub const FIRST_SEEN_SKEW: i64 = 600;
/// The repository guard cards and merge requests are made for.
pub const SOFTWARE_SCOPE: &str = "PlotNode-Field-Robotics/software";
/// Rule-set names `policy` may carry (I10: anything else is refused).
/// `protected-paths` = sha256 of `locks/protected-paths.txt`; `rules` = the
/// LASER rule-set fingerprint (from stage 4).
pub const POLICY_NAMES: [&str; 2] = ["protected-paths", "rules"];
/// Longest free-text value (scope, a weakening reason, an author).
pub const TEXT_MAX: usize = 300;

/// What is approved. `runtime` is reserved for App Safety and is not a kind
/// here: an envelope naming it is refused like any unknown kind.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Guard,
    Miracle,
    Answer,
    Override,
    Install,
    Rotate,
    Redact,
    MergeRequest,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Guard => "guard",
            Kind::Miracle => "miracle",
            Kind::Answer => "answer",
            Kind::Override => "override",
            Kind::Install => "install",
            Kind::Rotate => "rotate",
            Kind::Redact => "redact",
            Kind::MergeRequest => "merge-request",
        }
    }

    /// The `what` fields this kind carries, in canonical order (`digest`
    /// always comes last and is not listed). `None`: the kind is reserved in
    /// the format, but its `what` is not built yet, so it is refused.
    pub fn what_fields(self) -> Option<&'static [&'static str]> {
        match self {
            Kind::Guard | Kind::Miracle => Some(&["base", "head", "files"]),
            Kind::MergeRequest => Some(&["repo", "pr", "head", "author"]),
            Kind::Rotate => Some(&["replaces", "new_key"]),
            Kind::Answer => Some(&["answers", "approves"]),
            Kind::Override | Kind::Install | Kind::Redact => None,
        }
    }

    /// The roles that may sign this kind (role limits, §1): recovery only
    /// `rotate`, reviewer only `merge-request`, everything else joshua.
    /// Checked by the verifier against the role the key is pinned for.
    pub fn allowed_roles(self) -> &'static [Role] {
        match self {
            Kind::Rotate => &[Role::Joshua, Role::Recovery],
            Kind::MergeRequest => &[Role::Reviewer],
            _ => &[Role::Joshua],
        }
    }
}

/// Whose key signed. `joshua` = the FLYNN KEY; `recovery` = the second
/// Mac's Secure Enclave key (D-043); `reviewer` = a reviewer's own key (D-048).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Joshua,
    Recovery,
    Reviewer,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Joshua => "joshua",
            Role::Recovery => "recovery",
            Role::Reviewer => "reviewer",
        }
    }

    /// The role an `allowed_signers` principal names (exact match).
    pub fn from_principal(p: &str) -> Option<Role> {
        [Role::Joshua, Role::Recovery, Role::Reviewer]
            .into_iter()
            .find(|r| r.as_str() == p)
    }
}

/// D-065 tag, information only [design].
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Door {
    OneWay,
    TwoWay,
}

impl Door {
    /// The default tag per kind [design]: a trust-root change or a key
    /// replacement is one-way; everything a later card can undo is two-way.
    pub fn for_kind(k: Kind) -> Door {
        match k {
            Kind::Miracle | Kind::Rotate | Kind::Redact => Door::OneWay,
            _ => Door::TwoWay,
        }
    }
}

/// The approved thing. Which fields are present depends on the kind
/// ([`Kind::what_fields`]); `digest` is always present and is the sha256 of
/// the canonical subject (the other fields, see [`What::compute_digest`]).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct What {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<FileEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_key: Option<String>,
    /// `kind answer`: the round's answers, one per question card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<Vec<answer::Answer>>,
    /// `kind answer`: RAM approvals `ID:op:rev:phash`, accepted as one list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approves: Option<Vec<String>>,
    pub digest: String,
}

/// `What` without its digest, in the same field order: the canonical
/// subject the digest covers. A struct (never a JSON map), so the bytes do
/// not depend on serde_json features.
#[derive(Serialize)]
struct Subject<'a> {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pr: &'a Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    base: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    head: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    files: &'a Option<Vec<FileEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    author: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replaces: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_key: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    answers: &'a Option<Vec<answer::Answer>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approves: &'a Option<Vec<String>>,
}

impl What {
    /// Names of the fields present (digest excluded), in canonical order.
    pub fn present(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        let mut add = |on: bool, n: &'static str| {
            if on {
                v.push(n);
            }
        };
        add(self.repo.is_some(), "repo");
        add(self.pr.is_some(), "pr");
        add(self.base.is_some(), "base");
        add(self.head.is_some(), "head");
        add(self.files.is_some(), "files");
        add(self.author.is_some(), "author");
        add(self.replaces.is_some(), "replaces");
        add(self.new_key.is_some(), "new_key");
        add(self.answers.is_some(), "answers");
        add(self.approves.is_some(), "approves");
        v
    }

    /// `sha256:` over the compact JSON of `{"kind": .., <fields but digest>}`.
    /// The kind is inside, so two kinds with equal fields never share a digest.
    pub fn compute_digest(&self, kind: Kind) -> String {
        let s = Subject {
            kind: kind.as_str(),
            repo: &self.repo,
            pr: &self.pr,
            base: &self.base,
            head: &self.head,
            files: &self.files,
            author: &self.author,
            replaces: &self.replaces,
            new_key: &self.new_key,
            answers: &self.answers,
            approves: &self.approves,
        };
        sha256_tag(&serde_json::to_vec(&s).unwrap_or_default())
    }

    /// Set `digest` from the other fields.
    pub fn sealed(mut self, kind: Kind) -> What {
        self.digest = self.compute_digest(kind);
        self
    }

    /// A protected change (kinds `guard` and `miracle`).
    pub fn change(base: &str, head: &str, files: Vec<FileEntry>, kind: Kind) -> What {
        What {
            base: Some(base.into()),
            head: Some(head.into()),
            files: Some(files),
            ..What::default()
        }
        .sealed(kind)
    }

    /// A merge request (D-048): `author` is the builder's key fingerprint
    /// from the commit trailer.
    pub fn merge_request(repo: &str, pr: u64, head: &str, author: &str) -> What {
        What {
            repo: Some(repo.into()),
            pr: Some(pr),
            head: Some(head.into()),
            author: Some(author.into()),
            ..What::default()
        }
        .sealed(Kind::MergeRequest)
    }

    /// A FLYNN KEY replacement (D-043/D-044): the fingerprint it replaces and
    /// the new key's OpenSSH public-key line (`<type> <base64>`, no comment).
    pub fn rotate(replaces: &str, new_key: &str) -> What {
        What {
            replaces: Some(replaces.into()),
            new_key: Some(new_key.into()),
            ..What::default()
        }
        .sealed(Kind::Rotate)
    }

    /// A round of answers and RAM approvals (`kind answer`, D-166 #1).
    pub fn answer(answers: Vec<answer::Answer>, approves: Vec<String>) -> What {
        What {
            answers: Some(answers),
            approves: Some(approves),
            ..What::default()
        }
        .sealed(Kind::Answer)
    }

    fn validate(&self, kind: Kind) -> Result<(), String> {
        let want = kind
            .what_fields()
            .ok_or(format!("kind {} is reserved, not built yet", kind.as_str()))?;
        if self.present() != want {
            return Err(format!(
                "what for kind {} must have exactly the fields {} then digest",
                kind.as_str(),
                want.join(", ")
            ));
        }
        for c in [&self.base, &self.head].into_iter().flatten() {
            if !is_commit(c) {
                return Err("what.base and what.head must be full 40-hex commit ids".into());
            }
        }
        if let Some(files) = &self.files {
            validate_files(files)?;
        }
        if let Some(r) = &self.repo
            && !is_repo(r)
        {
            return Err("what.repo must be OWNER/NAME".into());
        }
        if self.pr == Some(0) {
            return Err("what.pr must be a positive PR number".into());
        }
        for f in [&self.author, &self.replaces].into_iter().flatten() {
            if !is_fingerprint(f) {
                return Err(
                    "what.author and what.replaces must be SHA256: key fingerprints".into(),
                );
            }
        }
        if let Some(k) = &self.new_key {
            let key =
                sshsig::PublicKey::from_openssh(k).map_err(|e| format!("what.new_key: {e}"))?;
            if key.alg != sshsig::ALG_SK || k.split(' ').count() != 2 || !is_printable(k) {
                return Err(
                    "what.new_key must be a security-key P-256 key line with no comment".into(),
                );
            }
            if Some(key.fingerprint()) == self.replaces {
                return Err("what.new_key is the key it replaces".into());
            }
        }
        if let (Some(a), Some(p)) = (&self.answers, &self.approves) {
            answer::validate(a, p)?;
        }
        if self.digest != self.compute_digest(kind) {
            return Err("what.digest does not match the canonical subject".into());
        }
        Ok(())
    }
}

/// The same rules as `flynn-guard/1` file entries: sorted by path with no
/// duplicates, printable ASCII paths, a known mode with a sha256 tag, or
/// `000000` + `deleted`.
pub fn validate_files(files: &[FileEntry]) -> Result<(), String> {
    if files.is_empty() {
        return Err("what.files lists no files".into());
    }
    for w in files.windows(2) {
        if w[0].path.as_bytes() >= w[1].path.as_bytes() {
            return Err("what.files must be sorted by path with no duplicates".into());
        }
    }
    for f in files {
        let ok = if f.new == DELETED {
            f.mode == NULL_MODE
        } else {
            is_sha256_tag(&f.new) && matches!(f.mode.as_str(), "100644" | "100755" | "120000")
        };
        if !ok || f.path.is_empty() || !is_printable(&f.path) {
            return Err(format!("bad file entry for {:?}", f.path));
        }
    }
    Ok(())
}

/// `OWNER/NAME` with GitHub's characters only.
pub fn is_repo(s: &str) -> bool {
    let ok = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    s.split_once('/').is_some_and(|(o, n)| ok(o) && ok(n))
}

/// Printable ASCII (0x20..=0x7e) only: nothing a terminal could act on.
pub fn is_printable(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// `who`: the signing key's fingerprint and the role it is pinned for.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Who {
    pub signer: String,
    pub role: Role,
}

/// `weakening`: information only (D-035). Only guard kinds may set it.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct Weakening {
    pub flag: bool,
    pub reasons: Vec<String>,
}

/// One `grid-approval/1` envelope. Field order is the canonical order.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub format: String,
    pub kind: Kind,
    pub what: What,
    pub scope: String,
    pub who: Who,
    pub policy: BTreeMap<String, String>,
    pub weakening: Weakening,
    pub door: Door,
    pub created: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    pub expires: String,
    pub nonce: String,
}

/// Everything but the time fields and the nonce: what a caller fills in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    pub kind: Kind,
    pub what: What,
    pub scope: String,
    pub who: Who,
    pub policy: BTreeMap<String, String>,
    pub weakening: Weakening,
}

impl Envelope {
    /// Build and validate an envelope created at `created`, valid for `ttl`
    /// seconds. A `rotate` gets `not_before = created + ROTATE_HOLD` (D-044).
    pub fn new(d: Draft, created: i64, ttl: i64, nonce: String) -> Result<Envelope, String> {
        if ttl <= 0 || ttl > MAX_TTL {
            return Err(format!("expiry must be between 1 s and {MAX_TTL} s"));
        }
        let e = Envelope {
            format: FORMAT.into(),
            door: Door::for_kind(d.kind),
            kind: d.kind,
            what: d.what,
            scope: d.scope,
            who: d.who,
            policy: d.policy,
            weakening: d.weakening,
            created: format_utc(created),
            not_before: (d.kind == Kind::Rotate).then(|| format_utc(created + ROTATE_HOLD)),
            expires: format_utc(created + ttl),
            nonce,
        };
        e.validate()?;
        Ok(e)
    }

    /// The canonical text (the signed bytes).
    pub fn to_canonical(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).unwrap_or_default();
        s.push('\n');
        s
    }

    /// Parse and validate; the text must be exactly canonical.
    pub fn parse(text: &str) -> Result<Envelope, String> {
        let e: Envelope =
            serde_json::from_str(text).map_err(|e| format!("not a {FORMAT} envelope: {e}"))?;
        e.validate()?;
        if e.to_canonical() != text {
            return Err("envelope is not in canonical form".into());
        }
        Ok(e)
    }

    pub fn created_unix(&self) -> i64 {
        parse_utc(&self.created).unwrap_or(i64::MAX)
    }

    pub fn expires_unix(&self) -> i64 {
        parse_utc(&self.expires).unwrap_or(i64::MIN)
    }

    /// `not_before` (rotate), else `created`.
    pub fn not_before_unix(&self) -> i64 {
        match &self.not_before {
            Some(t) => parse_utc(t).unwrap_or(i64::MAX),
            None => self.created_unix(),
        }
    }

    /// Structure only (no time-of-check, no signature).
    pub fn validate(&self) -> Result<(), String> {
        if self.format != FORMAT {
            return Err(format!("format must be {FORMAT}"));
        }
        self.what.validate(self.kind)?;
        if self.scope.is_empty() || self.scope.len() > TEXT_MAX || !is_scope(&self.scope) {
            return Err("scope must be OWNER/NAME or a short name ([A-Za-z0-9._-])".into());
        }
        if !is_fingerprint(&self.who.signer) {
            return Err("who.signer must be a SHA256: key fingerprint".into());
        }
        for (k, v) in &self.policy {
            if !POLICY_NAMES.contains(&k.as_str()) {
                return Err(format!(
                    "unknown policy name {:?}",
                    crate::util::clean(k, 40)
                ));
            }
            if !is_sha256_tag(v) {
                return Err(format!("policy {k} must be sha256:<hex>"));
            }
        }
        if self.kind == Kind::Answer && !self.policy.is_empty() {
            return Err("an answer envelope names no rule set (policy must be empty)".into());
        }
        let guard_kind = matches!(self.kind, Kind::Guard | Kind::Miracle);
        if guard_kind && !self.policy.contains_key("protected-paths") {
            return Err("a guard or miracle envelope must name policy protected-paths".into());
        }
        let w = &self.weakening;
        if w.flag == w.reasons.is_empty() {
            return Err("weakening flag disagrees with its reasons".into());
        }
        if w.flag && !guard_kind {
            return Err("only guard and miracle envelopes carry weakening".into());
        }
        if w.reasons
            .iter()
            .any(|r| r.is_empty() || r.len() > TEXT_MAX || !is_printable(r))
        {
            return Err("weakening reasons must be printable ASCII, 1..=300 chars".into());
        }
        if !is_hex(&self.nonce, 32) {
            return Err("nonce must be 32 lowercase hex characters".into());
        }
        let (c, e) = (parse_utc(&self.created)?, parse_utc(&self.expires)?);
        if e <= c || e - c > MAX_TTL {
            return Err(format!(
                "expires must be after created and at most {} days later",
                MAX_TTL / 86_400
            ));
        }
        match (&self.not_before, self.kind) {
            (None, Kind::Rotate) => return Err("a rotate envelope needs not_before".into()),
            (Some(_), k) if k != Kind::Rotate => {
                return Err("not_before is only for rotate envelopes".into());
            }
            (Some(nb), _) => {
                let nb = parse_utc(nb)?;
                if nb - c < ROTATE_HOLD {
                    return Err("not_before must be at least 24 h after created (D-044)".into());
                }
                if nb >= e {
                    return Err("not_before must be before expires".into());
                }
            }
            (None, _) => {}
        }
        Ok(())
    }

    /// The D-045 code phrase of this envelope's canonical bytes.
    pub fn code_phrase(&self) -> String {
        phrase::code_phrase(self.to_canonical().as_bytes())
    }
}

/// `OWNER/NAME`, or one short name such as `arcade`.
fn is_scope(s: &str) -> bool {
    let word = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    is_repo(s) || word(s)
}
