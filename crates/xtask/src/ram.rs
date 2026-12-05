//! `xtask ram-check`: the RAM ledger as plain files (stage 2, D-164).
//!
//! The format, the lifecycle and every rule id are specified in
//! `docs/ram.md`. In short: one canonical file per record under `ram/`,
//! named `<seq:06>-<ID>.ram`; records are shaped like the ledger envelope
//! (kind numbers 1 to 5, `phash`, `prev`, domain-tagged SHA-256) and form
//! one gap-free hash chain. A replay computes each ID's state; no record
//! stores one. Proposing is free; every other change names a CARD record and
//! goes through the [`CardVerifier`] hook (`crate::ramcard`, slice S5).
//!
//! Watch-only: the judge does not run this yet (D-164 #4).

use crate::util::{parse_utc, truncate};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const PARSE: &str = "ram-parse";
pub const CANONICAL: &str = "ram-canonical";
pub const APPEND_ONLY: &str = "ram-append-only";
pub const CHAIN: &str = "ram-chain";
pub const TEXT_REV: &str = "ram-text-rev";
pub const TEXT_PUBLIC: &str = "ram-text-public";
pub const ID_REUSED: &str = "ram-id-reused";
pub const LIFECYCLE: &str = "ram-lifecycle";
pub const CARD: &str = "ram-card";
pub const CARD_UNVERIFIED: &str = "ram-card-unverified";
pub const REQ_UNTESTED: &str = "ram-p1-req-untested";
pub const MISSING_ID: &str = "ram-p1-missing-id";
pub const REQ_DELETED: &str = "ram-p1-req-deleted";
pub const IDEA_ORPHAN: &str = "ram-p2-idea-orphan";
pub const DEFERRED_STALE: &str = "ram-p2-deferred-stale";
pub const HEAD_RULE: &str = "ram-head";

/// `ram/HEAD`: the last seq and the chain head, so that two PRs appending
/// at once collide in git and a checkpoint (BEACON) has one line to copy.
pub const HEAD: &str = "HEAD";

const TAG_PAYLOAD: &[u8] = b"grid/payload/1";
const TAG_CHAIN: &[u8] = b"grid/disc/1";
const TAG_TEXT: &[u8] = b"grid/ram/text/1";
const TAG_STREAM: &[u8] = b"grid/ram/stream/1";
const MAX_FILE: usize = 65_536;
const MAX_TEXT: usize = 4096;
const MAX_LINE: usize = 200;
const MAX_SEQ: u64 = 999_999;
/// Entries `read_dir` accepts: every seq, HEAD, and one more to refuse.
pub const MAX_FILES: usize = 1_000_001;
const LABEL_AI: u8 = 1;
const LABEL_JOSHUA: u8 = 4;

/// A 32-byte SHA-256 value.
pub type Hash = [u8; 32];

pub fn hex(h: &Hash) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// 64 hex digits (either case: upper case parses and then fails the
/// canonical check).
pub fn parse_hex(s: &str) -> Option<Hash> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn tagged(tag: &[u8], bytes: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(bytes);
    h.finalize().into()
}

/// `text-sha256` (D-072).
pub fn text_hash(text: &str) -> Hash {
    tagged(TAG_TEXT, text.as_bytes())
}

/// The envelope `stream` of an ID: the first 8 bytes of its tagged hash.
pub fn stream_of(id: &str) -> u64 {
    let h = tagged(TAG_STREAM, id.as_bytes());
    let mut b = [0u8; 8];
    b.copy_from_slice(&h[..8]);
    u64::from_be_bytes(b)
}

// ---------------------------------------------------------------------------
// Kinds, ops, states
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Idea,
    Req,
    Card,
    Test,
    Reg,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Idea, Kind::Req, Kind::Card, Kind::Test, Kind::Reg];

    /// The ledger-envelope kind number (0 stays the batch seal).
    pub fn number(self) -> u16 {
        match self {
            Kind::Idea => 1,
            Kind::Req => 2,
            Kind::Card => 3,
            Kind::Test => 4,
            Kind::Reg => 5,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Idea => "IDEA",
            Kind::Req => "REQ",
            Kind::Card => "CARD",
            Kind::Test => "TEST",
            Kind::Reg => "REG",
        }
    }

    pub fn from_number(n: u16) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.number() == n)
    }

    pub fn from_name(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == s)
    }

    /// The ops this kind allows at all (docs/ram.md section 4).
    pub fn allows(self, op: Op) -> bool {
        match self {
            Kind::Idea | Kind::Req => true,
            Kind::Test => matches!(op, Op::Propose | Op::Revise | Op::Accept | Op::Tombstone),
            Kind::Reg => matches!(op, Op::Propose | Op::Revise | Op::Accept),
            Kind::Card => op == Op::Propose,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Op {
    Propose,
    Revise,
    Accept,
    Defer,
    Reject,
    Merge,
    Split,
    Tombstone,
}

impl Op {
    pub const ALL: [Op; 8] = [
        Op::Propose,
        Op::Revise,
        Op::Accept,
        Op::Defer,
        Op::Reject,
        Op::Merge,
        Op::Split,
        Op::Tombstone,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Op::Propose => "propose",
            Op::Revise => "revise",
            Op::Accept => "accept",
            Op::Defer => "defer",
            Op::Reject => "reject",
            Op::Merge => "merge",
            Op::Split => "split",
            Op::Tombstone => "tombstone",
        }
    }

    pub fn from_name(s: &str) -> Option<Op> {
        Op::ALL.into_iter().find(|o| o.name() == s)
    }

    /// The ops whose record carries a text (a new revision).
    pub fn has_text(self) -> bool {
        matches!(self, Op::Propose | Op::Revise | Op::Split)
    }

    /// The ops that create an ID.
    pub fn creates(self) -> bool {
        matches!(self, Op::Propose | Op::Split)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Proposed,
    Accepted,
    Deferred,
    Rejected,
    MergedInto,
    Tombstoned,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Proposed => "proposed",
            State::Accepted => "accepted",
            State::Deferred => "deferred",
            State::Rejected => "rejected",
            State::MergedInto => "merged-into",
            State::Tombstoned => "tombstoned",
        }
    }

    pub fn is_live(self) -> bool {
        matches!(self, State::Proposed | State::Accepted | State::Deferred)
    }
}

/// A legal move: the state after it and whether it needs a card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Move {
    pub to: State,
    pub card: bool,
}

/// The lifecycle table (docs/ram.md section 4). `from` is `None` for an ID
/// no record has created yet. `Err` = an illegal move, with the reason.
pub fn transition(kind: Kind, from: Option<State>, op: Op) -> Result<Move, String> {
    if !kind.allows(op) {
        return Err(format!("a {} never takes op {}", kind.name(), op.name()));
    }
    use State as S;
    let mv = |to, card| Ok(Move { to, card });
    match (from, op) {
        (None, Op::Propose) => mv(S::Proposed, false),
        (None, Op::Split) => mv(S::Deferred, true),
        (None, _) => Err(format!("op {} on an ID that does not exist", op.name())),
        (Some(_), Op::Propose | Op::Split) => Err("the ID already exists".into()),
        (Some(S::Proposed), Op::Revise) => mv(S::Proposed, false),
        (Some(s @ (S::Accepted | S::Deferred)), Op::Revise) => mv(s, true),
        (Some(S::Proposed | S::Deferred), Op::Accept) => mv(S::Accepted, true),
        (Some(S::Proposed | S::Accepted | S::Deferred), Op::Defer) => mv(S::Deferred, true),
        (Some(S::Proposed | S::Deferred), Op::Reject) => mv(S::Rejected, true),
        (Some(S::Proposed | S::Accepted | S::Deferred), Op::Merge) => mv(S::MergedInto, true),
        (Some(s), Op::Tombstone) if s != S::Tombstoned => mv(S::Tombstoned, true),
        (Some(s), _) => Err(format!("op {} is illegal from {}", op.name(), s.name())),
    }
}

// ---------------------------------------------------------------------------
// IDs and other tokens
// ---------------------------------------------------------------------------

/// `<KIND>-<AREA>-<NNNN>`: the kind, or `None` if `s` is no ID.
pub fn id_kind(s: &str) -> Option<Kind> {
    let mut parts = s.split('-');
    let (k, area, num) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let kind = Kind::from_name(k)?;
    let area_ok = (2..=12).contains(&area.len())
        && area.as_bytes()[0].is_ascii_uppercase()
        && area
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    let num_ok = num.len() == 4 && num.bytes().all(|b| b.is_ascii_digit()) && num != "0000";
    (area_ok && num_ok).then_some(kind)
}

/// `D-NNN` (3 or 4 digits).
pub fn is_decision(s: &str) -> bool {
    s.strip_prefix("D-")
        .is_some_and(|n| (3..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// A decision or an utterance id (`U-` plus 1 to 64 of `a-z0-9`).
pub fn is_source(s: &str) -> bool {
    is_decision(s)
        || s.strip_prefix("U-").is_some_and(|u| {
            (1..=64).contains(&u.len())
                && u.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// A positive decimal number. Leading zeros parse (and then fail the
/// canonical check); signs and anything else do not.
fn parse_num<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `ID@rev` with a REQ ID and rev >= 1.
pub fn parse_cover(s: &str) -> Option<(String, u32)> {
    let (id, rev) = s.split_once('@')?;
    let rev: u32 = parse_num(rev)?;
    (id_kind(id) == Some(Kind::Req) && rev >= 1).then(|| (id.to_string(), rev))
}

/// `ID:op:rev:phash` with rev >= 1 and the approved record's payload hash
/// (64 lowercase hex): the card approves that exact content.
pub fn parse_approval(s: &str) -> Option<(String, Op, u32, Hash)> {
    let mut it = s.split(':');
    let (id, op, rev, ph) = (it.next()?, it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || id_kind(id).is_none() || ph.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let rev: u32 = parse_num(rev)?;
    (rev >= 1).then_some((id.to_string(), Op::from_name(op)?, rev, parse_hex(ph)?))
}

/// `YYYY-MM-DD`, a real calendar date.
pub fn is_date(s: &str) -> bool {
    s.len() == 10 && parse_utc(&format!("{s}T00:00:00Z")).is_ok()
}

fn is_test_path(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LINE
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:./-".contains(&b))
}

/// D-076 guard for a text or a reason: printable ASCII lines without
/// trailing spaces and no run of five or more digits. The privacy gate
/// stays the authority; this only catches the obvious.
pub fn public_problem(s: &str) -> Option<String> {
    if let Some(b) = s
        .bytes()
        .find(|&b| b != b'\n' && !(0x20..=0x7e).contains(&b))
    {
        return Some(format!("byte 0x{b:02x} is not printable ASCII"));
    }
    if s.lines().any(|l| l.ends_with(' ')) {
        return Some("a line ends with a space".into());
    }
    let mut run = 0;
    for b in s.bytes() {
        run = if b.is_ascii_digit() { run + 1 } else { 0 };
        if run >= 5 {
            return Some(
                "a run of five or more digits (amounts and numbers stay out, D-076)".into(),
            );
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// One record: the stored envelope fields and the payload fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub v: u8,
    pub seq: u64,
    pub kind: Kind,
    pub sv: u16,
    pub sver: u32,
    pub prev: Hash,
    pub phash: Hash,
    pub id: String,
    pub op: Op,
    pub rev: u32,
    pub source: Vec<String>,
    pub from: Vec<String>,
    pub split_from: Option<String>,
    pub into: Option<String>,
    pub covers: Vec<String>,
    pub test: Option<String>,
    pub reason: Option<String>,
    pub review: Option<String>,
    pub decision: Option<String>,
    pub card: Option<String>,
    pub envelope: Option<Hash>,
    pub approves: Vec<String>,
    pub text_sha256: Option<Hash>,
    pub text: Option<String>,
}

const HEADER: [&str; 7] = ["v", "seq", "kind", "sv", "sver", "prev", "phash"];
const FIELDS: [&str; 16] = [
    "id",
    "op",
    "rev",
    "source",
    "from",
    "split-from",
    "into",
    "covers",
    "test",
    "reason",
    "review",
    "decision",
    "card",
    "envelope",
    "approves",
    "text-sha256",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    Required,
    Optional,
    Forbidden,
}

/// Which optional payload fields a record of this kind and op may carry
/// (`id`, `op` and `rev` are always required; `text-sha256` goes with the
/// text). docs/ram.md sections 4 and 6.
pub fn need(kind: Kind, op: Op, field: &str) -> Need {
    use Need::*;
    let kind_field = |f: &str| match (kind, f) {
        (Kind::Idea, "source") | (Kind::Req, "source") => Required,
        (Kind::Req, "from") => Optional,
        (Kind::Test, "covers" | "test") => Required,
        (Kind::Reg, "source" | "test") => Optional,
        (Kind::Card, "envelope" | "approves") => Required,
        _ => Forbidden,
    };
    match field {
        "source" | "from" | "covers" | "test" | "envelope" | "approves" => {
            if op.has_text() {
                kind_field(field)
            } else {
                Forbidden
            }
        }
        "split-from" => {
            if op == Op::Split {
                Required
            } else {
                Forbidden
            }
        }
        "into" => {
            if op == Op::Merge {
                Required
            } else {
                Forbidden
            }
        }
        "reason" => match op {
            Op::Defer | Op::Split => Required,
            Op::Reject => Optional,
            _ => Forbidden,
        },
        "review" => {
            if matches!(op, Op::Defer | Op::Split) {
                Required
            } else {
                Forbidden
            }
        }
        "decision" => {
            if op == Op::Tombstone {
                Required
            } else {
                Forbidden
            }
        }
        "card" => match op {
            Op::Propose => Forbidden,
            Op::Revise => Optional,
            _ => Required,
        },
        _ => Forbidden,
    }
}

fn list(v: &[String]) -> String {
    v.join(" ")
}

impl Record {
    /// The payload bytes as text: every byte after the header's empty line.
    pub fn payload(&self) -> String {
        let mut out = String::new();
        let mut put = |k: &str, v: &str| {
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
            out.push('\n');
        };
        put("id", &self.id);
        put("op", self.op.name());
        put("rev", &self.rev.to_string());
        let opt = |v: &Option<String>| v.clone();
        let fields: [(&str, Option<String>); 13] = [
            (
                "source",
                (!self.source.is_empty()).then(|| list(&self.source)),
            ),
            ("from", (!self.from.is_empty()).then(|| list(&self.from))),
            ("split-from", opt(&self.split_from)),
            ("into", opt(&self.into)),
            (
                "covers",
                (!self.covers.is_empty()).then(|| list(&self.covers)),
            ),
            ("test", opt(&self.test)),
            ("reason", opt(&self.reason)),
            ("review", opt(&self.review)),
            ("decision", opt(&self.decision)),
            ("card", opt(&self.card)),
            ("envelope", self.envelope.as_ref().map(hex)),
            (
                "approves",
                (!self.approves.is_empty()).then(|| list(&self.approves)),
            ),
            ("text-sha256", self.text_sha256.as_ref().map(hex)),
        ];
        for (k, v) in fields {
            if let Some(v) = v {
                put(k, &v);
            }
        }
        if let Some(t) = &self.text {
            out.push('\n');
            out.push_str(t);
        }
        out
    }

    /// The canonical file bytes.
    pub fn render(&self) -> String {
        format!(
            "v: {}\nseq: {}\nkind: {}\nsv: {}\nsver: {}\nprev: {}\nphash: {}\n\n{}",
            self.v,
            self.seq,
            self.kind.number(),
            self.sv,
            self.sver,
            hex(&self.prev),
            hex(&self.phash),
            self.payload()
        )
    }

    /// The ledger-envelope chain hash: the 105-byte header (big-endian, the
    /// field order of ledger-envelope.md section 1) plus `basis` if any.
    pub fn chain_hash(&self, basis: Option<&Hash>) -> Hash {
        let payload = self.payload();
        let mut b = Vec::with_capacity(137);
        b.push(self.v);
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes()); // epoch
        b.extend_from_slice(&0i64.to_be_bytes()); // t: RAM has no clock
        b.extend_from_slice(&self.kind.number().to_be_bytes());
        b.extend_from_slice(&self.sv.to_be_bytes());
        b.extend_from_slice(&stream_of(&self.id).to_be_bytes());
        b.extend_from_slice(&self.sver.to_be_bytes());
        b.push(if basis.is_some() {
            LABEL_JOSHUA
        } else {
            LABEL_AI
        });
        b.push(u8::from(basis.is_some())); // flags: b0 = basis present
        b.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        b.extend_from_slice(&self.phash);
        b.extend_from_slice(&self.prev);
        if let Some(x) = basis {
            b.extend_from_slice(x);
        }
        tagged(TAG_CHAIN, &b)
    }

    /// The payload hash this record should carry.
    pub fn payload_hash(&self) -> Hash {
        tagged(TAG_PAYLOAD, self.payload().as_bytes())
    }
}

fn split_kv(line: &str) -> Option<(&str, &str)> {
    line.split_once(": ")
}

fn words(v: &str) -> Vec<String> {
    v.split(' ')
        .filter(|w| !w.is_empty())
        .map(String::from)
        .collect()
}

/// Parse one record file. Accepts some non-canonical spellings (unsorted
/// lists, leading zeros, upper-case hex) so that the caller can report them
/// as `ram-canonical`; everything else malformed is an error (`ram-parse`).
pub fn parse(bytes: &[u8]) -> Result<Record, String> {
    if bytes.len() > MAX_FILE {
        return Err(format!("larger than {MAX_FILE} bytes"));
    }
    let s = std::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_string())?;
    let (head, rest) = s
        .split_once("\n\n")
        .ok_or("no empty line after the header")?;
    let mut hv: Vec<&str> = vec![];
    let hlines: Vec<&str> = head.split('\n').collect();
    if hlines.len() != HEADER.len() {
        return Err(format!(
            "the header has {} lines, want {}",
            hlines.len(),
            HEADER.len()
        ));
    }
    for (l, want) in hlines.iter().zip(HEADER) {
        match split_kv(l) {
            Some((k, v)) if k == want => hv.push(v),
            _ => return Err(format!("header line {:?}, want {want:?}", truncate(l, 60))),
        }
    }
    let bad = |k: &str, v: &str| format!("bad {k}: {:?}", truncate(v, 80));
    let v: u8 = parse_num(hv[0])
        .filter(|&v| v == 1)
        .ok_or_else(|| bad("v", hv[0]))?;
    let seq: u64 = parse_num(hv[1])
        .filter(|&n| n <= MAX_SEQ)
        .ok_or_else(|| bad("seq", hv[1]))?;
    let kind = parse_num(hv[2])
        .and_then(Kind::from_number)
        .ok_or_else(|| bad("kind", hv[2]))?;
    let sv: u16 = parse_num(hv[3])
        .filter(|&n| n == 1)
        .ok_or_else(|| bad("sv", hv[3]))?;
    let sver: u32 = parse_num(hv[4])
        .filter(|&n| n >= 1)
        .ok_or_else(|| bad("sver", hv[4]))?;
    let prev = parse_hex(hv[5]).ok_or_else(|| bad("prev", hv[5]))?;
    let phash = parse_hex(hv[6]).ok_or_else(|| bad("phash", hv[6]))?;

    // Payload fields, then (for text-bearing ops) an empty line and the text.
    let (fields, text) = match rest.split_once("\n\n") {
        Some((f, t)) => (f, Some(t.to_string())),
        None => (
            rest.strip_suffix('\n')
                .ok_or("the payload does not end with a newline")?,
            None,
        ),
    };
    let mut got: BTreeMap<&str, &str> = BTreeMap::new();
    let mut last = 0usize;
    for l in fields.split('\n') {
        if let Some(b) = l.bytes().find(|b| !(0x20..=0x7e).contains(b)) {
            return Err(format!("byte 0x{b:02x} in a field line"));
        }
        let (k, val) =
            split_kv(l).ok_or_else(|| format!("not a field line: {:?}", truncate(l, 60)))?;
        let pos = FIELDS
            .iter()
            .position(|f| *f == k)
            .ok_or_else(|| format!("unknown field {:?}", truncate(k, 40)))?;
        if pos < last || got.contains_key(k) {
            return Err(format!("field {k} out of order or repeated"));
        }
        last = pos;
        got.insert(FIELDS[pos], val);
    }
    let take = |k: &str| got.get(k).copied();
    let id = take("id").ok_or("missing field id")?.to_string();
    if id_kind(&id).is_none() {
        return Err(bad("id", &id));
    }
    let op = take("op")
        .and_then(Op::from_name)
        .ok_or("missing or bad field op")?;
    let rev: u32 = take("rev")
        .and_then(parse_num)
        .filter(|&r| r >= 1)
        .ok_or("missing or bad field rev")?;
    for f in &FIELDS[3..15] {
        let n = need(kind, op, f);
        match (n, take(f)) {
            (Need::Required, None) => {
                return Err(format!("{} {} needs field {f}", kind.name(), op.name()));
            }
            (Need::Forbidden, Some(_)) => {
                return Err(format!(
                    "{} {} may not carry field {f}",
                    kind.name(),
                    op.name()
                ));
            }
            _ => {}
        }
    }
    match (op.has_text(), take("text-sha256"), &text) {
        (true, Some(_), Some(_)) | (false, None, None) => {}
        (true, _, _) => return Err(format!("op {} needs text-sha256 and a text", op.name())),
        (false, _, _) => return Err(format!("op {} carries no text", op.name())),
    }
    let list_of = |k: &str, ok: &dyn Fn(&str) -> bool| -> Result<Vec<String>, String> {
        let Some(v) = take(k) else { return Ok(vec![]) };
        let w = words(v);
        if w.is_empty() {
            return Err(format!("field {k} is empty"));
        }
        match w.iter().find(|x| !ok(x)) {
            Some(x) => Err(bad(k, x)),
            None => Ok(w),
        }
    };
    let one = |k: &str, ok: &dyn Fn(&str) -> bool| -> Result<Option<String>, String> {
        match take(k) {
            None => Ok(None),
            Some(v) if ok(v) => Ok(Some(v.to_string())),
            Some(v) => Err(bad(k, v)),
        }
    };
    let hash_field = |k: &str| -> Result<Option<Hash>, String> {
        take(k)
            .map(|v| parse_hex(v).ok_or_else(|| bad(k, v)))
            .transpose()
    };
    let same_kind = |s: &str| id_kind(s) == Some(kind);
    let line_ok = |s: &str| !s.is_empty() && s.len() <= MAX_LINE && s.trim() == s;
    Ok(Record {
        v,
        seq,
        kind,
        sv,
        sver,
        prev,
        phash,
        op,
        rev,
        source: list_of("source", &is_source)?,
        from: list_of("from", &|s| id_kind(s) == Some(Kind::Idea))?,
        split_from: one("split-from", &same_kind)?,
        into: one("into", &same_kind)?,
        covers: list_of("covers", &|s| parse_cover(s).is_some())?,
        test: one("test", &is_test_path)?,
        reason: one("reason", &line_ok)?,
        review: one("review", &is_date)?,
        decision: one("decision", &is_decision)?,
        card: one("card", &|s| id_kind(s) == Some(Kind::Card))?,
        envelope: hash_field("envelope")?,
        approves: list_of("approves", &|s| parse_approval(s).is_some())?,
        text_sha256: hash_field("text-sha256")?,
        text,
        id,
    })
}

/// The canonical form of a parsed record: lists sorted and de-duplicated.
pub fn canonical(r: &Record) -> Record {
    let mut c = r.clone();
    for l in [&mut c.source, &mut c.from, &mut c.covers, &mut c.approves] {
        l.sort();
        l.dedup();
    }
    c
}

/// `<seq:06>-<ID>.ram` -> (seq, ID).
pub fn parse_file_name(name: &str) -> Option<(u64, String)> {
    let stem = name.strip_suffix(".ram")?;
    let (seq, id) = stem.split_once('-')?;
    if seq.len() != 6 || id_kind(id).is_none() {
        return None;
    }
    Some((parse_num(seq)?, id.to_string()))
}

// ---------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------

/// One finding: a rule id, the file it is about and a plain message.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub rule: &'static str,
    pub file: String,
    pub msg: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ram/{}: {}", self.rule, self.file, self.msg)
    }
}

/// The hook that checks the signed approval envelope behind a CARD record
/// (`envelope`) for one record it approves (`approval` is the
/// `ID:op:rev:phash` item the record matched). `in_base`: the record is in
/// the base (checked again only with `--reverify-all`), not new in the PR.
pub trait CardVerifier {
    fn verify(
        &self,
        card: &Record,
        record: &Record,
        approval: &str,
        in_base: bool,
    ) -> Result<(), String>;
}

/// Whether a record's card is verified, and as what.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verify {
    /// A base record without `--reverify-all`: not verified.
    No,
    /// A base record under `--reverify-all`.
    Base,
    /// A record new in the PR.
    New,
}

/// The verifier while no `grid-approval` key is pinned: no card is trusted
/// and only proposals can pass (`crate::ramcard` is the real one).
pub struct NoVerifierYet;

impl CardVerifier for NoVerifierYet {
    fn verify(&self, card: &Record, record: &Record, _: &str, _: bool) -> Result<(), String> {
        Err(format!(
            "{} for {} {} rev {}: no grid-approval key is pinned, so no card is trusted",
            card.id,
            record.id,
            record.op.name(),
            record.rev
        ))
    }
}

/// What a replay knows about one ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub kind: Kind,
    pub state: State,
    pub rev: u32,
    pub text_hash: Hash,
    pub from: Vec<String>,
    pub covers: Vec<String>,
    pub test: Option<String>,
    pub reason: Option<String>,
    pub review: Option<String>,
    /// Index of the creating record (for a CARD: the record to verify).
    pub created: usize,
}

#[derive(Debug, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// Every deferred item, with its reason and review date (D-108).
    pub deferred: Vec<String>,
    /// Proposed IDEAs still waiting for a decision.
    pub waiting: Vec<String>,
    pub records: usize,
    pub items: BTreeMap<String, Item>,
}

impl Report {
    fn add(&mut self, rule: &'static str, file: &str, msg: impl Into<String>) {
        self.findings.push(Finding {
            rule,
            file: file.to_string(),
            msg: msg.into(),
        });
    }
}

/// How to run the check.
#[derive(Clone, Copy, Debug)]
pub struct Options<'a> {
    /// YYYY-MM-DD, for review dates.
    pub today: &'a str,
    /// Verify the card of every carded record, base records included (for
    /// when the check turns blocking); otherwise only the PR's new ones.
    pub reverify_all: bool,
}

/// The text of `ram/HEAD` for a chain whose last record is `seq` with chain
/// hash `head`.
pub fn head_text(seq: u64, head: &Hash) -> String {
    format!("seq: {seq}\nhead: {}\n", hex(head))
}

/// Check the PR's `ram/` files (`head`, name -> bytes) against the base's.
pub fn check(
    head: &BTreeMap<String, Vec<u8>>,
    base: &BTreeMap<String, Vec<u8>>,
    opts: Options<'_>,
    verifier: &dyn CardVerifier,
) -> Report {
    let mut rep = Report::default();
    // Append-only: every base record stays, byte for byte. HEAD moves.
    for (name, bytes) in base.iter().filter(|(n, _)| *n != HEAD) {
        match head.get(name) {
            None => rep.add(APPEND_ONLY, name, "a base record was removed"),
            Some(b) if b != bytes => rep.add(APPEND_ONLY, name, "a base record was changed"),
            Some(_) => {}
        }
    }
    let ids = |m: &BTreeMap<String, Vec<u8>>| -> BTreeSet<String> {
        m.keys()
            .filter_map(|n| parse_file_name(n))
            .map(|(_, id)| id)
            .collect()
    };
    for id in ids(base).difference(&ids(head)) {
        rep.add(
            REQ_DELETED,
            id,
            "an ID in the base is gone; only a carded tombstone retires an ID",
        );
    }

    // Parse every file; a broken file stops the replay (its chain is unknown).
    let mut records: Vec<(String, Record)> = vec![];
    let mut broken = false;
    for (name, bytes) in head.iter().filter(|(n, _)| *n != HEAD) {
        let Some((seq, id)) = parse_file_name(name) else {
            rep.add(PARSE, name, "not a record file name (<seq:06>-<ID>.ram)");
            broken = true;
            continue;
        };
        match parse(bytes) {
            Err(e) => {
                rep.add(PARSE, name, e);
                broken = true;
            }
            Ok(r) => {
                if r.seq != seq || r.id != id {
                    rep.add(
                        PARSE,
                        name,
                        format!("the file name does not match seq {} and id {}", r.seq, r.id),
                    );
                    broken = true;
                }
                let c = canonical(&r);
                if c.render().as_bytes() != bytes.as_slice() {
                    rep.add(
                        CANONICAL,
                        name,
                        "not in canonical form (docs/ram.md section 2)",
                    );
                }
                records.push((name.clone(), c));
            }
        }
    }
    rep.records = records.len();
    if broken {
        return rep;
    }
    records.sort_by_key(|(_, r)| r.seq);
    let last = replay(&mut rep, &records, base, opts, verifier);
    // ram/HEAD names the last record and the chain head.
    let want = records
        .last()
        .map(|(_, r)| head_text(r.seq, &last).into_bytes());
    match (head.get(HEAD), want) {
        (None, None) => {}
        (Some(_), None) => rep.add(HEAD_RULE, HEAD, "there are no records, so there is no HEAD"),
        (None, Some(_)) => rep.add(
            HEAD_RULE,
            HEAD,
            "missing: it names the last seq and the chain head",
        ),
        (Some(got), Some(w)) if *got != w => rep.add(
            HEAD_RULE,
            HEAD,
            format!(
                "does not name the last record and chain head: want {:?}",
                String::from_utf8_lossy(&w)
            ),
        ),
        (Some(_), Some(_)) => {}
    }
    final_checks(&mut rep, opts.today);
    rep
}

/// What the replay has seen: envelope digests (one CARD each) and the
/// approvals already used, keyed by envelope digest.
#[derive(Default)]
struct Seen {
    envelopes: BTreeMap<Hash, String>,
    approvals: BTreeSet<(Hash, String)>,
}

/// Replay the chain; returns the chain hash of the last record.
fn replay(
    rep: &mut Report,
    records: &[(String, Record)],
    base: &BTreeMap<String, Vec<u8>>,
    opts: Options<'_>,
    verifier: &dyn CardVerifier,
) -> Hash {
    let mut prev = [0u8; 32];
    let mut seen = Seen::default();
    let mut count: BTreeMap<&str, u32> = BTreeMap::new();
    for (i, (name, r)) in records.iter().enumerate() {
        // Chain.
        if r.seq != i as u64 {
            rep.add(
                CHAIN,
                name,
                format!("seq {} where {i} is next (gap or repeat)", r.seq),
            );
        }
        if r.prev != prev {
            rep.add(
                CHAIN,
                name,
                "prev is not the chain hash of the record before",
            );
        }
        if r.phash != r.payload_hash() {
            rep.add(CHAIN, name, "phash does not match the payload");
        }
        if id_kind(&r.id) != Some(r.kind) {
            rep.add(
                CHAIN,
                name,
                format!("kind {} does not match the ID", r.kind.number()),
            );
        }
        let n = count.entry(r.id.as_str()).or_insert(0);
        *n += 1;
        let want_sver = *n;
        if r.sver != want_sver {
            rep.add(
                CHAIN,
                name,
                format!("sver {} where {want_sver} is next", r.sver),
            );
        }
        let basis = r
            .card
            .as_ref()
            .and_then(|c| rep.items.get(c))
            .and_then(|c| records[c.created].1.envelope);
        prev = r.chain_hash(basis.as_ref());
        let cur = rep.items.get(&r.id).cloned();
        let verify = match (base.contains_key(name), opts.reverify_all) {
            (false, _) => Verify::New,
            (true, true) => Verify::Base,
            (true, false) => Verify::No,
        };
        apply(rep, records, i, cur, &mut seen, verify, verifier);
    }
    prev
}

/// Text, rev, lifecycle, references and card for record `i`; on success the
/// item's state moves.
fn apply(
    rep: &mut Report,
    records: &[(String, Record)],
    i: usize,
    cur: Option<Item>,
    seen: &mut Seen,
    verify: Verify,
    verifier: &dyn CardVerifier,
) {
    let (name, r) = (&records[i].0, &records[i].1);
    let mut ok = true;
    // Text and rev (D-072).
    if let (Some(t), Some(h)) = (&r.text, &r.text_sha256) {
        if text_hash(t) != *h {
            rep.add(TEXT_REV, name, "text-sha256 does not match the text");
            ok = false;
        }
        let limit = (t.len() > MAX_TEXT).then(|| format!("text longer than {MAX_TEXT} bytes"));
        let shape =
            (t.is_empty() || t.starts_with('\n') || !t.ends_with('\n') || t.ends_with("\n\n"))
                .then(|| "text must be non-empty lines ending in one newline".to_string());
        if let Some(p) = limit.or(shape).or_else(|| public_problem(t)) {
            rep.add(TEXT_PUBLIC, name, p);
            ok = false;
        }
    }
    if let Some(p) = r.reason.as_deref().and_then(public_problem) {
        rep.add(TEXT_PUBLIC, name, format!("reason: {p}"));
        ok = false;
    }
    let want_rev = match (&cur, r.op) {
        (_, Op::Propose | Op::Split) | (None, _) => 1,
        (Some(c), Op::Revise) => c.rev + 1,
        (Some(c), _) => c.rev,
    };
    if r.rev != want_rev {
        let msg = match (&cur, r.op) {
            (Some(c), Op::Revise) if r.rev == c.rev => "rewording without a rev bump".to_string(),
            _ => format!("rev {} where {want_rev} is required", r.rev),
        };
        rep.add(TEXT_REV, name, msg);
        ok = false;
    }
    if let (Some(c), Op::Revise, Some(h)) = (&cur, r.op, &r.text_sha256)
        && *h == c.text_hash
    {
        rep.add(TEXT_REV, name, "a revise must change the text");
        ok = false;
    }
    // Lifecycle.
    if r.op.creates() && cur.is_some() {
        rep.add(
            ID_REUSED,
            name,
            format!("{} already exists; IDs are never reused", r.id),
        );
        return;
    }
    let mv = match transition(r.kind, cur.as_ref().map(|c| c.state), r.op) {
        Ok(m) => m,
        Err(e) => {
            rep.add(LIFECYCLE, name, e);
            return;
        }
    };
    // No replay: one envelope digest, one CARD.
    if let Some(env) = r.envelope {
        if let Some(other) = seen.envelopes.get(&env) {
            rep.add(
                CARD,
                name,
                format!("envelope digest already used by {other}; an envelope backs one CARD"),
            );
            ok = false;
        } else {
            seen.envelopes.insert(env, r.id.clone());
        }
    }
    // References: created earlier, and the right kind and state.
    let exists = |id: &str| rep.items.contains_key(id);
    let mut missing: Vec<String> = vec![];
    for id in r
        .from
        .iter()
        .chain(r.split_from.iter())
        .chain(r.into.iter())
    {
        if !exists(id) {
            missing.push(id.clone());
        }
    }
    for c in &r.covers {
        if let Some((id, rev)) = parse_cover(c) {
            match rep.items.get(&id) {
                None => missing.push(id),
                Some(it) if rev > it.rev => missing.push(c.clone()),
                Some(_) => {}
            }
        }
    }
    if let Some(c) = &r.card
        && !exists(c)
    {
        missing.push(c.clone());
    }
    for m in &missing {
        rep.add(MISSING_ID, name, format!("{m} does not exist (yet)"));
        ok = false;
    }
    if let Some(into) = &r.into {
        if into == &r.id {
            rep.add(LIFECYCLE, name, "an item cannot merge into itself");
            ok = false;
        } else if rep.items.get(into).is_some_and(|t| !t.state.is_live()) {
            rep.add(LIFECYCLE, name, format!("merge target {into} is not live"));
            ok = false;
        }
    }
    if let Some(sf) = &r.split_from
        && rep
            .items
            .get(sf)
            .is_some_and(|t| t.state != State::Accepted)
    {
        rep.add(LIFECYCLE, name, format!("split-from {sf} is not accepted"));
        ok = false;
    }
    if let Some(c) = &cur
        && let Some(p) = hollowing(c, r)
    {
        rep.add(LIFECYCLE, name, p);
        ok = false;
    }
    // Card (D-008).
    ok &= card_ok(rep, records, i, mv.card, seen, verify, verifier);
    if !ok {
        return;
    }
    let mut it = cur.unwrap_or(Item {
        kind: r.kind,
        state: mv.to,
        rev: 0,
        text_hash: [0; 32],
        from: vec![],
        covers: vec![],
        test: None,
        reason: None,
        review: None,
        created: i,
    });
    it.state = mv.to;
    it.rev = r.rev;
    if let Some(h) = r.text_sha256 {
        it.text_hash = h;
        it.from = r.from.clone();
        it.covers = r.covers.clone();
        it.test = r.test.clone();
    }
    if mv.to == State::Deferred && r.review.is_some() {
        it.reason = r.reason.clone();
        it.review = r.review.clone();
    }
    rep.items.insert(r.id.clone(), it);
}

/// A TEST or REG may not be emptied under its name (build-gate-tower.md
/// §4.1, §6.2): a REG is accepted only with a test; a revise of an accepted
/// TEST or REG keeps its test and still covers every REQ it covered.
fn hollowing(cur: &Item, r: &Record) -> Option<String> {
    if !matches!(cur.kind, Kind::Test | Kind::Reg) {
        return None;
    }
    if r.op == Op::Accept && cur.test.is_none() {
        return Some(format!(
            "a {} is accepted only with a test",
            cur.kind.name()
        ));
    }
    if r.op != Op::Revise || cur.state != State::Accepted {
        return None;
    }
    if cur.test.is_some() && r.test.is_none() {
        return Some("an accepted TEST or REG keeps its test".into());
    }
    let ids = |v: &[String]| -> BTreeSet<String> {
        v.iter()
            .filter_map(|c| parse_cover(c).map(|x| x.0))
            .collect()
    };
    let dropped: Vec<String> = ids(&cur.covers)
        .difference(&ids(&r.covers))
        .cloned()
        .collect();
    (!dropped.is_empty()).then(|| {
        format!(
            "an accepted TEST still covers every REQ it covered; dropped: {}",
            dropped.join(" ")
        )
    })
}

fn card_ok(
    rep: &mut Report,
    records: &[(String, Record)],
    i: usize,
    needed: bool,
    seen: &mut Seen,
    verify: Verify,
    verifier: &dyn CardVerifier,
) -> bool {
    let (name, r) = (&records[i].0, &records[i].1);
    let Some(card_id) = &r.card else {
        if needed {
            rep.add(
                CARD,
                name,
                format!("op {} on this {} needs a card", r.op.name(), r.kind.name()),
            );
        }
        return !needed;
    };
    if !needed {
        rep.add(CARD, name, "a free op names a card");
        return false;
    }
    let Some(card) = rep.items.get(card_id).map(|c| &records[c.created].1) else {
        return false; // reported as a missing ID
    };
    let action = format!("{}:{}:{}", r.id, r.op.name(), r.rev);
    let approval = format!("{action}:{}", hex(&r.payload_hash()));
    if !card.approves.contains(&approval) {
        let msg = if card
            .approves
            .iter()
            .any(|a| a.starts_with(&format!("{action}:")))
        {
            format!("{card_id} approved {action} with other content (phash differs)")
        } else {
            format!("{card_id} does not approve {action}")
        };
        rep.add(CARD, name, msg);
        return false;
    }
    let env = card.envelope.unwrap_or([0; 32]);
    if !seen.approvals.insert((env, approval.clone())) {
        rep.add(
            CARD,
            name,
            format!("{card_id}'s approval of {action} is used twice"),
        );
        return false;
    }
    if verify != Verify::No
        && let Err(e) = verifier.verify(card, r, &approval, verify == Verify::Base)
    {
        rep.add(CARD_UNVERIFIED, name, e);
        return false;
    }
    true
}

/// P1/P2 over the replayed state, and the D-108 listing.
fn final_checks(rep: &mut Report, today: &str) {
    let items = rep.items.clone();
    let live = |k: Kind| {
        items
            .iter()
            .filter(move |(_, it)| it.kind == k && it.state.is_live())
    };
    for (id, it) in &items {
        if it.kind == Kind::Req && it.state == State::Accepted {
            let want = format!("{id}@{}", it.rev);
            if !live(Kind::Test).any(|(_, t)| t.covers.contains(&want)) {
                rep.add(
                    REQ_UNTESTED,
                    id,
                    format!("accepted, and no live TEST covers {want}"),
                );
            }
        }
        if it.kind == Kind::Idea
            && it.state == State::Accepted
            && !live(Kind::Req).any(|(_, q)| q.from.contains(id))
        {
            rep.add(
                IDEA_ORPHAN,
                id,
                "accepted, and no live REQ cites it in from",
            );
        }
        if it.state.is_live() {
            let cites = it
                .from
                .iter()
                .cloned()
                .chain(it.covers.iter().filter_map(|c| parse_cover(c).map(|x| x.0)));
            for c in cites {
                if items.get(&c).is_some_and(|t| t.state == State::Tombstoned) {
                    rep.add(MISSING_ID, id, format!("cites {c}, which is tombstoned"));
                }
            }
        }
        if it.state == State::Deferred {
            let review = it.review.clone().unwrap_or_default();
            rep.deferred.push(format!(
                "{id} rev {}: {} (review {review})",
                it.rev,
                it.reason.clone().unwrap_or_default()
            ));
            if review.as_str() < today {
                rep.add(
                    DEFERRED_STALE,
                    id,
                    format!("review date {review} has passed; decide it again by card"),
                );
            }
        }
        if it.kind == Kind::Idea && it.state == State::Proposed {
            rep.waiting.push(id.clone());
        }
    }
}

/// Read a `ram/` directory: every entry, as name -> bytes. A sub-directory
/// or other non-file is returned with empty bytes under a name no record can
/// have, so the check reports it. Each file is read up to `MAX_FILE + 1`
/// bytes (a longer one fails to parse); more than `MAX_FILES` entries fail.
pub fn read_dir(dir: &std::path::Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    use std::io::Read;
    let mut out = BTreeMap::new();
    let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for e in rd {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        if out.len() >= MAX_FILES {
            return Err(format!("{}: more than {MAX_FILES} entries", dir.display()));
        }
        let name = e.file_name().to_string_lossy().into_owned();
        let ft = e.file_type().map_err(|e| format!("{name}: {e}"))?;
        if !ft.is_file() {
            out.insert(format!("{name}/"), vec![]);
            continue;
        }
        let mut b = vec![];
        std::fs::File::open(e.path())
            .and_then(|f| f.take(MAX_FILE as u64 + 1).read_to_end(&mut b))
            .map_err(|e| format!("{name}: {e}"))?;
        out.insert(name, b);
    }
    Ok(out)
}

/// Read the base: `DIR/ram` of the exported base tree `DIR`. `DIR` must
/// exist; a base without `ram/` is an empty base (the first RAM PR).
pub fn read_base(dir: &std::path::Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if !dir.is_dir() {
        return Err(format!(
            "{}: the base tree is not a directory",
            dir.display()
        ));
    }
    let ram = dir.join("ram");
    if ram.exists() {
        read_dir(&ram)
    } else {
        Ok(BTreeMap::new())
    }
}

/// The lines printed on every run: each deferred item (D-108: nothing hides
/// one) and each proposed IDEA still waiting for a decision.
pub fn notices(rep: &Report) -> Vec<String> {
    let mut out: Vec<String> = rep
        .deferred
        .iter()
        .map(|d| format!("::notice title=ram deferred::{}", truncate(d, 400)))
        .collect();
    out.extend(
        rep.waiting.iter().map(|w| {
            format!("::notice title=ram waiting::{w} is proposed and waits for a decision")
        }),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- builders (synthetic records; hashes are computed, never typed) ----

    fn rec(id: &str, op: Op, rev: u32) -> Record {
        let kind = id_kind(id).unwrap();
        let mut r = Record {
            v: 1,
            seq: 0,
            kind,
            sv: 1,
            sver: 1,
            prev: [0; 32],
            phash: [0; 32],
            id: id.to_string(),
            op,
            rev,
            source: vec![],
            from: vec![],
            split_from: None,
            into: None,
            covers: vec![],
            test: None,
            reason: None,
            review: None,
            decision: None,
            card: None,
            envelope: None,
            approves: vec![],
            text_sha256: None,
            text: None,
        };
        if op.has_text() {
            r.text = Some(format!("The {id} behaviour, revision {rev}.\n"));
            r.text_sha256 = r.text.as_deref().map(text_hash);
            match kind {
                Kind::Idea | Kind::Req => r.source = vec!["D-164".into()],
                Kind::Test => {
                    r.covers = vec!["REQ-TS-0001@1".into()];
                    r.test = Some("crates/xtask/src/ram.rs::tests::x".into());
                }
                Kind::Card => {
                    r.envelope = Some([7; 32]);
                }
                Kind::Reg => {}
            }
        }
        if matches!(op, Op::Defer | Op::Split) {
            r.reason = Some("later".into());
            r.review = Some("2027-01-01".into());
        }
        if op == Op::Tombstone {
            r.decision = Some("D-108".into());
        }
        r
    }

    fn with_card(mut r: Record, card: &str) -> Record {
        r.card = Some(card.into());
        r
    }

    fn card(id: &str, approves: &[&str]) -> Record {
        let mut c = rec(id, Op::Propose, 1);
        c.approves = approves.iter().map(|s| s.to_string()).collect();
        c.approves.sort();
        c
    }

    /// Fill seq, sver, text-sha256, phash and prev as an honest writer would.
    /// Approvals are written `ID:op:rev` in tests; sealing binds each to
    /// the payload hash of the first later record it names (zeros if none).
    fn seal(rs: &mut [Record]) {
        for r in rs.iter_mut() {
            r.text_sha256 = r.text.as_deref().map(text_hash);
        }
        for i in 0..rs.len() {
            let mut out = vec![];
            for a in rs[i].approves.clone() {
                if a.split(':').count() == 4 {
                    out.push(a);
                    continue;
                }
                let ph = rs[i + 1..]
                    .iter()
                    .find(|x| format!("{}:{}:{}", x.id, x.op.name(), x.rev) == a)
                    .map_or([0; 32], |x| x.payload_hash());
                out.push(format!("{a}:{}", hex(&ph)));
            }
            out.sort();
            rs[i].approves = out;
        }
        let mut prev = [0u8; 32];
        let mut count: BTreeMap<String, u32> = BTreeMap::new();
        for i in 0..rs.len() {
            let basis = rs[i]
                .card
                .clone()
                .and_then(|c| rs[..i].iter().find(|x| x.id == c).and_then(|x| x.envelope));
            let r = &mut rs[i];
            r.seq = i as u64;
            let n = count.entry(r.id.clone()).or_insert(0);
            *n += 1;
            r.sver = *n;
            r.text_sha256 = r.text.as_deref().map(text_hash);
            r.phash = r.payload_hash();
            r.prev = prev;
            prev = r.chain_hash(basis.as_ref());
        }
    }

    fn name_of(r: &Record) -> String {
        format!("{:06}-{}.ram", r.seq, r.id)
    }

    /// The record files plus `HEAD`, as an honest writer leaves them.
    fn files(rs: &[Record]) -> BTreeMap<String, Vec<u8>> {
        let mut m: BTreeMap<String, Vec<u8>> = rs
            .iter()
            .map(|r| (name_of(r), r.render().into_bytes()))
            .collect();
        if let Some(last) = rs.last() {
            let basis = last
                .card
                .clone()
                .and_then(|c| rs.iter().find(|x| x.id == c).and_then(|x| x.envelope));
            let h = last.chain_hash(basis.as_ref());
            m.insert(HEAD.into(), head_text(last.seq, &h).into_bytes());
        }
        m
    }

    fn sealed(mut rs: Vec<Record>) -> Vec<Record> {
        seal(&mut rs);
        rs
    }

    struct Trust;
    impl CardVerifier for Trust {
        fn verify(&self, _: &Record, _: &Record, _: &str, _: bool) -> Result<(), String> {
            Ok(())
        }
    }

    const TODAY: &str = "2026-12-04";

    fn opts() -> Options<'static> {
        Options {
            today: TODAY,
            reverify_all: false,
        }
    }

    fn run(rs: &[Record]) -> Report {
        check(&files(rs), &BTreeMap::new(), opts(), &Trust)
    }

    fn rules(rep: &Report) -> Vec<&'static str> {
        let mut v: Vec<&str> = rep.findings.iter().map(|f| f.rule).collect();
        v.sort();
        v.dedup();
        v
    }

    fn idea() -> Record {
        rec("IDEA-TS-0001", Op::Propose, 1)
    }

    fn req() -> Record {
        let mut r = rec("REQ-TS-0001", Op::Propose, 1);
        r.from = vec!["IDEA-TS-0001".into()];
        r
    }

    fn test_rec() -> Record {
        rec("TEST-TS-0001", Op::Propose, 1)
    }

    // ---- values ----

    #[test]
    fn kind_numbers_and_names_round_trip() {
        let want = [
            (Kind::Idea, 1, "IDEA"),
            (Kind::Req, 2, "REQ"),
            (Kind::Card, 3, "CARD"),
            (Kind::Test, 4, "TEST"),
            (Kind::Reg, 5, "REG"),
        ];
        for (k, n, s) in want {
            assert_eq!(k.number(), n);
            assert_eq!(k.name(), s);
            assert_eq!(Kind::from_number(n), Some(k));
            assert_eq!(Kind::from_name(s), Some(k));
        }
        assert_eq!(Kind::from_number(0), None);
        assert_eq!(Kind::from_number(6), None);
        assert_eq!(Kind::from_name("idea"), None);
    }

    #[test]
    fn op_and_state_names() {
        let ops = [
            "propose",
            "revise",
            "accept",
            "defer",
            "reject",
            "merge",
            "split",
            "tombstone",
        ];
        for (o, s) in Op::ALL.iter().zip(ops) {
            assert_eq!(o.name(), s);
            assert_eq!(Op::from_name(s), Some(*o));
        }
        assert_eq!(Op::from_name("Accept"), None);
        let text: Vec<Op> = Op::ALL.into_iter().filter(|o| o.has_text()).collect();
        assert_eq!(text, vec![Op::Propose, Op::Revise, Op::Split]);
        let creates: Vec<Op> = Op::ALL.into_iter().filter(|o| o.creates()).collect();
        assert_eq!(creates, vec![Op::Propose, Op::Split]);
        let names = [
            "proposed",
            "accepted",
            "deferred",
            "rejected",
            "merged-into",
            "tombstoned",
        ];
        let states = [
            State::Proposed,
            State::Accepted,
            State::Deferred,
            State::Rejected,
            State::MergedInto,
            State::Tombstoned,
        ];
        for (s, n) in states.iter().zip(names) {
            assert_eq!(s.name(), n);
        }
        let live: Vec<State> = states.into_iter().filter(|s| s.is_live()).collect();
        assert_eq!(
            live,
            vec![State::Proposed, State::Accepted, State::Deferred]
        );
    }

    #[test]
    fn id_format() {
        assert_eq!(id_kind("REQ-TOWER-0007"), Some(Kind::Req));
        assert_eq!(id_kind("IDEA-KB-0012"), Some(Kind::Idea));
        assert_eq!(id_kind("CARD-A1-9999"), Some(Kind::Card));
        assert_eq!(id_kind("TEST-ABCDEFGHIJKL-0001"), Some(Kind::Test));
        assert_eq!(id_kind("REG-K2-0001"), Some(Kind::Reg));
        for bad in [
            "REQ-TOWER-0000",
            "REQ-TOWER-007",
            "REQ-TOWER-00007",
            "REQ-T-0001",
            "REQ-ABCDEFGHIJKLM-0001",
            "REQ-1A-0001",
            "REQ-Tower-0001",
            "REQ-TO_W-0001",
            "FOO-TOWER-0001",
            "REQ-TOWER-0001-X",
            "REQ-TOWER",
            "REQ-TOWER-00a1",
            "",
        ] {
            assert_eq!(id_kind(bad), None, "{bad}");
        }
    }

    #[test]
    fn decision_source_cover_approval_date_and_test_path() {
        assert!(is_decision("D-008"));
        assert!(is_decision("D-1640"));
        assert!(!is_decision("D-08"));
        assert!(!is_decision("D-16400"));
        assert!(!is_decision("D-0a8"));
        assert!(!is_decision("X-008"));
        assert!(is_source("D-164"));
        assert!(is_source("U-a1"));
        assert!(is_source(&format!("U-{}", "a".repeat(64))));
        assert!(!is_source(&format!("U-{}", "a".repeat(65))));
        assert!(!is_source("U-"));
        assert!(!is_source("U-A1"));
        assert!(!is_source("U-a_1"));
        assert_eq!(
            parse_cover("REQ-TS-0001@2"),
            Some(("REQ-TS-0001".into(), 2))
        );
        assert_eq!(parse_cover("REQ-TS-0001@0"), None);
        assert_eq!(parse_cover("REQ-TS-0001@+2"), None);
        assert_eq!(parse_cover("REQ-TS-0001"), None);
        assert_eq!(parse_cover("IDEA-TS-0001@1"), None);
        let ph = hex(&[0xab; 32]);
        assert_eq!(
            parse_approval(&format!("REQ-TS-0001:accept:3:{ph}")),
            Some(("REQ-TS-0001".into(), Op::Accept, 3, [0xab; 32]))
        );
        assert_eq!(parse_approval(&format!("REQ-TS-0001:accept:0:{ph}")), None);
        assert_eq!(parse_approval(&format!("REQ-TS-0001:take:1:{ph}")), None);
        assert_eq!(parse_approval("REQ-TS-0001:accept:1"), None);
        assert_eq!(parse_approval("REQ-TS-0001:accept:1:x"), None);
        assert_eq!(
            parse_approval(&format!("REQ-TS-0001:accept:1:{ph}:x")),
            None
        );
        assert_eq!(parse_approval(&format!("REQ-T-0001:accept:1:{ph}")), None);
        assert_eq!(
            parse_approval(&format!("REQ-TS-0001:accept:1:{}", ph.to_uppercase())),
            None
        );
        assert!(is_date("2026-02-28"));
        assert!(!is_date("2026-02-30"));
        assert!(!is_date("2026-2-28"));
        assert!(!is_date("2026-02-28T00:00:00Z"));
        assert!(is_test_path("crates/x/src/a.rs::tests::b-c.d"));
        assert!(is_test_path(&"a".repeat(200)));
        assert!(!is_test_path(&"a".repeat(201)));
        assert!(!is_test_path(""));
        assert!(!is_test_path("a b"));
        assert_eq!(parse_num::<u32>("007"), Some(7));
        assert_eq!(parse_num::<u32>("+7"), None);
        assert_eq!(parse_num::<u32>(""), None);
    }

    #[test]
    fn public_text_guard() {
        assert_eq!(public_problem("A line.\nAnother 1234 line.\n"), None);
        assert_eq!(
            public_problem("12345\n").unwrap(),
            "a run of five or more digits (amounts and numbers stay out, D-076)"
        );
        assert_eq!(public_problem("1234 5678\n"), None);
        assert_eq!(
            public_problem("tab\there\n").unwrap(),
            "byte 0x09 is not printable ASCII"
        );
        assert_eq!(
            public_problem("caf\u{e9}\n").unwrap(),
            "byte 0xc3 is not printable ASCII"
        );
        assert_eq!(
            public_problem("trailing \nx\n").unwrap(),
            "a line ends with a space"
        );
        assert_eq!(public_problem("~ ok\n"), None);
        assert_eq!(
            public_problem("\x7f\n").unwrap(),
            "byte 0x7f is not printable ASCII"
        );
    }

    #[test]
    fn hashes_match_an_independent_writer() {
        // Vectors computed with Python's hashlib from docs/ram.md alone.
        assert_eq!(
            hex(&text_hash("abc\n")),
            "82e4c20c56ce71434c40390d0ba214d09d98a1a1909174a9ac7b6c8386eaf4f6"
        );
        assert_eq!(stream_of("REQ-TOWER-0001"), 0x0c78_a157_e935_b590);
        assert_ne!(stream_of("REQ-TOWER-0002"), stream_of("REQ-TOWER-0001"));
        let h = text_hash("abc\n");
        assert_eq!(parse_hex(&hex(&h)), Some(h));
        assert_eq!(parse_hex(&hex(&h).to_uppercase()), Some(h));
        assert_eq!(parse_hex(&hex(&h)[..62]), None);
        assert_eq!(parse_hex(&format!("{}g0", &hex(&h)[..62])), None);
        assert_eq!(hex(&[0xab; 32]), "ab".repeat(32));
    }

    #[test]
    fn chain_hash_covers_basis_label_and_every_field() {
        let r = sealed(vec![idea()]).remove(0);
        let base = r.chain_hash(None);
        assert_ne!(r.chain_hash(Some(&[1; 32])), base);
        assert_ne!(r.chain_hash(Some(&[1; 32])), r.chain_hash(Some(&[2; 32])));
        let mut x = r.clone();
        x.seq = 1;
        assert_ne!(x.chain_hash(None), base);
        let mut x = r.clone();
        x.sver = 2;
        assert_ne!(x.chain_hash(None), base);
        let mut x = r.clone();
        x.prev = [9; 32];
        assert_ne!(x.chain_hash(None), base);
        let mut x = r.clone();
        x.phash = [9; 32];
        assert_ne!(x.chain_hash(None), base);
        let mut x = r.clone();
        x.id = "IDEA-TS-0002".into();
        x.phash = r.phash;
        assert_ne!(x.chain_hash(None), base);
        let mut x = r.clone();
        x.kind = Kind::Req;
        assert_ne!(x.chain_hash(None), base);
        let mut x = r.clone();
        x.text = Some("Other.\n".into());
        assert_ne!(x.chain_hash(None), base, "plen is in the header");
        assert_ne!(r.payload_hash(), x.payload_hash());
    }

    // ---- lifecycle: the whole table ----

    /// The legal moves of docs/ram.md section 4, written out independently.
    fn spec(kind: Kind, from: Option<State>, op: Op) -> Option<(State, bool)> {
        use State::*;
        let allowed = match kind {
            Kind::Idea | Kind::Req => true,
            Kind::Test => matches!(op, Op::Propose | Op::Revise | Op::Accept | Op::Tombstone),
            Kind::Reg => matches!(op, Op::Propose | Op::Revise | Op::Accept),
            Kind::Card => op == Op::Propose,
        };
        if !allowed {
            return None;
        }
        let table: &[(Option<State>, Op, State, bool)] = &[
            (None, Op::Propose, Proposed, false),
            (None, Op::Split, Deferred, true),
            (Some(Proposed), Op::Revise, Proposed, false),
            (Some(Accepted), Op::Revise, Accepted, true),
            (Some(Deferred), Op::Revise, Deferred, true),
            (Some(Proposed), Op::Accept, Accepted, true),
            (Some(Deferred), Op::Accept, Accepted, true),
            (Some(Proposed), Op::Defer, Deferred, true),
            (Some(Accepted), Op::Defer, Deferred, true),
            (Some(Deferred), Op::Defer, Deferred, true),
            (Some(Proposed), Op::Reject, Rejected, true),
            (Some(Deferred), Op::Reject, Rejected, true),
            (Some(Proposed), Op::Merge, MergedInto, true),
            (Some(Accepted), Op::Merge, MergedInto, true),
            (Some(Deferred), Op::Merge, MergedInto, true),
            (Some(Proposed), Op::Tombstone, Tombstoned, true),
            (Some(Accepted), Op::Tombstone, Tombstoned, true),
            (Some(Deferred), Op::Tombstone, Tombstoned, true),
            (Some(Rejected), Op::Tombstone, Tombstoned, true),
            (Some(MergedInto), Op::Tombstone, Tombstoned, true),
        ];
        table
            .iter()
            .find(|(f, o, _, _)| *f == from && *o == op)
            .map(|(_, _, t, c)| (*t, *c))
    }

    #[test]
    fn every_lifecycle_transition_and_illegal_ones_refused() {
        use State::*;
        let froms = [
            None,
            Some(Proposed),
            Some(Accepted),
            Some(Deferred),
            Some(Rejected),
            Some(MergedInto),
            Some(Tombstoned),
        ];
        let (mut legal, mut illegal) = (0, 0);
        for kind in Kind::ALL {
            for from in froms {
                for op in Op::ALL {
                    let got = transition(kind, from, op);
                    match spec(kind, from, op) {
                        Some((to, card)) => {
                            legal += 1;
                            assert_eq!(got, Ok(Move { to, card }), "{kind:?} {from:?} {op:?}");
                        }
                        None => {
                            illegal += 1;
                            assert!(got.is_err(), "{kind:?} {from:?} {op:?} must be refused");
                        }
                    }
                }
            }
        }
        // IDEA and REQ 20 moves each; TEST 1+3+2+5, REG 1+3+2, CARD 1.
        assert_eq!(legal, 40 + 11 + 6 + 1);
        assert_eq!(legal + illegal, 5 * 7 * 8);
        assert_eq!(
            transition(Kind::Reg, Some(Proposed), Op::Tombstone).unwrap_err(),
            "a REG never takes op tombstone"
        );
        assert_eq!(
            transition(Kind::Req, None, Op::Accept).unwrap_err(),
            "op accept on an ID that does not exist"
        );
        assert_eq!(
            transition(Kind::Req, Some(Proposed), Op::Propose).unwrap_err(),
            "the ID already exists"
        );
        assert_eq!(
            transition(Kind::Req, Some(Accepted), Op::Accept).unwrap_err(),
            "op accept is illegal from accepted"
        );
        assert_eq!(
            transition(Kind::Req, Some(Tombstoned), Op::Tombstone).unwrap_err(),
            "op tombstone is illegal from tombstoned"
        );
    }

    #[test]
    fn field_needs_per_kind_and_op() {
        use Need::*;
        assert_eq!(need(Kind::Idea, Op::Propose, "source"), Required);
        assert_eq!(need(Kind::Idea, Op::Propose, "from"), Forbidden);
        assert_eq!(need(Kind::Req, Op::Revise, "source"), Required);
        assert_eq!(need(Kind::Req, Op::Split, "from"), Optional);
        assert_eq!(need(Kind::Req, Op::Accept, "source"), Forbidden);
        assert_eq!(need(Kind::Test, Op::Propose, "covers"), Required);
        assert_eq!(need(Kind::Test, Op::Propose, "test"), Required);
        assert_eq!(need(Kind::Test, Op::Propose, "source"), Forbidden);
        assert_eq!(need(Kind::Reg, Op::Propose, "source"), Optional);
        assert_eq!(need(Kind::Reg, Op::Propose, "test"), Optional);
        assert_eq!(need(Kind::Card, Op::Propose, "envelope"), Required);
        assert_eq!(need(Kind::Card, Op::Propose, "approves"), Required);
        assert_eq!(need(Kind::Card, Op::Propose, "card"), Forbidden);
        assert_eq!(need(Kind::Req, Op::Split, "split-from"), Required);
        assert_eq!(need(Kind::Req, Op::Propose, "split-from"), Forbidden);
        assert_eq!(need(Kind::Req, Op::Merge, "into"), Required);
        assert_eq!(need(Kind::Req, Op::Accept, "into"), Forbidden);
        assert_eq!(need(Kind::Req, Op::Defer, "reason"), Required);
        assert_eq!(need(Kind::Req, Op::Split, "reason"), Required);
        assert_eq!(need(Kind::Req, Op::Reject, "reason"), Optional);
        assert_eq!(need(Kind::Req, Op::Accept, "reason"), Forbidden);
        assert_eq!(need(Kind::Req, Op::Defer, "review"), Required);
        assert_eq!(need(Kind::Req, Op::Split, "review"), Required);
        assert_eq!(need(Kind::Req, Op::Reject, "review"), Forbidden);
        assert_eq!(need(Kind::Req, Op::Tombstone, "decision"), Required);
        assert_eq!(need(Kind::Req, Op::Accept, "decision"), Forbidden);
        assert_eq!(need(Kind::Req, Op::Revise, "card"), Optional);
        assert_eq!(need(Kind::Req, Op::Accept, "card"), Required);
        assert_eq!(need(Kind::Req, Op::Accept, "nonsense"), Forbidden);
    }

    // ---- canonical bytes ----

    fn every_shape() -> Vec<Record> {
        let mut rs = vec![
            idea(),
            req(),
            test_rec(),
            rec("REG-TS-0001", Op::Propose, 1),
            card(
                "CARD-TS-0001",
                &["REQ-TS-0001:accept:1", "IDEA-TS-0001:accept:1"],
            ),
            with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
            with_card(rec("REQ-TS-0001", Op::Defer, 1), "CARD-TS-0001"),
            with_card(rec("REQ-TS-0001", Op::Reject, 1), "CARD-TS-0001"),
            with_card(rec("REQ-TS-0001", Op::Tombstone, 1), "CARD-TS-0001"),
        ];
        let mut m = with_card(rec("REQ-TS-0001", Op::Merge, 1), "CARD-TS-0001");
        m.into = Some("REQ-TS-0002".into());
        rs.push(m);
        let mut s = with_card(rec("REQ-TS-0003", Op::Split, 1), "CARD-TS-0001");
        s.split_from = Some("REQ-TS-0001".into());
        rs.push(s);
        rs
    }

    #[test]
    fn canonical_bytes_round_trip() {
        let rs = sealed(every_shape());
        for r in &rs {
            let text = r.render();
            let back = parse(text.as_bytes()).unwrap();
            assert_eq!(&back, r);
            assert_eq!(back.render(), text);
            assert_eq!(canonical(&back), back);
        }
        let r = &rs[1];
        let want = format!(
            "v: 1\nseq: 1\nkind: 2\nsv: 1\nsver: 1\nprev: {}\nphash: {}\n\nid: REQ-TS-0001\nop: propose\nrev: 1\nsource: D-164\nfrom: IDEA-TS-0001\ntext-sha256: {}\n\nThe REQ-TS-0001 behaviour, revision 1.\n",
            hex(&r.prev),
            hex(&r.phash),
            hex(&text_hash("The REQ-TS-0001 behaviour, revision 1.\n"))
        );
        assert_eq!(r.render(), want);
        assert!(
            rs[5]
                .render()
                .ends_with("op: accept\nrev: 1\ncard: CARD-TS-0001\n")
        );
        // Approvals bind the approved record's payload hash; none names IDEA's accept.
        let want = format!(
            "approves: IDEA-TS-0001:accept:1:{} REQ-TS-0001:accept:1:{}\n",
            hex(&[0; 32]),
            hex(&rs[5].payload_hash())
        );
        assert!(rs[4].render().contains(&want), "{}", rs[4].render());
    }

    #[test]
    fn non_canonical_spellings_parse_but_are_reported() {
        let rs = sealed(vec![idea(), req()]);
        let good = rs[1].render();
        for bad in [
            good.replace("source: D-164", "source: D-164 D-072"),
            good.replace("source: D-164", "source: D-164 D-164"),
            good.replace("source: D-164", "source: D-164  D-072"),
            good.replace("seq: 1", "seq: 01"),
            good.replace(&hex(&rs[1].phash), &hex(&rs[1].phash).to_uppercase()),
        ] {
            let r = parse(bad.as_bytes()).unwrap();
            assert_ne!(canonical(&r).render(), bad);
            let mut fs = files(&rs);
            fs.insert(name_of(&rs[1]), bad.into_bytes());
            let rep = check(&fs, &BTreeMap::new(), opts(), &Trust);
            assert!(rules(&rep).contains(&CANONICAL), "{:?}", rep.findings);
        }
        assert!(run(&rs).findings.is_empty());
    }

    #[test]
    fn malformed_files_are_parse_errors() {
        let rs = sealed(vec![
            idea(),
            req(),
            with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
        ]);
        let good = rs[1].render();
        let accept = rs[2].render();
        let cases: Vec<(String, &str)> = vec![
            (good.replace("v: 1\n", "v: 2\n"), "bad v"),
            (good.replace("\nsv: 1\n", "\nsv: 2\n"), "bad sv"),
            (good.replace("kind: 2", "kind: 6"), "bad kind"),
            (good.replace("kind: 2", "kind: 0"), "bad kind"),
            (good.replace("seq: 1", "seq: 1000000"), "bad seq"),
            (good.replace("sver: 1", "sver: 0"), "bad sver"),
            (good.replace("seq: 1\n", ""), "the header has 6 lines"),
            (good.replace("seq: 1", "sek: 1"), "header line"),
            (good.replace("\n\nid:", "\nid:"), "the header has"),
            (
                good.replace("op: propose", "op: adopt"),
                "missing or bad field op",
            ),
            (good.replace("rev: 1", "rev: 0"), "missing or bad field rev"),
            (good.replace("id: REQ-TS-0001", "id: REQ-T-0001"), "bad id"),
            (good.replace("from: IDEA", "frm: IDEA"), "unknown field"),
            (
                good.replace(
                    "source: D-164\nfrom: IDEA-TS-0001",
                    "from: IDEA-TS-0001\nsource: D-164",
                ),
                "out of order",
            ),
            (
                good.replace("source: D-164\n", ""),
                "REQ propose needs field source",
            ),
            (
                good.replace("from: IDEA-TS-0001", "from: REQ-TS-0002"),
                "bad from",
            ),
            (good.replace("source: D-164", "source: X-1"), "bad source"),
            (
                good.replace("source: D-164", "source: "),
                "field source is empty",
            ),
            (
                good.replace("text-sha256", "card: CARD-TS-0001\ntext-sha256"),
                "may not carry field card",
            ),
            (
                good.replace("text-sha256", "envelope: 00\ntext-sha256"),
                "may not carry field envelope",
            ),
            (
                good.replace("text-sha256: ", "\u{e9}text-sha256: "),
                "in a field line",
            ),
            (
                accept.replace("card: CARD-TS-0001\n", "card: REQ-TS-0001\n"),
                "bad card",
            ),
            (
                accept.replace("card: CARD-TS-0001\n", "card: CARD-TS-0001\n\nSome text.\n"),
                "op accept carries no text",
            ),
            (accept.trim_end().to_string(), "does not end with a newline"),
            (
                good.split("\n\nThe").next().unwrap().to_string() + "\n",
                "needs text-sha256 and a text",
            ),
        ];
        for (text, want) in cases {
            let e = parse(text.as_bytes()).unwrap_err();
            assert!(e.contains(want), "{want:?} not in {e:?}");
        }
        assert!(parse(&[0xff, 0xfe]).unwrap_err().contains("not UTF-8"));
        assert!(
            parse(&vec![b'a'; MAX_FILE + 1])
                .unwrap_err()
                .contains("larger than")
        );
        assert!(parse(b"v: 1\n").unwrap_err().contains("no empty line"));
        let mut d = rec("REQ-TS-0001", Op::Defer, 1);
        d.card = Some("CARD-TS-0001".into());
        d.review = Some("2027-02-30".into());
        assert!(
            parse(d.render().as_bytes())
                .unwrap_err()
                .contains("bad review")
        );
        d.review = Some("2027-02-28".into());
        d.reason = Some(" padded".into());
        assert!(
            parse(d.render().as_bytes())
                .unwrap_err()
                .contains("bad reason")
        );
        d.reason = Some("x".repeat(201));
        assert!(
            parse(d.render().as_bytes())
                .unwrap_err()
                .contains("bad reason")
        );
        d.reason = Some("x".repeat(200));
        assert!(parse(d.render().as_bytes()).is_ok());
        let mut t = rec("REQ-TS-0001", Op::Tombstone, 1);
        t.card = Some("CARD-TS-0001".into());
        t.decision = Some("D-1".into());
        assert!(
            parse(t.render().as_bytes())
                .unwrap_err()
                .contains("bad decision")
        );
        let mut m = rec("REQ-TS-0001", Op::Merge, 1);
        m.card = Some("CARD-TS-0001".into());
        m.into = Some("IDEA-TS-0001".into());
        assert!(
            parse(m.render().as_bytes())
                .unwrap_err()
                .contains("bad into")
        );
        let mut s = rec("REQ-TS-0002", Op::Split, 1);
        s.card = Some("CARD-TS-0001".into());
        s.split_from = Some("IDEA-TS-0001".into());
        assert!(
            parse(s.render().as_bytes())
                .unwrap_err()
                .contains("bad split-from")
        );
        let mut tr = test_rec();
        tr.covers = vec!["REQ-TS-0001@0".into()];
        assert!(
            parse(tr.render().as_bytes())
                .unwrap_err()
                .contains("bad covers")
        );
        tr.covers = vec!["REQ-TS-0001@1".into()];
        tr.test = Some("a b".into());
        assert!(
            parse(tr.render().as_bytes())
                .unwrap_err()
                .contains("bad test")
        );
        let mut c = card("CARD-TS-0001", &["REQ-TS-0001:take:1"]);
        assert!(
            parse(c.render().as_bytes())
                .unwrap_err()
                .contains("bad approves")
        );
        c.approves = vec![format!("REQ-TS-0001:accept:1:{}", hex(&[0; 32]))];
        assert!(
            parse(c.render().replace(&hex(&[7; 32]), "77").as_bytes())
                .unwrap_err()
                .contains("bad envelope")
        );
        assert!(
            parse(good.replace(&hex(&rs[1].prev), "00").as_bytes())
                .unwrap_err()
                .contains("bad prev")
        );
        assert!(
            parse(good.replace(&hex(&rs[1].phash), "00").as_bytes())
                .unwrap_err()
                .contains("bad phash")
        );
    }

    #[test]
    fn file_names() {
        assert_eq!(
            parse_file_name("000012-REQ-TOWER-0007.ram"),
            Some((12, "REQ-TOWER-0007".into()))
        );
        assert_eq!(parse_file_name("000012-REQ-TOWER-0007.txt"), None);
        assert_eq!(parse_file_name("00012-REQ-TOWER-0007.ram"), None);
        assert_eq!(parse_file_name("00001a-REQ-TOWER-0007.ram"), None);
        assert_eq!(parse_file_name("000012-REQ-T-0007.ram"), None);
        assert_eq!(parse_file_name("000012.ram"), None);
    }

    // ---- the check ----

    #[test]
    fn a_clean_ledger_passes_and_lists_what_waits() {
        let rep = run(&sealed(vec![idea(), req(), test_rec()]));
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
        assert_eq!(rep.records, 3);
        assert_eq!(rep.waiting, vec!["IDEA-TS-0001".to_string()]);
        assert!(rep.deferred.is_empty());
        assert_eq!(rep.items["REQ-TS-0001"].state, State::Proposed);
        assert_eq!(
            notices(&rep),
            vec![
                "::notice title=ram waiting::IDEA-TS-0001 is proposed and waits for a decision"
                    .to_string()
            ]
        );
        let empty = check(&BTreeMap::new(), &BTreeMap::new(), opts(), &NoVerifierYet);
        assert!(empty.findings.is_empty());
        assert_eq!(empty.records, 0);
    }

    /// satisfies: REQ-TOWER-0001 rev 1
    #[test]
    fn reword_without_rev_bump_fails() {
        let mut r2 = req();
        r2.op = Op::Revise;
        r2.text = Some("Reworded.\n".into());
        let rep = run(&sealed(vec![idea(), req(), r2.clone()]));
        assert_eq!(rules(&rep), vec![TEXT_REV]);
        assert_eq!(rep.findings[0].msg, "rewording without a rev bump");
        assert_eq!(
            rep.items["REQ-TS-0001"].rev, 1,
            "the illegal record changes nothing"
        );
        // With the bump it passes, and the rev moves.
        r2.rev = 2;
        let rep = run(&sealed(vec![idea(), req(), r2.clone()]));
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
        assert_eq!(rep.items["REQ-TS-0001"].rev, 2);
        assert_eq!(rep.items["REQ-TS-0001"].text_hash, text_hash("Reworded.\n"));
        // A jump is refused with its own message.
        r2.rev = 3;
        let rep = run(&sealed(vec![idea(), req(), r2.clone()]));
        assert_eq!(rep.findings[0].msg, "rev 3 where 2 is required");
        // Same text with a bump: a revise must change the text.
        let mut same = req();
        same.op = Op::Revise;
        same.rev = 2;
        let rep = run(&sealed(vec![idea(), req(), same]));
        assert_eq!(rules(&rep), vec![TEXT_REV]);
        assert_eq!(rep.findings[0].msg, "a revise must change the text");
        // Rewording a record in place: the stored text hash no longer matches.
        let mut rs = sealed(vec![idea(), req()]);
        rs[1].text = Some("Quietly changed.\n".into());
        let rep = run(&rs);
        assert!(rules(&rep).contains(&TEXT_REV));
        assert!(
            rep.findings
                .iter()
                .any(|f| f.msg == "text-sha256 does not match the text")
        );
        // And against the base it is a changed record.
        let base = files(&sealed(vec![idea(), req()]));
        let rep = check(&files(&rs), &base, opts(), &Trust);
        assert!(rules(&rep).contains(&APPEND_ONLY));
    }

    #[test]
    fn non_text_ops_carry_the_current_rev() {
        let c = card("CARD-TS-0001", &["REQ-TS-0001:accept:2"]);
        let a = with_card(rec("REQ-TS-0001", Op::Accept, 2), "CARD-TS-0001");
        let rep = run(&sealed(vec![idea(), req(), c, a]));
        assert_eq!(rules(&rep), vec![TEXT_REV]);
        assert_eq!(rep.findings[0].msg, "rev 2 where 1 is required");
        let mut p = idea();
        p.rev = 2;
        let rep = run(&sealed(vec![p]));
        assert_eq!(rep.findings[0].msg, "rev 2 where 1 is required");
    }

    #[test]
    fn chain_breaks_are_detected() {
        let rs = sealed(vec![idea(), req(), test_rec()]);
        // prev of a middle record.
        let mut b = rs.clone();
        b[1].prev = [1; 32];
        let rep = run(&b);
        assert_eq!(rules(&rep), vec![CHAIN]);
        assert_eq!(
            rep.findings[0].msg,
            "prev is not the chain hash of the record before"
        );
        assert_eq!(rep.findings[0].file, "000001-REQ-TS-0001.ram");
        // A changed earlier payload breaks the next prev even with phash re-made.
        let mut b = rs.clone();
        b[0].source = vec!["D-008".into()];
        b[0].phash = b[0].payload_hash();
        let rep = run(&b);
        assert_eq!(rules(&rep), vec![CHAIN]);
        assert_eq!(rep.findings[0].file, "000001-REQ-TS-0001.ram");
        // phash.
        let mut b = rs.clone();
        b[2].phash = [3; 32];
        let rep = run(&b);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.msg == "phash does not match the payload")
        );
        // A gap in seq.
        let mut b = rs.clone();
        b[2].seq = 3;
        let rep = run(&b);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.msg == "seq 3 where 2 is next (gap or repeat)")
        );
        // A repeated seq.
        let mut b = rs.clone();
        b[2].seq = 1;
        let rep = run(&b);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule == CHAIN && f.msg.starts_with("seq 1 where"))
        );
        // sver.
        let mut b = rs.clone();
        b[1].sver = 2;
        b[2].prev = b[1].chain_hash(None);
        let rep = run(&b);
        assert_eq!(rules(&rep), vec![CHAIN]);
        assert_eq!(rep.findings[0].msg, "sver 2 where 1 is next");
        // A first record must chain from zeros.
        let mut b = rs.clone();
        b[0].prev = [0xff; 32];
        let rep = run(&b);
        assert_eq!(rep.findings[0].file, "000000-IDEA-TS-0001.ram");
        // A kind number that is not the ID's kind.
        let mut b = sealed(vec![idea()]);
        b[0].kind = Kind::Reg;
        b[0].source = vec![];
        let rep = run(&b);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule == CHAIN && f.msg == "kind 5 does not match the ID")
        );
    }

    #[test]
    fn sver_counts_every_record_of_an_id() {
        let mut r2 = req();
        r2.op = Op::Revise;
        r2.rev = 2;
        r2.text = Some("Second.\n".into());
        let mut r3 = r2.clone();
        r3.rev = 3;
        r3.text = Some("Third.\n".into());
        let rs = sealed(vec![idea(), req(), r2, r3]);
        assert_eq!(rs[3].sver, 3);
        assert!(run(&rs).findings.is_empty());
    }

    #[test]
    fn ids_are_never_reused() {
        let rep = run(&sealed(vec![idea(), idea()]));
        assert_eq!(rules(&rep), vec![ID_REUSED]);
        let c = card("CARD-TS-0001", &["IDEA-TS-0001:tombstone:1"]);
        let t = with_card(rec("IDEA-TS-0001", Op::Tombstone, 1), "CARD-TS-0001");
        let rep = run(&sealed(vec![idea(), c, t, idea()]));
        assert_eq!(rules(&rep), vec![ID_REUSED]);
        assert_eq!(
            rep.findings[0].msg,
            "IDEA-TS-0001 already exists; IDs are never reused"
        );
    }

    #[test]
    fn illegal_moves_are_refused_in_a_replay() {
        let c = card(
            "CARD-TS-0001",
            &["REQ-TS-0001:accept:1", "REQ-TS-0001:reject:1"],
        );
        let a = with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001");
        let j = with_card(rec("REQ-TS-0001", Op::Reject, 1), "CARD-TS-0001");
        let tr = test_rec();
        let rep = run(&sealed(vec![idea(), req(), tr, c, a, j]));
        assert_eq!(rules(&rep), vec![LIFECYCLE]);
        assert_eq!(rep.findings[0].msg, "op reject is illegal from accepted");
        assert_eq!(rep.items["REQ-TS-0001"].state, State::Accepted);
        let rep = run(&sealed(vec![with_card(
            rec("REQ-TS-0009", Op::Accept, 1),
            "CARD-TS-0001",
        )]));
        assert!(rules(&rep).contains(&LIFECYCLE));
    }

    #[test]
    fn a_legal_carded_life() {
        let c = card(
            "CARD-TS-0001",
            &[
                "IDEA-TS-0001:accept:1",
                "REQ-TS-0001:accept:1",
                "REQ-TS-0001:revise:2",
                "IDEA-TS-0002:split:1",
            ],
        );
        let mut rv = with_card(rec("REQ-TS-0001", Op::Revise, 2), "CARD-TS-0001");
        rv.source = vec!["D-164".into()];
        rv.from = vec!["IDEA-TS-0001".into()];
        let mut t2 = test_rec();
        t2.op = Op::Revise;
        t2.rev = 2;
        t2.covers = vec!["REQ-TS-0001@2".into()];
        t2.text = Some("Covers the new wording.\n".into());
        let mut sp = with_card(rec("IDEA-TS-0002", Op::Split, 1), "CARD-TS-0001");
        sp.split_from = Some("IDEA-TS-0001".into());
        let rs = sealed(vec![
            idea(),
            req(),
            test_rec(),
            c,
            with_card(rec("IDEA-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
            with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
            rv,
            t2,
            sp,
        ]);
        let rep = run(&rs);
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
        assert_eq!(rep.items["REQ-TS-0001"].state, State::Accepted);
        assert_eq!(rep.items["REQ-TS-0001"].rev, 2);
        assert_eq!(rep.items["IDEA-TS-0002"].state, State::Deferred);
        assert_eq!(
            rep.deferred,
            vec!["IDEA-TS-0002 rev 1: later (review 2027-01-01)".to_string()]
        );
        assert_eq!(
            notices(&rep)[0],
            "::notice title=ram deferred::IDEA-TS-0002 rev 1: later (review 2027-01-01)"
        );
        assert!(rep.waiting.is_empty());
        // The same records, now in the base, are not re-verified by a verifier that trusts nothing.
        let fs = files(&rs);
        let rep = check(&fs, &fs, opts(), &NoVerifierYet);
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
        // As new records, every carded one is refused by the stage-2 verifier,
        // and what builds on them falls with them: the revise meets a REQ
        // that is still proposed (so its card is out of place), the TEST
        // cites a rev that never came, the split's source is not accepted.
        let rep = check(&fs, &BTreeMap::new(), opts(), &NoVerifierYet);
        let refused: Vec<&Finding> = rep
            .findings
            .iter()
            .filter(|f| f.rule == CARD_UNVERIFIED)
            .collect();
        let files: Vec<&str> = refused.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(
            files,
            vec![
                "000004-IDEA-TS-0001.ram",
                "000005-REQ-TS-0001.ram",
                "000008-IDEA-TS-0002.ram"
            ]
        );
        assert_eq!(
            rules(&rep),
            vec![CARD, CARD_UNVERIFIED, LIFECYCLE, MISSING_ID]
        );
        assert_eq!(rep.items["IDEA-TS-0001"].state, State::Proposed);
        assert_eq!(rep.items["REQ-TS-0001"].state, State::Proposed);
        assert!(!rep.items.contains_key("IDEA-TS-0002"));
        assert_eq!(
            refused[0].msg,
            "CARD-TS-0001 for IDEA-TS-0001 accept rev 1: no grid-approval key is pinned, so no card is trusted"
        );
    }

    #[test]
    fn card_rules() {
        // A carded op without a card (revise of an accepted item).
        let c = card("CARD-TS-0001", &["REQ-TS-0001:accept:1"]);
        let mut rv = rec("REQ-TS-0001", Op::Revise, 2);
        rv.from = vec!["IDEA-TS-0001".into()];
        let base = vec![
            idea(),
            req(),
            test_rec(),
            c.clone(),
            with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
        ];
        let mut rs = base.clone();
        rs.push(rv.clone());
        let rep = run(&sealed(rs));
        assert_eq!(rules(&rep), vec![CARD]);
        assert_eq!(rep.findings[0].msg, "op revise on this REQ needs a card");
        // A free op that names a card.
        let mut fr = req();
        fr.op = Op::Revise;
        fr.rev = 2;
        fr.text = Some("New.\n".into());
        fr.card = Some("CARD-TS-0001".into());
        let rep = run(&sealed(vec![idea(), req(), c.clone(), fr]));
        assert_eq!(rules(&rep), vec![CARD]);
        assert_eq!(rep.findings[0].msg, "a free op names a card");
        // A card that does not approve this exact record.
        let other = card("CARD-TS-0001", &["REQ-TS-0001:accept:2"]);
        let rep = run(&sealed(vec![
            idea(),
            req(),
            test_rec(),
            other,
            with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
        ]));
        assert_eq!(rules(&rep), vec![CARD]);
        assert_eq!(
            rep.findings[0].msg,
            "CARD-TS-0001 does not approve REQ-TS-0001:accept:1"
        );
        // An approval used twice.
        let c2 = card("CARD-TS-0001", &["REQ-TS-0001:defer:1"]);
        let d = with_card(rec("REQ-TS-0001", Op::Defer, 1), "CARD-TS-0001");
        let rep = run(&sealed(vec![idea(), req(), c2, d.clone(), d]));
        assert_eq!(rules(&rep), vec![CARD]);
        assert_eq!(
            rep.findings[0].msg,
            "CARD-TS-0001's approval of REQ-TS-0001:defer:1 is used twice"
        );
        // A card that does not exist (yet).
        let rep = run(&sealed(vec![
            idea(),
            req(),
            with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
        ]));
        assert_eq!(rules(&rep), vec![MISSING_ID]);
        assert_eq!(rep.findings[0].msg, "CARD-TS-0001 does not exist (yet)");
        // A refusing verifier.
        struct No;
        impl CardVerifier for No {
            fn verify(&self, card: &Record, r: &Record, a: &str, b: bool) -> Result<(), String> {
                assert!(!b, "a record new in the PR is not a base record");
                assert!(a.ends_with(&hex(&r.payload_hash())));
                Err(format!("{} {} bad signature", card.id, r.id))
            }
        }
        let fs = files(&sealed(base));
        let rep = check(&fs, &BTreeMap::new(), opts(), &No);
        assert_eq!(rules(&rep), vec![CARD_UNVERIFIED]);
        assert_eq!(
            rep.findings[0].msg,
            "CARD-TS-0001 REQ-TS-0001 bad signature"
        );
        assert_eq!(rep.items["REQ-TS-0001"].state, State::Proposed);
    }

    #[test]
    fn carded_records_chain_with_the_card_envelope_as_basis() {
        let c = card("CARD-TS-0001", &["REQ-TS-0001:accept:1"]);
        let rs = sealed(vec![
            idea(),
            req(),
            test_rec(),
            c,
            with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
            rec("REG-TS-0001", Op::Propose, 1),
        ]);
        assert_eq!(rs[5].prev, rs[4].chain_hash(Some(&[7; 32])));
        assert_ne!(rs[5].prev, rs[4].chain_hash(None));
        assert!(run(&rs).findings.is_empty());
    }

    #[test]
    fn merge_and_split_targets() {
        let c = card(
            "CARD-TS-0001",
            &["REQ-TS-0001:merge:1", "REQ-TS-0002:split:1"],
        );
        let mut m = with_card(rec("REQ-TS-0001", Op::Merge, 1), "CARD-TS-0001");
        m.into = Some("REQ-TS-0001".into());
        let rep = run(&sealed(vec![idea(), req(), c.clone(), m.clone()]));
        assert_eq!(rules(&rep), vec![LIFECYCLE]);
        assert_eq!(rep.findings[0].msg, "an item cannot merge into itself");
        // Into a rejected item.
        let c3 = card(
            "CARD-TS-0001",
            &["REQ-TS-0001:merge:1", "REQ-TS-0002:reject:1"],
        );
        let mut r2 = req();
        r2.id = "REQ-TS-0002".into();
        let j = with_card(rec("REQ-TS-0002", Op::Reject, 1), "CARD-TS-0001");
        m.into = Some("REQ-TS-0002".into());
        let rep = run(&sealed(vec![idea(), req(), r2.clone(), c3, j, m.clone()]));
        assert_eq!(rules(&rep), vec![LIFECYCLE]);
        assert_eq!(rep.findings[0].msg, "merge target REQ-TS-0002 is not live");
        // Into a live one: fine.
        let rep = run(&sealed(vec![idea(), req(), r2, c.clone(), m]));
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
        assert_eq!(rep.items["REQ-TS-0001"].state, State::MergedInto);
        // Split from an item that is not accepted.
        let mut sp = with_card(rec("REQ-TS-0002", Op::Split, 1), "CARD-TS-0001");
        sp.split_from = Some("REQ-TS-0001".into());
        let rep = run(&sealed(vec![idea(), req(), c.clone(), sp.clone()]));
        assert_eq!(rules(&rep), vec![LIFECYCLE]);
        assert_eq!(
            rep.findings[0].msg,
            "split-from REQ-TS-0001 is not accepted"
        );
        // Split from nothing.
        sp.split_from = Some("REQ-TS-0007".into());
        let rep = run(&sealed(vec![idea(), req(), c, sp]));
        assert_eq!(rules(&rep), vec![MISSING_ID]);
    }

    #[test]
    fn p1_req_untested() {
        let c = card("CARD-TS-0001", &["REQ-TS-0001:accept:1"]);
        let acc = with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001");
        let rep = run(&sealed(vec![idea(), req(), c.clone(), acc.clone()]));
        assert_eq!(rules(&rep), vec![REQ_UNTESTED]);
        assert_eq!(
            rep.findings[0].msg,
            "accepted, and no live TEST covers REQ-TS-0001@1"
        );
        assert_eq!(rep.findings[0].file, "REQ-TS-0001");
        // A TEST that covers an old revision does not count.
        let c2 = card("CARD-TS-0001", &["REQ-TS-0001:accept:2"]);
        let mut r2 = req();
        r2.op = Op::Revise;
        r2.rev = 2;
        r2.text = Some("Second.\n".into());
        let rep = run(&sealed(vec![
            idea(),
            req(),
            test_rec(),
            r2,
            c2,
            with_card(rec("REQ-TS-0001", Op::Accept, 2), "CARD-TS-0001"),
        ]));
        assert_eq!(rules(&rep), vec![REQ_UNTESTED]);
        // A tombstoned TEST does not count.
        let c3 = card(
            "CARD-TS-0001",
            &["REQ-TS-0001:accept:1", "TEST-TS-0001:tombstone:1"],
        );
        let rep = run(&sealed(vec![
            idea(),
            req(),
            test_rec(),
            c3,
            acc.clone(),
            with_card(rec("TEST-TS-0001", Op::Tombstone, 1), "CARD-TS-0001"),
        ]));
        assert_eq!(rules(&rep), vec![REQ_UNTESTED]);
        // A proposed REQ needs no test yet; a covered accepted one passes.
        assert!(run(&sealed(vec![idea(), req()])).findings.is_empty());
        assert!(
            run(&sealed(vec![idea(), req(), test_rec(), c, acc]))
                .findings
                .is_empty()
        );
    }

    #[test]
    fn p1_missing_ids() {
        // from names an IDEA that was never created.
        let rep = run(&sealed(vec![req()]));
        assert_eq!(rules(&rep), vec![MISSING_ID]);
        assert_eq!(rep.findings[0].msg, "IDEA-TS-0001 does not exist (yet)");
        // covers a REQ that does not exist, or a rev it never had.
        let rep = run(&sealed(vec![test_rec()]));
        assert_eq!(rules(&rep), vec![MISSING_ID]);
        let mut t = test_rec();
        t.covers = vec!["REQ-TS-0001@2".into()];
        let rep = run(&sealed(vec![idea(), req(), t]));
        assert_eq!(rules(&rep), vec![MISSING_ID]);
        assert_eq!(rep.findings[0].msg, "REQ-TS-0001@2 does not exist (yet)");
        // A live record that still cites a tombstoned ID.
        let c = card("CARD-TS-0001", &["IDEA-TS-0001:tombstone:1"]);
        let rep = run(&sealed(vec![
            idea(),
            req(),
            c,
            with_card(rec("IDEA-TS-0001", Op::Tombstone, 1), "CARD-TS-0001"),
        ]));
        assert_eq!(rules(&rep), vec![MISSING_ID]);
        assert_eq!(
            rep.findings[0].msg,
            "cites IDEA-TS-0001, which is tombstoned"
        );
        assert_eq!(rep.findings[0].file, "REQ-TS-0001");
    }

    #[test]
    fn p1_req_deleted_against_the_base() {
        let rs = sealed(vec![idea(), req()]);
        let base = files(&rs);
        let mut head = base.clone();
        head.remove("000001-REQ-TS-0001.ram");
        let rep = check(&head, &base, opts(), &Trust);
        // HEAD still names the removed record, so it is wrong too.
        assert_eq!(rules(&rep), vec![APPEND_ONLY, HEAD_RULE, REQ_DELETED]);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule == REQ_DELETED && f.file == "REQ-TS-0001")
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule == APPEND_ONLY && f.msg == "a base record was removed")
        );
        // Appending is fine; changing is not.
        let more = files(&sealed(vec![idea(), req(), test_rec()]));
        assert!(check(&more, &base, opts(), &Trust).findings.is_empty());
        let mut changed = base.clone();
        changed
            .get_mut("000000-IDEA-TS-0001.ram")
            .unwrap()
            .push(b'\n');
        let rep = check(&changed, &base, opts(), &Trust);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule == APPEND_ONLY && f.msg == "a base record was changed")
        );
    }

    #[test]
    fn p2_idea_orphan_and_deferred_stale() {
        let c = card("CARD-TS-0001", &["IDEA-TS-0001:accept:1"]);
        let acc = with_card(rec("IDEA-TS-0001", Op::Accept, 1), "CARD-TS-0001");
        let rep = run(&sealed(vec![idea(), c.clone(), acc.clone()]));
        assert_eq!(rules(&rep), vec![IDEA_ORPHAN]);
        assert_eq!(
            rep.findings[0].msg,
            "accepted, and no live REQ cites it in from"
        );
        // A live REQ citing it clears it; a rejected one does not.
        assert!(
            run(&sealed(vec![idea(), req(), c.clone(), acc.clone()]))
                .findings
                .is_empty()
        );
        let c2 = card(
            "CARD-TS-0001",
            &["IDEA-TS-0001:accept:1", "REQ-TS-0001:reject:1"],
        );
        let rj = with_card(rec("REQ-TS-0001", Op::Reject, 1), "CARD-TS-0001");
        let rep = run(&sealed(vec![idea(), req(), c2, acc, rj]));
        assert_eq!(rules(&rep), vec![IDEA_ORPHAN]);
        // A deferred item past its review date is stale; on the date it is not.
        let c3 = card("CARD-TS-0001", &["IDEA-TS-0001:defer:1"]);
        let mut d = with_card(rec("IDEA-TS-0001", Op::Defer, 1), "CARD-TS-0001");
        d.review = Some("2026-12-03".into());
        let rs = sealed(vec![idea(), c3.clone(), d.clone()]);
        let rep = run(&rs);
        assert_eq!(rules(&rep), vec![DEFERRED_STALE]);
        assert_eq!(
            rep.findings[0].msg,
            "review date 2026-12-03 has passed; decide it again by card"
        );
        assert_eq!(
            rep.deferred,
            vec!["IDEA-TS-0001 rev 1: later (review 2026-12-03)".to_string()]
        );
        d.review = Some(TODAY.into());
        let rep = run(&sealed(vec![idea(), c3, d]));
        assert!(rep.findings.is_empty());
        assert_eq!(rep.deferred.len(), 1, "a deferred item is always listed");
        assert!(rep.waiting.is_empty());
    }

    #[test]
    fn public_text_rule_in_records() {
        let mut i = idea();
        i.text = Some("Costs 12345 units.\n".into());
        let rep = run(&sealed(vec![i.clone()]));
        assert_eq!(rules(&rep), vec![TEXT_PUBLIC]);
        for (t, msg) in [
            (
                "\nLeading.\n",
                "text must be non-empty lines ending in one newline",
            ),
            (
                "Trailing.\n\n",
                "text must be non-empty lines ending in one newline",
            ),
            (
                "No newline.",
                "text must be non-empty lines ending in one newline",
            ),
            ("", "text must be non-empty lines ending in one newline"),
        ] {
            i.text = Some(t.into());
            let rs = sealed(vec![i.clone()]);
            let rep = check(&files(&rs), &BTreeMap::new(), opts(), &Trust);
            assert!(
                rep.findings
                    .iter()
                    .any(|f| f.rule == TEXT_PUBLIC && f.msg == msg)
                    || rules(&rep).contains(&PARSE),
                "{t:?}: {:?}",
                rep.findings
            );
        }
        i.text = Some(format!("{}\n", "a".repeat(MAX_TEXT)));
        let rep = run(&sealed(vec![i.clone()]));
        assert_eq!(
            rep.findings[0].msg,
            format!("text longer than {MAX_TEXT} bytes")
        );
        i.text = Some(format!("{}\n", "a".repeat(MAX_TEXT - 1)));
        assert!(run(&sealed(vec![i])).findings.is_empty());
        let c = card("CARD-TS-0001", &["IDEA-TS-0001:defer:1"]);
        let mut d = with_card(rec("IDEA-TS-0001", Op::Defer, 1), "CARD-TS-0001");
        d.reason = Some("until 99999 sold".into());
        let rep = run(&sealed(vec![idea(), c, d]));
        assert_eq!(rules(&rep), vec![TEXT_PUBLIC]);
        assert!(rep.findings[0].msg.starts_with("reason: a run of five"));
    }

    #[test]
    fn broken_files_stop_the_replay() {
        let rs = sealed(vec![idea(), req()]);
        let mut fs = files(&rs);
        fs.insert("notes.txt".into(), b"x".to_vec());
        let rep = check(&fs, &BTreeMap::new(), opts(), &Trust);
        assert_eq!(rules(&rep), vec![PARSE]);
        assert_eq!(
            rep.findings[0].msg,
            "not a record file name (<seq:06>-<ID>.ram)"
        );
        assert!(rep.items.is_empty(), "no replay over a broken ledger");
        let mut fs = files(&rs);
        let b = fs.remove("000001-REQ-TS-0001.ram").unwrap();
        fs.insert("000001-REQ-TS-0002.ram".into(), b);
        let rep = check(&fs, &BTreeMap::new(), opts(), &Trust);
        assert_eq!(
            rep.findings[0].msg,
            "the file name does not match seq 1 and id REQ-TS-0001"
        );
        let mut fs = files(&rs);
        fs.insert("000001-REQ-TS-0001.ram".into(), b"junk".to_vec());
        let rep = check(&fs, &BTreeMap::new(), opts(), &Trust);
        assert_eq!(rules(&rep), vec![PARSE]);
        assert_eq!(rep.records, 1);
        assert_eq!(
            rep.findings[0].to_string(),
            "ram-parse: ram/000001-REQ-TS-0001.ram: no empty line after the header"
        );
    }

    #[test]
    fn approvals_bind_the_approved_content() {
        let mut a = with_card(rec("REQ-TS-0001", Op::Revise, 2), "CARD-TS-0001");
        a.from = vec!["IDEA-TS-0001".into()];
        let approved = format!("REQ-TS-0001:revise:2:{}", hex(&a.payload_hash()));
        let mut c = card("CARD-TS-0001", &["REQ-TS-0001:accept:1"]);
        c.approves.push(approved.clone());
        let lead = || {
            vec![
                idea(),
                req(),
                test_rec(),
                c.clone(),
                with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
            ]
        };
        // The approved content passes (and its TEST follows the new rev).
        let mut t2 = test_rec();
        t2.op = Op::Revise;
        t2.rev = 2;
        t2.covers = vec!["REQ-TS-0001@2".into()];
        t2.text = Some("Covers rev 2.\n".into());
        let mut rs = lead();
        rs.push(a.clone());
        rs.push(t2);
        let rep = run(&sealed(rs));
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
        assert_eq!(rep.items["REQ-TS-0001"].rev, 2);
        // Other content under the same ID, op and rev is refused.
        let mut b = a.clone();
        b.text = Some("Something else.\n".into());
        let mut rs = lead();
        rs.push(b);
        let rep = run(&sealed(rs));
        assert_eq!(rules(&rep), vec![CARD], "{:?}", rep.findings);
        assert_eq!(
            rep.findings[0].msg,
            "CARD-TS-0001 approved REQ-TS-0001:revise:2 with other content (phash differs)"
        );
        assert_eq!(rep.items["REQ-TS-0001"].rev, 1);
    }

    #[test]
    fn one_envelope_backs_one_card() {
        let c1 = card("CARD-TS-0001", &["REQ-TS-0001:accept:1"]);
        let c2 = card("CARD-TS-0002", &["REQ-TS-0001:accept:1"]);
        let rep = run(&sealed(vec![idea(), req(), c1, c2.clone()]));
        assert_eq!(rules(&rep), vec![CARD]);
        assert_eq!(
            rep.findings[0].msg,
            "envelope digest already used by CARD-TS-0001; an envelope backs one CARD"
        );
        assert_eq!(rep.findings[0].file, "000003-CARD-TS-0002.ram");
        assert!(!rep.items.contains_key("CARD-TS-0002"));
        // A second card with its own envelope is fine.
        let mut c3 = c2;
        c3.envelope = Some([8; 32]);
        let rep = run(&sealed(vec![
            idea(),
            req(),
            card("CARD-TS-0001", &["IDEA-TS-0001:accept:1"]),
            c3,
        ]));
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
    }

    #[test]
    fn head_names_the_last_record_and_chain_head() {
        let rs = sealed(vec![idea(), req()]);
        let fs = files(&rs);
        let want = head_text(1, &rs[1].chain_hash(None));
        assert_eq!(fs[HEAD], want.clone().into_bytes());
        assert!(want.starts_with("seq: 1\nhead: "));
        assert_eq!(want.len(), "seq: 1\nhead: \n".len() + 64);
        assert!(run(&rs).findings.is_empty());
        let mut m = fs.clone();
        m.remove(HEAD);
        let rep = check(&m, &BTreeMap::new(), opts(), &Trust);
        assert_eq!(rules(&rep), vec![HEAD_RULE]);
        assert_eq!(
            rep.findings[0].msg,
            "missing: it names the last seq and the chain head"
        );
        assert_eq!(
            rep.findings[0].to_string(),
            "ram-head: ram/HEAD: missing: it names the last seq and the chain head"
        );
        let mut m = fs.clone();
        m.insert(
            HEAD.into(),
            head_text(0, &rs[0].chain_hash(None)).into_bytes(),
        );
        let rep = check(&m, &BTreeMap::new(), opts(), &Trust);
        assert_eq!(rules(&rep), vec![HEAD_RULE]);
        assert!(
            rep.findings[0]
                .msg
                .starts_with("does not name the last record and chain head")
        );
        let mut m = BTreeMap::new();
        m.insert(HEAD.to_string(), b"seq: 0\n".to_vec());
        let rep = check(&m, &BTreeMap::new(), opts(), &Trust);
        assert_eq!(rules(&rep), vec![HEAD_RULE]);
        assert_eq!(
            rep.findings[0].msg,
            "there are no records, so there is no HEAD"
        );
        // HEAD moves on every append, so the base's HEAD is not append-only.
        let more = files(&sealed(vec![idea(), req(), test_rec()]));
        assert!(check(&more, &fs, opts(), &Trust).findings.is_empty());
    }

    #[test]
    fn reverify_all_checks_base_cards_too() {
        let c = card("CARD-TS-0001", &["REQ-TS-0001:accept:1"]);
        let rs = sealed(vec![
            idea(),
            req(),
            test_rec(),
            c,
            with_card(rec("REQ-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
        ]);
        let fs = files(&rs);
        assert!(check(&fs, &fs, opts(), &NoVerifierYet).findings.is_empty());
        let all = Options {
            today: TODAY,
            reverify_all: true,
        };
        let rep = check(&fs, &fs, all, &NoVerifierYet);
        assert_eq!(rules(&rep), vec![CARD_UNVERIFIED]);
        assert_eq!(rep.findings[0].file, "000004-REQ-TS-0001.ram");
        assert!(check(&fs, &fs, all, &Trust).findings.is_empty());
        // The verifier is told which records are base records (S5: a base
        // record's envelope is not time-checked again).
        struct OnlyBase;
        impl CardVerifier for OnlyBase {
            fn verify(&self, _: &Record, _: &Record, _: &str, b: bool) -> Result<(), String> {
                if b { Ok(()) } else { Err("new".into()) }
            }
        }
        assert!(check(&fs, &fs, all, &OnlyBase).findings.is_empty());
        let rep = check(&fs, &BTreeMap::new(), opts(), &OnlyBase);
        assert_eq!(rules(&rep), vec![CARD_UNVERIFIED]);
        assert_eq!(rep.findings[0].msg, "new");
    }

    #[test]
    fn accepted_tests_and_regs_are_not_emptied() {
        // A REG is accepted only with a test.
        let reg = rec("REG-TS-0001", Op::Propose, 1);
        let c = card("CARD-TS-0001", &["REG-TS-0001:accept:1"]);
        let acc = with_card(rec("REG-TS-0001", Op::Accept, 1), "CARD-TS-0001");
        let rep = run(&sealed(vec![reg.clone(), c.clone(), acc.clone()]));
        assert_eq!(rules(&rep), vec![LIFECYCLE]);
        assert_eq!(rep.findings[0].msg, "a REG is accepted only with a test");
        let mut reg_t = reg.clone();
        reg_t.test = Some("crates/xtask/src/ram.rs::tests::r".into());
        let rep = run(&sealed(vec![reg_t.clone(), c, acc.clone()]));
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
        assert_eq!(rep.items["REG-TS-0001"].state, State::Accepted);
        // Revising an accepted REG needs a card, and it may not drop the test.
        let mut rv = rec("REG-TS-0001", Op::Revise, 2);
        rv.test = reg_t.test.clone();
        let c2 = card(
            "CARD-TS-0001",
            &["REG-TS-0001:accept:1", "REG-TS-0001:revise:2"],
        );
        let rep = run(&sealed(vec![
            reg_t.clone(),
            c2.clone(),
            acc.clone(),
            rv.clone(),
        ]));
        assert_eq!(rules(&rep), vec![CARD]);
        assert_eq!(rep.findings[0].msg, "op revise on this REG needs a card");
        rv.card = Some("CARD-TS-0001".into());
        assert!(
            run(&sealed(vec![
                reg_t.clone(),
                c2.clone(),
                acc.clone(),
                rv.clone()
            ]))
            .findings
            .is_empty()
        );
        rv.test = None;
        let rep = run(&sealed(vec![reg_t, c2, acc, rv]));
        assert_eq!(rules(&rep), vec![LIFECYCLE]);
        assert_eq!(
            rep.findings[0].msg,
            "an accepted TEST or REG keeps its test"
        );
        // An accepted TEST keeps covering every REQ it covered.
        let mut r2 = req();
        r2.id = "REQ-TS-0002".into();
        let mut t = test_rec();
        t.covers = vec!["REQ-TS-0001@1".into(), "REQ-TS-0002@1".into()];
        let mut tv = with_card(rec("TEST-TS-0001", Op::Revise, 2), "CARD-TS-0001");
        let c3 = card(
            "CARD-TS-0001",
            &["TEST-TS-0001:accept:1", "TEST-TS-0001:revise:2"],
        );
        let lead = vec![
            idea(),
            req(),
            r2,
            t,
            c3,
            with_card(rec("TEST-TS-0001", Op::Accept, 1), "CARD-TS-0001"),
        ];
        let mut rs = lead.clone();
        rs.push(tv.clone());
        let rep = run(&sealed(rs));
        assert_eq!(rules(&rep), vec![LIFECYCLE]);
        assert_eq!(
            rep.findings[0].msg,
            "an accepted TEST still covers every REQ it covered; dropped: REQ-TS-0002"
        );
        tv.covers = vec!["REQ-TS-0001@1".into(), "REQ-TS-0002@1".into()];
        let mut rs = lead;
        rs.push(tv);
        let rep = run(&sealed(rs));
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
        assert_eq!(rep.items["TEST-TS-0001"].state, State::Accepted);
    }

    /// Deterministic generated inputs: byte edits of valid records. Parsing
    /// never panics; whatever parses re-renders to bytes that parse back to
    /// the same record; the check never panics on any of them.
    #[test]
    fn parse_round_trip_over_generated_inputs() {
        let rs = sealed(every_shape());
        let seeds: Vec<Vec<u8>> = rs.iter().map(|r| r.render().into_bytes()).collect();
        let alphabet = b": \n-0179afAZD.REQ@";
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = |n: usize| {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((x >> 33) as usize) % n.max(1)
        };
        let (mut parsed, mut refused) = (0, 0);
        for _ in 0..3000 {
            let k = next(seeds.len());
            let mut b = seeds[k].clone();
            for _ in 0..=next(3) {
                let at = next(b.len());
                match next(5) {
                    0 => b[at] = alphabet[next(alphabet.len())],
                    1 => {
                        b.remove(at);
                    }
                    2 => b.insert(at, alphabet[next(alphabet.len())]),
                    3 => b.truncate(at),
                    _ => b[at] = (next(256)) as u8,
                }
                if b.is_empty() {
                    break;
                }
            }
            match parse(&b) {
                Ok(r) => {
                    parsed += 1;
                    let c = canonical(&r);
                    let again = parse(c.render().as_bytes()).unwrap();
                    assert_eq!(again, c, "{:?}", String::from_utf8_lossy(&b));
                    assert_eq!(canonical(&again).render(), c.render());
                }
                Err(e) => {
                    refused += 1;
                    assert!(!e.is_empty());
                }
            }
            let mut m = BTreeMap::new();
            m.insert(format!("{:06}-{}.ram", rs[k].seq, rs[k].id), b);
            let _ = check(&m, &BTreeMap::new(), opts(), &Trust);
        }
        assert!(
            parsed > 0 && refused > 0,
            "{parsed} parsed, {refused} refused"
        );
    }

    #[test]
    fn read_base_reads_ram_under_the_base_tree() {
        let d = flynn_testkit::tempdir("xt-ram-base");
        assert!(
            read_base(&d.join("nope"))
                .unwrap_err()
                .contains("the base tree is not a directory")
        );
        assert!(read_base(&d).unwrap().is_empty(), "no ram/ = an empty base");
        std::fs::create_dir(d.join("ram")).unwrap();
        std::fs::write(d.join("ram/HEAD"), "x").unwrap();
        let got = read_base(&d).unwrap();
        assert_eq!(got.keys().collect::<Vec<_>>(), vec!["HEAD"]);
    }

    #[test]
    fn read_dir_returns_files_and_flags_the_rest() {
        let d = flynn_testkit::tempdir("xt-ram-dir");
        std::fs::write(d.join("000000-IDEA-TS-0001.ram"), "a").unwrap();
        std::fs::create_dir(d.join("sub")).unwrap();
        std::fs::write(d.join("big.ram"), vec![b'x'; MAX_FILE + 100]).unwrap();
        let got = read_dir(&d).unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got["000000-IDEA-TS-0001.ram"], b"a".to_vec());
        assert_eq!(got["sub/"], Vec::<u8>::new());
        assert_eq!(got["big.ram"].len(), MAX_FILE + 1);
        assert!(
            read_dir(&d.join("missing"))
                .unwrap_err()
                .contains("missing")
        );
        let rep = check(&got, &BTreeMap::new(), opts(), &Trust);
        assert_eq!(rep.findings.len(), 3);
    }
}
