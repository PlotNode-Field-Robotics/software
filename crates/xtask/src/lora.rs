//! `xtask lora-verify`: the public check of the LORA certificate (stage 2,
//! slice S4, D-164 #5, D-167 #1).
//!
//! LORA (the private tool in `flynnos/`) signs a text-free certificate
//! (`lora-cert/1`). The gate must not depend on product code, so this module
//! is its own reader: the parser, the RFC 6962 Merkle hash and the signature
//! seam are written again here, and the tests pin the same known answers
//! that the LORA crate pins (`known_answers_match_the_lora_crate`).
//!
//! The certificate, one field per line, no source text, no file names:
//!
//! ```text
//! lora-cert/1
//! root <hex>            Merkle root over the leaves (RFC 6962 shape)
//! leaves <n>            number of utterances
//! covered <n>           utterances an IDEA quotes exactly
//! disposed chatter=<n> context=<n> question=<n> superseded-by=<n>
//! undisposed <n>
//! leaf <hex>            every utterance id, in append order
//! disp <hex> <kind> [<hex>]
//! idea <name> <hex>...  utterances the IDEA quotes exactly
//! suggest <name>        IDEA with no quote (agent suggestion)
//! signer <name>
//! sig <hex>             hex of an armored SSHSIG over `lora-cert/1\0` + body
//! ```
//!
//! The body is every byte before the `signer` line. The signature is an
//! SSHSIG in the namespace `lora-cert/1`, by the one LORA key pinned by a
//! FLYNN KEY card (D-167 #1; the slot is `locks/lora.pub`). The key sits
//! behind [`CertVerifier`], so the later ARCADE key (or another key type)
//! changes one impl and nothing else.
//!
//! What is checked, in this order, and every failure is a finding:
//! 1. the file parses (strict, capped, never panics): `lora-parse`,
//!    `lora-unsigned`;
//! 2. the signature is by the pinned key: `lora-signature`;
//! 3. the certificate agrees with itself: root recomputed from the leaves,
//!    counts, every disp and idea id is a leaf: `lora-root`, `lora-count`,
//!    `lora-link`;
//! 4. every utterance (`U-<64 hex>`) that a RAM IDEA or REQ cites in
//!    `source` is a leaf of the signed root: `lora-idea-root`, `lora-ram`;
//! 5. the root only grows: `--prev-cert FILE` is parsed and its signature
//!    checked with the same pin (`lora-prev`), then its leaves must be a
//!    prefix of the new ones: the first N leaves, N being the old leaf
//!    count, must hash to the old root (no proofs needed, the certificate
//!    carries every leaf): `lora-shrunk`, `lora-not-append-only`. The first
//!    certificate has no predecessor: `--prev-cert none --genesis`.
//!
//! CI must take the previous certificate from the base ref's exported tree,
//! never from the PR checkout, and must treat exit code 3 as a warning.
//! Known limits: the certificate has no freshness counter, so replaying an
//! older but longer signed certificate is not caught; and the `idea` lines
//! of the certificate are not matched against RAM ids (RAM IDEAs are checked
//! against the root, not the other way round), which is intended.
//!
//! Utterances that are neither covered by an IDEA nor disposed are listed
//! apart from findings (watch-only, exit code 3), because the gate does not
//! block on them yet. Not part of ci-ok.

use crate::ram::{self, Kind};
use crate::util::truncate;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// A 32-byte utterance id or hash.
pub type Id = [u8; 32];
/// A finding: rule id and message.
pub type Bad = (&'static str, String);

/// Large enough for `MAX_LEAVES` leaf and disp lines plus ideas.
pub const MAX_CERT: usize = 32 * 1024 * 1024;
pub const MAX_LEAVES: usize = 100_000;
/// Header, leaves, disps, ideas, suggestions, signer and sig.
pub const MAX_LINES: usize = 4 * MAX_LEAVES + 16;
pub const MAX_SIG: usize = 16 * 1024;
pub const MAX_PIN: usize = 16 * 1024;
pub const MAX_FINDINGS: usize = 100;
/// The SSHSIG namespace of a LORA certificate.
pub const NAMESPACE: &str = "lora-cert/1";
const SIGN_TAG: &[u8] = b"lora-cert/1\0";

pub const PARSE: &str = "lora-parse";
pub const UNSIGNED: &str = "lora-unsigned";
pub const SIGNATURE: &str = "lora-signature";
pub const ROOT: &str = "lora-root";
pub const COUNT: &str = "lora-count";
pub const LINK: &str = "lora-link";
pub const IDEA_ROOT: &str = "lora-idea-root";
pub const RAM_FILE: &str = "lora-ram";
pub const SHRUNK: &str = "lora-shrunk";
pub const NOT_APPEND_ONLY: &str = "lora-not-append-only";
pub const PIN: &str = "lora-pin";
pub const PREV: &str = "lora-prev";
pub const UNDISPOSED: &str = "lora-undisposed";

// ---------------------------------------------------------------------------
// Hex and numbers
// ---------------------------------------------------------------------------

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Lowercase hex of even length (any length, at most `max_bytes` bytes).
fn from_hex(s: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let raw = s.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(2) || raw.len() / 2 > max_bytes {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    raw.chunks(2)
        .map(|p| Some((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

/// Exactly 64 lowercase hex characters.
pub fn parse_id(s: &str) -> Option<Id> {
    from_hex(s, 32)?.try_into().ok()
}

/// Decimal digits, no leading zero (except `0`), at most seven digits.
fn parse_num(s: &str) -> Option<usize> {
    let ok = !s.is_empty()
        && s.len() <= 7
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    ok.then(|| s.parse().ok()).flatten()
}

/// ASCII letters, digits, `-` and `_`, 1 to 64 long (LORA's `valid_name`).
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

// ---------------------------------------------------------------------------
// Merkle root (RFC 6962 shape)
// ---------------------------------------------------------------------------

fn sha(parts: &[&[u8]]) -> Id {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn leaf_hash(id: &Id) -> Id {
    sha(&[&[0x00], id])
}

fn node_hash(l: &Id, r: &Id) -> Id {
    sha(&[&[0x01], l, r])
}

/// The largest power of two strictly below `n` (`n >= 2`).
fn split_point(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn tree_hash(h: &[Id]) -> Id {
    match h.len() {
        0 => sha(&[]),
        1 => h[0],
        n => {
            let (l, r) = h.split_at(split_point(n));
            node_hash(&tree_hash(l), &tree_hash(r))
        }
    }
}

/// The root over `leaves`, in order.
pub fn merkle_root(leaves: &[Id]) -> Id {
    let hashes: Vec<Id> = leaves.iter().map(leaf_hash).collect();
    tree_hash(&hashes)
}

// ---------------------------------------------------------------------------
// The certificate
// ---------------------------------------------------------------------------

/// Why an utterance needs no IDEA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disp {
    Chatter,
    Context,
    Question,
    SupersededBy(Id),
}

impl Disp {
    fn slot(&self) -> usize {
        match self {
            Disp::Chatter => 0,
            Disp::Context => 1,
            Disp::Question => 2,
            Disp::SupersededBy(_) => 3,
        }
    }
}

/// A parsed certificate. `parse` guarantees only the shape; [`Cert::check`]
/// compares the parts with each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cert {
    pub root: Id,
    pub leaves: Vec<Id>,
    pub covered: usize,
    pub disposed: [usize; 4],
    pub undisposed: usize,
    pub disps: Vec<(Id, Disp)>,
    pub ideas: Vec<(String, Vec<Id>)>,
    pub suggests: Vec<String>,
    pub signer: String,
    pub sig: Vec<u8>,
    /// Length of the signed body: every byte before the `signer` line.
    pub body_len: usize,
}

fn bad<T>(rule: &'static str, line: usize, why: &str) -> Result<T, Bad> {
    Err((rule, format!("line {line}: {why}")))
}

/// `key value` -> value.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key)?.strip_prefix(' ')
}

fn parse_disposed(v: &str) -> Option<[usize; 4]> {
    let mut out = [0usize; 4];
    let mut it = v.split(' ');
    for (slot, key) in ["chatter", "context", "question", "superseded-by"]
        .iter()
        .enumerate()
    {
        out[slot] = parse_num(it.next()?.strip_prefix(key)?.strip_prefix('=')?)?;
    }
    it.next().is_none().then_some(out)
}

fn parse_disp(v: &str) -> Option<(Id, Disp)> {
    let parts: Vec<&str> = v.split(' ').collect();
    let id = parse_id(parts.first()?)?;
    let kind = match (*parts.get(1)?, parts.len()) {
        ("chatter", 2) => Disp::Chatter,
        ("context", 2) => Disp::Context,
        ("question", 2) => Disp::Question,
        ("superseded-by", 3) => Disp::SupersededBy(parse_id(parts[2])?),
        _ => return None,
    };
    Some((id, kind))
}

fn parse_idea(v: &str) -> Option<(String, Vec<Id>)> {
    let mut it = v.split(' ');
    let name = it.next()?;
    if !valid_name(name) {
        return None;
    }
    let ids: Option<Vec<Id>> = it.map(parse_id).collect();
    let ids = ids?;
    (!ids.is_empty()).then(|| (name.to_string(), ids))
}

/// Parse a signed certificate. Strict and capped: printable ASCII and LF
/// only, at most [`MAX_CERT`] bytes and [`MAX_LEAVES`] of each list, fields in
/// the fixed order, canonical numbers and lowercase hex. Never panics.
pub fn parse(bytes: &[u8]) -> Result<Cert, Bad> {
    if bytes.len() > MAX_CERT {
        return Err((PARSE, format!("larger than {MAX_CERT} bytes")));
    }
    if !bytes
        .iter()
        .all(|b| *b == b'\n' || (0x20..=0x7e).contains(b))
    {
        return Err((PARSE, "not printable ASCII and LF".to_string()));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| (PARSE, "not UTF-8".to_string()))?;
    let text = text
        .strip_suffix('\n')
        .ok_or((PARSE, "no final LF".to_string()))?;
    if bytes.iter().filter(|b| **b == b'\n').count() > MAX_LINES {
        return Err((PARSE, "too many lines".to_string()));
    }
    let lines: Vec<&str> = text.split('\n').collect();
    let head = |i: usize, key: &str| -> Result<&str, Bad> {
        let l = *lines
            .get(i)
            .ok_or((PARSE, format!("line {}: truncated", i + 1)))?;
        field(l, key).map_or_else(|| bad(PARSE, i + 1, &format!("expected `{key} ...`")), Ok)
    };
    if lines.first() != Some(&"lora-cert/1") {
        return bad(PARSE, 1, "not a lora-cert/1 certificate");
    }
    let num = |i: usize, key: &str, max: usize| -> Result<usize, Bad> {
        match parse_num(head(i, key)?) {
            Some(n) if n <= max => Ok(n),
            _ => bad(PARSE, i + 1, "not a plain number in range"),
        }
    };
    let root = parse_id(head(1, "root")?).map_or_else(|| bad(PARSE, 2, "bad root"), Ok)?;
    let leaf_count = num(2, "leaves", MAX_LEAVES)?;
    let covered = num(3, "covered", MAX_LEAVES)?;
    let disposed = parse_disposed(head(4, "disposed")?)
        .map_or_else(|| bad(PARSE, 5, "bad disposed counts"), Ok)?;
    let undisposed = num(5, "undisposed", MAX_LEAVES)?;

    let mut cert = Cert {
        root,
        leaves: vec![],
        covered,
        disposed,
        undisposed,
        disps: vec![],
        ideas: vec![],
        suggests: vec![],
        signer: String::new(),
        sig: vec![],
        body_len: 0,
    };
    let mut off: usize = lines.iter().take(6).map(|l| l.len() + 1).sum();
    let (mut last, mut have_signer, mut have_sig) = (0u8, false, false);
    for (i, line) in lines.iter().enumerate().skip(6) {
        let n = i + 1;
        let Some((word, v)) = line.split_once(' ') else {
            return bad(PARSE, n, "no field");
        };
        let rank: u8 = match word {
            "leaf" => 0,
            "disp" => 1,
            "idea" => 2,
            "suggest" => 3,
            "signer" => 4,
            "sig" => 5,
            _ => return bad(PARSE, n, "unknown field"),
        };
        if rank < last || (rank >= 4 && rank == last) {
            return bad(PARSE, n, "field out of order");
        }
        last = rank;
        match rank {
            0 => {
                let id = parse_id(v).map_or_else(|| bad(PARSE, n, "bad leaf"), Ok)?;
                if cert.leaves.len() >= MAX_LEAVES {
                    return bad(PARSE, n, "too many leaves");
                }
                cert.leaves.push(id);
            }
            1 => cert
                .disps
                .push(parse_disp(v).map_or_else(|| bad(PARSE, n, "bad disp"), Ok)?),
            2 => cert
                .ideas
                .push(parse_idea(v).map_or_else(|| bad(PARSE, n, "bad idea"), Ok)?),
            3 if valid_name(v) => cert.suggests.push(v.to_string()),
            3 => return bad(PARSE, n, "bad suggest"),
            4 if valid_name(v) => {
                cert.signer = v.to_string();
                cert.body_len = off;
                have_signer = true;
            }
            4 => return bad(PARSE, n, "bad signer"),
            _ => {
                if !have_signer {
                    return bad(PARSE, n, "sig before signer");
                }
                cert.sig = from_hex(v, MAX_SIG).map_or_else(|| bad(PARSE, n, "bad sig"), Ok)?;
                have_sig = true;
            }
        }
        off += line.len() + 1;
    }
    if !have_signer || !have_sig {
        return Err((UNSIGNED, "no signer and sig lines".to_string()));
    }
    if cert.leaves.len() != leaf_count {
        return Err((
            COUNT,
            "the leaves line differs from the leaf lines".to_string(),
        ));
    }
    Ok(cert)
}

impl Cert {
    /// Utterances that are neither covered by an IDEA nor disposed, in leaf
    /// order.
    pub fn undisposed_ids(&self) -> Vec<Id> {
        let covered: BTreeSet<&Id> = self.ideas.iter().flat_map(|(_, v)| v).collect();
        let disposed: BTreeSet<&Id> = self.disps.iter().map(|(i, _)| i).collect();
        self.leaves
            .iter()
            .filter(|i| !covered.contains(i) && !disposed.contains(i))
            .copied()
            .collect()
    }

    /// The certificate against itself: the root, the counts and the links.
    pub fn check(&self) -> Vec<Bad> {
        let mut out: Vec<Bad> = vec![];
        let leaves: BTreeSet<&Id> = self.leaves.iter().collect();
        if leaves.len() != self.leaves.len() {
            out.push((COUNT, "a leaf appears twice".to_string()));
        }
        if merkle_root(&self.leaves) != self.root {
            out.push((ROOT, "the root is not the root of the leaves".to_string()));
        }
        let mut seen: BTreeSet<&Id> = BTreeSet::new();
        let mut counts = [0usize; 4];
        for (id, d) in &self.disps {
            counts[d.slot()] += 1;
            if !leaves.contains(id) {
                out.push((LINK, format!("disp for {} is not in the root", short(id))));
            }
            if !seen.insert(id) {
                out.push((COUNT, format!("{} has two dispositions", short(id))));
            }
            if let Disp::SupersededBy(by) = d
                && (!leaves.contains(by) || by == id)
            {
                out.push((LINK, format!("{} is superseded by a bad id", short(id))));
            }
        }
        if counts != self.disposed {
            out.push((
                COUNT,
                "disposed counts differ from the disp lines".to_string(),
            ));
        }
        let mut names: BTreeSet<&str> = BTreeSet::new();
        let mut covered: BTreeSet<&Id> = BTreeSet::new();
        for (name, ids) in &self.ideas {
            if !names.insert(name) {
                out.push((COUNT, format!("idea {} appears twice", truncate(name, 64))));
            }
            for id in ids {
                if !leaves.contains(id) {
                    out.push((
                        LINK,
                        format!("idea {} quotes {} not in the root", name, short(id)),
                    ));
                }
                covered.insert(id);
            }
        }
        if covered.len() != self.covered {
            out.push((COUNT, "covered differs from the idea lines".to_string()));
        }
        if self.undisposed_ids().len() != self.undisposed {
            out.push((COUNT, "undisposed differs from the leaves".to_string()));
        }
        out
    }
}

fn short(id: &Id) -> String {
    format!("U-{}", &to_hex(id)[..12])
}

// ---------------------------------------------------------------------------
// The signature seam
// ---------------------------------------------------------------------------

/// Checks the signature of a certificate. The real LORA key type follows
/// D-167 #1; swapping it means writing one impl.
pub trait CertVerifier {
    /// `message` is [`signing_input`]; `sig` is the decoded `sig` field.
    fn verify(&self, message: &[u8], sig: &[u8]) -> Result<(), String>;
}

/// The exact bytes that LORA signs: the tag, then the body.
pub fn signing_input(body: &[u8]) -> Vec<u8> {
    let mut m = SIGN_TAG.to_vec();
    m.extend_from_slice(body);
    m
}

/// The one LORA key, an OpenSSH P-256 key pinned in `locks/lora.pub`,
/// checked with the gate's own `sshsig` crate.
pub struct PinnedSsh {
    key: sshsig::PublicKey,
}

impl PinnedSsh {
    /// Read the pin file: `#` lines and blank lines are skipped and exactly
    /// one OpenSSH `ecdsa-sha2-nistp256` public key line must remain.
    pub fn from_pin_file(text: &str) -> Result<PinnedSsh, String> {
        let mut keys = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        let line = keys.next().ok_or("no LORA key is pinned yet")?;
        if keys.next().is_some() {
            return Err("more than one key line".to_string());
        }
        let key = sshsig::PublicKey::from_openssh(line).map_err(|e| e.to_string())?;
        if key.alg != sshsig::ALG_ECDSA {
            return Err(format!("the key is not {}", sshsig::ALG_ECDSA));
        }
        Ok(PinnedSsh { key })
    }
}

impl CertVerifier for PinnedSsh {
    fn verify(&self, message: &[u8], sig: &[u8]) -> Result<(), String> {
        let text = std::str::from_utf8(sig).map_err(|_| "the signature is not text")?;
        let s = sshsig::SshSig::from_armored(text).map_err(|e| e.to_string())?;
        if s.namespace != NAMESPACE {
            return Err(format!("the namespace is not {NAMESPACE}"));
        }
        s.verify(&self.key, message).map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------

/// What `verify` found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub findings: Vec<Bad>,
    pub undisposed: Vec<Id>,
    pub leaves: usize,
    pub ideas: usize,
    pub suggests: usize,
    pub signer: String,
}

impl Report {
    fn push(&mut self, b: Bad) {
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(b);
        }
    }

    /// `rule: message`, the form the CLI prints as an error annotation.
    pub fn finding_lines(&self) -> Vec<String> {
        self.findings
            .iter()
            .map(|(r, m)| format!("{r}: {m}"))
            .collect()
    }

    /// The watch-only lines: how many utterances are undisposed, and the
    /// first few.
    pub fn undisposed_lines(&self) -> Vec<String> {
        let mut out = vec![format!(
            "{UNDISPOSED}: {} of {} utterances are neither covered by an IDEA nor disposed",
            self.undisposed.len(),
            self.leaves
        )];
        out.extend(
            self.undisposed
                .iter()
                .take(10)
                .map(|i| format!("{UNDISPOSED}: {}", short(i))),
        );
        out
    }
}

/// The utterance ids (`U-<id>` with the prefix removed) that RAM IDEA and
/// REQ records cite in `source`, as `(record id, id text)`, and the files that did
/// not parse.
fn ram_citations(ram: &BTreeMap<String, Vec<u8>>) -> (BTreeSet<(String, String)>, Vec<Bad>) {
    let mut cites = BTreeSet::new();
    let mut bad_files = vec![];
    for (name, bytes) in ram {
        if !name.ends_with(".ram") {
            continue;
        }
        match ram::parse(bytes) {
            Err(e) => bad_files.push((
                RAM_FILE,
                format!("ram/{}: {}", truncate(name, 80), truncate(&e, 120)),
            )),
            Ok(rec) if rec.kind == Kind::Idea || rec.kind == Kind::Req => {
                for s in &rec.source {
                    if let Some(u) = s.strip_prefix("U-") {
                        cites.insert((rec.id.clone(), u.to_string()));
                    }
                }
            }
            Ok(_) => {}
        }
    }
    (cites, bad_files)
}

/// Check one certificate. `prev` is the earlier certificate's bytes, if
/// there is one; it must itself parse, be signed by the same key and agree
/// with itself.
pub fn verify(
    cert_bytes: &[u8],
    verifier: &dyn CertVerifier,
    ram: &BTreeMap<String, Vec<u8>>,
    prev: Option<&[u8]>,
) -> Report {
    let mut rep = Report::default();
    let cert = match parse(cert_bytes) {
        Ok(c) => c,
        Err(b) => {
            rep.push(b);
            return rep;
        }
    };
    rep.leaves = cert.leaves.len();
    rep.ideas = cert.ideas.len();
    rep.suggests = cert.suggests.len();
    rep.signer = cert.signer.clone();
    // The parser guarantees body_len <= len; `get` keeps a wrong value from panicking.
    let body = cert_bytes.get(..cert.body_len).unwrap_or(&[]);
    if let Err(e) = verifier.verify(&signing_input(body), &cert.sig) {
        rep.push((
            SIGNATURE,
            format!("not signed by the pinned LORA key: {}", truncate(&e, 120)),
        ));
    }
    for b in cert.check() {
        rep.push(b);
    }
    let leaves: BTreeSet<&Id> = cert.leaves.iter().collect();
    let (cites, bad_files) = ram_citations(ram);
    for b in bad_files {
        rep.push(b);
    }
    for (idea, u) in &cites {
        match parse_id(u) {
            Some(id) if leaves.contains(&id) => {}
            Some(_) => rep.push((
                IDEA_ROOT,
                format!(
                    "{idea} cites U-{} which is not in the signed root",
                    truncate(u, 16)
                ),
            )),
            None => rep.push((
                IDEA_ROOT,
                format!(
                    "{idea} cites U-{} which is not a 64 hex utterance id",
                    truncate(u, 16)
                ),
            )),
        }
    }
    let old = prev.map(|b| previous(b, verifier));
    if let Some(Err(b)) = &old {
        rep.push(b.clone());
    }
    if let Some(Ok((n, old_root))) = old {
        match cert.leaves.get(..n) {
            None => rep.push((
                SHRUNK,
                format!(
                    "{} leaves now, {n} before: the root shrank",
                    cert.leaves.len()
                ),
            )),
            Some(old) if merkle_root(old) != old_root => rep.push((
                NOT_APPEND_ONLY,
                format!("the first {n} leaves no longer hash to the previous root"),
            )),
            Some(_) => {}
        }
    }
    rep.undisposed = cert.undisposed_ids();
    rep
}

// ---------------------------------------------------------------------------
// Files and arguments
// ---------------------------------------------------------------------------

/// The old leaf count and root of a previous certificate that parses, is
/// signed by the pinned key and agrees with itself.
fn previous(bytes: &[u8], verifier: &dyn CertVerifier) -> Result<(usize, Id), Bad> {
    let fail = |why: String| {
        (
            PREV,
            format!("the previous certificate: {}", truncate(&why, 160)),
        )
    };
    let c = parse(bytes).map_err(|(r, m)| fail(format!("{r}: {m}")))?;
    let body = bytes.get(..c.body_len).unwrap_or(&[]);
    verifier
        .verify(&signing_input(body), &c.sig)
        .map_err(|e| fail(format!("not signed by the pinned LORA key: {e}")))?;
    if let Some((r, m)) = c.check().into_iter().next() {
        return Err(fail(format!("{r}: {m}")));
    }
    Ok((c.leaves.len(), c.root))
}

/// `--prev-cert FILE`, or `--prev-cert none --genesis` for the first
/// certificate. Returns the file to read, if any.
pub fn parse_prev(prev_cert: &str, genesis: bool) -> Result<Option<&str>, String> {
    match (prev_cert, genesis) {
        ("none", true) => Ok(None),
        ("none", false) => Err("--prev-cert none needs --genesis".to_string()),
        (_, true) => Err("--genesis goes with --prev-cert none".to_string()),
        (p, false) => Ok(Some(p)),
    }
}

fn read_capped(path: &str, max: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() || meta.len() > max as u64 {
        return Err(format!("{path}: not a regular file of at most {max} bytes"));
    }
    let mut b = vec![];
    std::fs::File::open(path)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut b))
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(b)
}

/// Read the files and check. An `Err` is a failure to even start (no
/// pinned key, unreadable input).
pub fn run(cert: &str, pin: &str, ram_dir: &str, prev: Option<&str>) -> Result<Report, String> {
    let cert_bytes = read_capped(cert, MAX_CERT)?;
    let pin_text = String::from_utf8(read_capped(pin, MAX_PIN)?)
        .map_err(|_| format!("{PIN}: {pin}: not UTF-8"))?;
    let verifier = PinnedSsh::from_pin_file(&pin_text).map_err(|e| format!("{PIN}: {pin}: {e}"))?;
    let ram = ram::read_dir(Path::new(ram_dir))?;
    let prev_bytes = prev.map(|p| read_capped(p, MAX_CERT)).transpose()?;
    Ok(verify(&cert_bytes, &verifier, &ram, prev_bytes.as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flynn_testkit::TestKey;

    // ---- fixtures ------------------------------------------------------

    fn id(seed: u8, i: usize) -> Id {
        sha(&[&[seed], &(i as u64).to_be_bytes()])
    }

    fn key() -> TestKey {
        TestKey::plain(7)
    }

    fn pinned() -> PinnedSsh {
        PinnedSsh::from_pin_file(&key().pub_line("lora-test")).unwrap()
    }

    /// The canonical body, built the way the LORA tool writes it (this is
    /// the independent writer for the parser), with every count computed.
    fn body(
        leaves: &[Id],
        disps: &[(Id, Disp)],
        ideas: &[(&str, Vec<Id>)],
        suggests: &[&str],
    ) -> String {
        let covered: BTreeSet<Id> = ideas.iter().flat_map(|(_, v)| v.clone()).collect();
        let disposed: BTreeSet<Id> = disps.iter().map(|(i, _)| *i).collect();
        let undisposed = leaves
            .iter()
            .filter(|i| !covered.contains(*i) && !disposed.contains(*i))
            .count();
        let mut c = [0usize; 4];
        for (_, d) in disps {
            c[d.slot()] += 1;
        }
        let mut s = String::from("lora-cert/1\n");
        s += &format!("root {}\n", to_hex(&merkle_root(leaves)));
        s += &format!("leaves {}\n", leaves.len());
        s += &format!("covered {}\n", covered.len());
        s += &format!(
            "disposed chatter={} context={} question={} superseded-by={}\n",
            c[0], c[1], c[2], c[3]
        );
        s += &format!("undisposed {undisposed}\n");
        for l in leaves {
            s += &format!("leaf {}\n", to_hex(l));
        }
        for (i, d) in disps {
            let (name, by) = match d {
                Disp::Chatter => ("chatter", None),
                Disp::Context => ("context", None),
                Disp::Question => ("question", None),
                Disp::SupersededBy(b) => ("superseded-by", Some(b)),
            };
            match by {
                Some(b) => s += &format!("disp {} {name} {}\n", to_hex(i), to_hex(b)),
                None => s += &format!("disp {} {name}\n", to_hex(i)),
            }
        }
        for (n, v) in ideas {
            let h: Vec<String> = v.iter().map(|i| to_hex(i)).collect();
            s += &format!("idea {n} {}\n", h.join(" "));
        }
        for n in suggests {
            s += &format!("suggest {n}\n");
        }
        s
    }

    fn sign_with(body: &str, k: &TestKey, ns: &str) -> Vec<u8> {
        let armored = k.sign(&signing_input(body.as_bytes()), ns, 0, 0);
        format!("{body}signer test\nsig {}\n", to_hex(armored.as_bytes())).into_bytes()
    }

    fn sign(body: &str) -> Vec<u8> {
        sign_with(body, &key(), NAMESPACE)
    }

    /// A deterministic certificate of `n` utterances: every third is covered
    /// by an IDEA, every third disposed, and the rest are disposed too
    /// unless `open` leaves them undisposed.
    fn generated(seed: u8, n: usize, open: bool) -> (Vec<Id>, String) {
        let leaves: Vec<Id> = (0..n).map(|i| id(seed, i)).collect();
        let mut disps = vec![];
        let mut ideas: Vec<(String, Vec<Id>)> = vec![];
        for (i, l) in leaves.iter().enumerate() {
            match i % 3 {
                0 => {
                    let name = format!("IDEA-GEN-{:04}", i / 3 + 1);
                    ideas.push((name, vec![*l]));
                }
                1 => disps.push((
                    *l,
                    match (i / 3) % 4 {
                        0 => Disp::Chatter,
                        1 => Disp::Context,
                        2 => Disp::Question,
                        _ => Disp::SupersededBy(leaves[0]),
                    },
                )),
                _ if !open => disps.push((*l, Disp::Chatter)),
                _ => {}
            }
        }
        let ideas: Vec<(&str, Vec<Id>)> =
            ideas.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
        let b = body(&leaves, &disps, &ideas, &["IDEA-SUG-0001"]);
        (leaves, b)
    }

    fn rules(r: &Report) -> Vec<&'static str> {
        r.findings.iter().map(|f| f.0).collect()
    }

    fn no_ram() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::new()
    }

    fn clean(cert: &[u8]) -> Report {
        verify(cert, &pinned(), &no_ram(), None)
    }

    fn idea_record(source: &str) -> Vec<u8> {
        format!(
            "v: 1\nseq: 0\nkind: 1\nsv: 1\nsver: 1\nprev: {z}\nphash: {z}\n\nid: IDEA-TOWER-0001\nop: propose\nrev: 1\nsource: {source}\ntext-sha256: {z}\n\nwords\n",
            z = "0".repeat(64)
        )
        .into_bytes()
    }

    fn ram_with(source: &str) -> BTreeMap<String, Vec<u8>> {
        let mut m = BTreeMap::new();
        m.insert(
            "000000-IDEA-TOWER-0001.ram".to_string(),
            idea_record(source),
        );
        m.insert("HEAD".to_string(), b"seq: 0\n".to_vec());
        m
    }

    // ---- known answers shared with the LORA crate ----------------------

    /// The same vectors that `flynnos/crates/lora/src/merkle.rs` pins: leaves
    /// are `[i; 32]` for i in 0..n, the root is RFC 6962 with the 0x00 leaf
    /// and 0x01 node prefixes. If either side drifts, one of the two fails.
    #[test]
    fn known_answers_match_the_lora_crate() {
        for (n, want) in [
            (
                1u8,
                "7f9c9e31ac8256ca2f258583df262dbc7d6f68f2a03043d5c99a4ae5a7396ce9",
            ),
            (
                2,
                "28fb81e496897e0ce886f08602392e9239b65c659041e5202163e58ad898f444",
            ),
            (
                3,
                "ba8d94b7fbcecae7b81c4c80574fe24734a6917bf9c1ecd66ff3e0c34ead4620",
            ),
            (
                5,
                "85e20cac1f02fda7bcdb2fc3f908568c57018c77815f1fa361acad13994f08bf",
            ),
        ] {
            let leaves: Vec<Id> = (0..n).map(|i| [i; 32]).collect();
            assert_eq!(to_hex(&merkle_root(&leaves)), want, "n = {n}");
        }
    }

    #[test]
    fn merkle_shape() {
        let l: Vec<Id> = (0..5u8).map(|i| [i; 32]).collect();
        assert_eq!(merkle_root(&[]), sha(&[]));
        assert_eq!(
            to_hex(&merkle_root(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(merkle_root(&l[..1]), leaf_hash(&l[0]));
        assert_ne!(merkle_root(&l[..1]), l[0]);
        assert_eq!(
            merkle_root(&l[..2]),
            node_hash(&leaf_hash(&l[0]), &leaf_hash(&l[1]))
        );
        let a = node_hash(&leaf_hash(&l[0]), &leaf_hash(&l[1]));
        let b = node_hash(&leaf_hash(&l[2]), &leaf_hash(&l[3]));
        assert_eq!(
            merkle_root(&l),
            node_hash(&node_hash(&a, &b), &leaf_hash(&l[4]))
        );
        assert_ne!(leaf_hash(&l[0]), sha(&[&l[0]]));
        let mut swapped = l.clone();
        swapped.swap(0, 1);
        assert_ne!(merkle_root(&l), merkle_root(&swapped));
        for (n, k) in [(2, 1), (3, 2), (4, 2), (5, 4), (8, 4), (9, 8)] {
            assert_eq!(split_point(n), k, "n = {n}");
        }
    }

    #[test]
    fn signing_input_is_the_tag_then_the_body() {
        assert_eq!(signing_input(b"abc"), b"lora-cert/1\0abc".to_vec());
        assert_eq!(signing_input(b""), b"lora-cert/1\0".to_vec());
    }

    // ---- small parsers -------------------------------------------------

    #[test]
    fn hex_and_numbers() {
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(from_hex("00abff", 3), Some(vec![0, 0xab, 0xff]));
        assert_eq!(from_hex("00abff", 2), None);
        assert_eq!(from_hex("00ABff", 3), None);
        assert_eq!(from_hex("abc", 3), None);
        assert_eq!(from_hex("", 3), None);
        assert_eq!(from_hex("0g", 3), None);
        assert_eq!(from_hex("g0", 3), None);
        assert_eq!(from_hex("`0", 3), None);
        assert_eq!(from_hex("0:", 3), None);
        assert_eq!(from_hex("09afaf", 3), Some(vec![9, 0xaf, 0xaf]));
        assert_eq!(parse_id(&"ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(parse_id(&"ab".repeat(31)), None);
        assert_eq!(parse_id(&"ab".repeat(33)), None);
        assert_eq!(parse_id(&"AB".repeat(32)), None);
        assert_eq!(parse_num("0"), Some(0));
        assert_eq!(parse_num("7"), Some(7));
        assert_eq!(parse_num("1234567"), Some(1_234_567));
        assert_eq!(parse_num("12345678"), None);
        assert_eq!(parse_num("01"), None);
        assert_eq!(parse_num(""), None);
        assert_eq!(parse_num("-1"), None);
        assert_eq!(parse_num("1a"), None);
        assert_eq!(parse_num(" 1"), None);
    }

    #[test]
    fn names() {
        assert!(valid_name("IDEA-TOWER-0001"));
        assert!(valid_name("a_b-9"));
        assert!(valid_name(&"a".repeat(64)));
        assert!(!valid_name(&"a".repeat(65)));
        assert!(!valid_name(""));
        assert!(!valid_name("a b"));
        assert!(!valid_name("a.b"));
        assert!(!valid_name("é"));
    }

    #[test]
    fn line_parsers() {
        assert_eq!(field("root abc", "root"), Some("abc"));
        assert_eq!(field("rootabc", "root"), None);
        assert_eq!(field("roo abc", "root"), None);
        assert_eq!(
            parse_disposed("chatter=1 context=2 question=3 superseded-by=4"),
            Some([1, 2, 3, 4])
        );
        for b in [
            "chatter=1 context=2 question=3",
            "chatter=1 context=2 question=3 superseded-by=4 x=5",
            "context=2 chatter=1 question=3 superseded-by=4",
            "chatter=01 context=2 question=3 superseded-by=4",
            "chatter=1 context=2 question=3 superseded-by",
            "chatter=1 context=2 question=3 superseded-by=",
            "chatter 1 context=2 question=3 superseded-by=4",
        ] {
            assert_eq!(parse_disposed(b), None, "{b}");
        }
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        assert_eq!(
            parse_disp(&format!("{a} chatter")),
            Some(([0xaa; 32], Disp::Chatter))
        );
        assert_eq!(
            parse_disp(&format!("{a} context")),
            Some(([0xaa; 32], Disp::Context))
        );
        assert_eq!(
            parse_disp(&format!("{a} question")),
            Some(([0xaa; 32], Disp::Question))
        );
        assert_eq!(
            parse_disp(&format!("{a} superseded-by {b}")),
            Some(([0xaa; 32], Disp::SupersededBy([0xbb; 32])))
        );
        for bad in [
            a.clone(),
            format!("{a} chatter {b}"),
            format!("{a} superseded-by"),
            format!("{a} superseded-by x"),
            format!("{a} other"),
            "zz chatter".to_string(),
            String::new(),
        ] {
            assert_eq!(parse_disp(&bad), None, "{bad}");
        }
        assert_eq!(
            parse_idea(&format!("IDEA-1 {a} {b}")),
            Some(("IDEA-1".to_string(), vec![[0xaa; 32], [0xbb; 32]]))
        );
        for bad in [
            "IDEA-1".to_string(),
            "IDEA-1 ".to_string(),
            format!("bad name {a}"),
            format!("IDEA-1 {a}  {b}"),
            format!("IDEA-1 {a} zz"),
            format!(" {a}"),
        ] {
            assert_eq!(parse_idea(&bad), None, "{bad:?}");
        }
    }

    // ---- the clean control, the round trip -----------------------------

    #[test]
    fn clean_control_passes() {
        let (leaves, b) = generated(1, 12, false);
        let cert = sign(&b);
        let rep = clean(&cert);
        assert_eq!(rep.findings, vec![], "{:?}", rep.findings);
        assert!(rep.undisposed.is_empty());
        assert_eq!(rep.leaves, 12);
        assert_eq!(rep.ideas, 4);
        assert_eq!(rep.suggests, 1);
        assert_eq!(rep.signer, "test");
        let c = parse(&cert).unwrap();
        assert_eq!(c.leaves, leaves);
        assert_eq!(c.root, merkle_root(&leaves));
        assert_eq!(c.body_len, b.len());
        assert!(c.check().is_empty());
    }

    /// Generated inputs: for many sizes and seeds the certificate parses back
    /// to what was put in, checks clean, and the writer is deterministic.
    #[test]
    fn generated_round_trip() {
        for seed in [1u8, 2, 3] {
            for n in (0..=40).chain([63, 64, 65, 100]) {
                for open in [false, true] {
                    let (leaves, b) = generated(seed, n, open);
                    let (leaves2, b2) = generated(seed, n, open);
                    assert_eq!((&leaves, &b), (&leaves2, &b2));
                    let cert = sign(&b);
                    assert_eq!(cert, sign(&b), "signatures are deterministic");
                    let c = parse(&cert).unwrap_or_else(|e| panic!("n={n}: {e:?}"));
                    assert_eq!(c.leaves, leaves, "n={n}");
                    assert_eq!(c.leaves.len(), n);
                    assert_eq!(c.covered, n.div_ceil(3), "n={n}");
                    assert_eq!(c.suggests, vec!["IDEA-SUG-0001".to_string()]);
                    assert!(c.check().is_empty(), "n={n}: {:?}", c.check());
                    let rep = clean(&cert);
                    assert_eq!(rep.findings, vec![], "n={n}");
                    let expect_open = if open { n / 3 } else { 0 };
                    assert_eq!(rep.undisposed.len(), expect_open, "n={n} open={open}");
                    assert_eq!(c.undisposed, expect_open);
                    for u in &rep.undisposed {
                        assert!(leaves.contains(u));
                    }
                }
            }
        }
    }

    #[test]
    fn undisposed_are_reported_not_failed() {
        let (leaves, b) = generated(1, 9, true);
        let rep = clean(&sign(&b));
        assert!(rep.findings.is_empty());
        assert_eq!(rep.undisposed, vec![leaves[2], leaves[5], leaves[8]]);
        let lines = rep.undisposed_lines();
        assert_eq!(
            lines[0],
            "lora-undisposed: 3 of 9 utterances are neither covered by an IDEA nor disposed"
        );
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[1], format!("lora-undisposed: {}", short(&leaves[2])));
        assert!(rep.finding_lines().is_empty());
    }

    #[test]
    fn undisposed_lines_show_at_most_ten() {
        let rep = Report {
            undisposed: (0..25).map(|i| id(9, i)).collect(),
            leaves: 30,
            ..Report::default()
        };
        assert_eq!(rep.undisposed_lines().len(), 11);
    }

    #[test]
    fn short_ids_are_twelve_hex_characters() {
        assert_eq!(short(&[0xab; 32]), "U-abababababab");
    }

    // ---- refused certificates ------------------------------------------

    #[test]
    fn tampered_after_signing_is_refused() {
        let (_, b) = generated(1, 12, false);
        let cert = String::from_utf8(sign(&b)).unwrap();
        // One flipped hex digit in a leaf, in the root, in a count, in an idea.
        let first_leaf = cert.find("\nleaf ").unwrap() + 6;
        let root = cert.find("root ").unwrap() + 5;
        let covered = cert.find("covered ").unwrap() + 8;
        let idea = cert.find("\nidea ").unwrap() + 6;
        for at in [first_leaf, root, covered, idea] {
            let mut bytes = cert.clone().into_bytes();
            bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
            let rep = clean(&bytes);
            assert!(
                rules(&rep).contains(&SIGNATURE),
                "at {at}: {:?}",
                rep.findings
            );
        }
        // A whole line removed or added.
        let without = cert.replacen("suggest IDEA-SUG-0001\n", "", 1);
        assert!(rules(&clean(without.as_bytes())).contains(&SIGNATURE));
        let with = cert.replacen(
            "suggest IDEA-SUG-0001\n",
            "suggest IDEA-SUG-0001\nsuggest IDEA-SUG-0002\n",
            1,
        );
        assert!(rules(&clean(with.as_bytes())).contains(&SIGNATURE));
    }

    #[test]
    fn unsigned_is_refused() {
        let (_, b) = generated(1, 6, false);
        let rep = clean(b.as_bytes());
        assert_eq!(rules(&rep), vec![UNSIGNED]);
        let only_signer = format!("{b}signer test\n");
        assert_eq!(rules(&clean(only_signer.as_bytes())), vec![UNSIGNED]);
        let sig_first = format!("{b}sig 00\n");
        assert_eq!(rules(&clean(sig_first.as_bytes())), vec![PARSE]);
        let empty_sig = format!("{b}signer test\nsig \n");
        assert_eq!(rules(&clean(empty_sig.as_bytes())), vec![PARSE]);
        let junk_sig = sign(&b);
        let junk = String::from_utf8(junk_sig).unwrap();
        let cut = junk.rfind("sig ").unwrap();
        let junk = format!("{}sig {}\n", &junk[..cut], "00".repeat(40));
        assert_eq!(rules(&clean(junk.as_bytes())), vec![SIGNATURE]);
    }

    #[test]
    fn wrong_key_and_wrong_namespace_are_refused() {
        let (_, b) = generated(1, 6, false);
        let other = TestKey::plain(8);
        let rep = clean(&sign_with(&b, &other, NAMESPACE));
        assert_eq!(rules(&rep), vec![SIGNATURE]);
        assert!(
            rep.findings[0].1.contains("does not match"),
            "{:?}",
            rep.findings
        );
        let rep = clean(&sign_with(&b, &key(), "git"));
        assert_eq!(rules(&rep), vec![SIGNATURE]);
        assert!(
            rep.findings[0].1.contains("namespace"),
            "{:?}",
            rep.findings
        );
        // The signed text must be the body with the tag: a bare-body signature fails.
        let armored = key().sign(b.as_bytes(), NAMESPACE, 0, 0);
        let cert = format!("{b}signer test\nsig {}\n", to_hex(armored.as_bytes()));
        assert_eq!(rules(&clean(cert.as_bytes())), vec![SIGNATURE]);
        // Binary garbage in the signature field.
        let cert = format!("{b}signer test\nsig {}\n", to_hex(&[0xff, 0xfe, 0xfd]));
        assert_eq!(rules(&clean(cert.as_bytes())), vec![SIGNATURE]);
        let cert = format!("{b}signer test\nsig {}\n", to_hex(b"not armored"));
        assert_eq!(rules(&clean(cert.as_bytes())), vec![SIGNATURE]);
    }

    /// Signed by the right key but inconsistent inside: each is its own rule.
    #[test]
    fn signed_but_inconsistent_is_refused() {
        let (leaves, _) = generated(1, 6, false);
        let a = leaves[0];
        let b = leaves[1];
        let ghost = id(99, 0);
        let good =
            |disps: &[(Id, Disp)], ideas: &[(&str, Vec<Id>)]| body(&leaves, disps, ideas, &[]);
        let all_chatter: Vec<(Id, Disp)> =
            leaves[1..].iter().map(|l| (*l, Disp::Chatter)).collect();
        let base = good(&all_chatter, &[("IDEA-A-0001", vec![a])]);
        assert_eq!(rules(&clean(&sign(&base))), Vec::<&str>::new());
        let run = |from: &str, to: &str| rules(&clean(&sign(&base.replacen(from, to, 1))));
        let root_line = format!("root {}", to_hex(&merkle_root(&leaves)));
        assert_eq!(
            run(&root_line, &format!("root {}", "00".repeat(32))),
            vec![ROOT]
        );
        assert_eq!(run("covered 1", "covered 2"), vec![COUNT]);
        assert_eq!(run("undisposed 0", "undisposed 1"), vec![COUNT]);
        assert_eq!(run("chatter=5", "chatter=4"), vec![COUNT]);
        // A leaf listed twice (and the count line updated to match).
        let dup = base.replacen("leaves 6", "leaves 7", 1).replacen(
            "\ndisp ",
            &format!("\nleaf {}\ndisp ", to_hex(&a)),
            1,
        );
        let r = rules(&clean(&sign(&dup)));
        assert!(r.contains(&COUNT) && r.contains(&ROOT), "{r:?}");
        // disp for an utterance that is not a leaf.
        let extra = base.replacen(
            "\nidea ",
            &format!("\ndisp {} chatter\nidea ", to_hex(&ghost)),
            1,
        );
        let r = rules(&clean(&sign(&extra)));
        assert!(r.contains(&LINK), "{r:?}");
        // idea quoting an utterance that is not a leaf.
        let ghost_idea = good(&all_chatter, &[("IDEA-A-0001", vec![a, ghost])]);
        let r = rules(&clean(&sign(&ghost_idea)));
        assert!(r.contains(&LINK), "{r:?}");
        // Two dispositions for one utterance.
        let twice = good(
            &[all_chatter.clone(), vec![(b, Disp::Question)]].concat(),
            &[("IDEA-A-0001", vec![a])],
        );
        let r = rules(&clean(&sign(&twice)));
        assert!(r.contains(&COUNT), "{r:?}");
        // superseded-by itself or by a stranger.
        for by in [b, ghost] {
            let mut d = all_chatter.clone();
            d[0] = (b, Disp::SupersededBy(by));
            let r = rules(&clean(&sign(&good(&d, &[("IDEA-A-0001", vec![a])]))));
            assert!(r.contains(&LINK), "{r:?}");
        }
        // Two ideas with one name.
        let same = good(
            &all_chatter[1..],
            &[("IDEA-A-0001", vec![a]), ("IDEA-A-0001", vec![b])],
        );
        let r = rules(&clean(&sign(&same)));
        assert!(r.contains(&COUNT), "{r:?}");
        // The leaves line does not match the leaf lines.
        let r = rules(&clean(&sign(&base.replacen("leaves 6", "leaves 5", 1))));
        assert_eq!(r, vec![COUNT]);
    }

    #[test]
    fn shrunk_and_rewritten_roots_are_refused() {
        let (_, b9) = generated(1, 9, false);
        let (_, b12) = generated(1, 12, false);
        let (_, b5) = generated(1, 5, false);
        let (_, b4) = generated(1, 4, false);
        let (_, b0) = generated(1, 0, false);
        let (_, other9) = generated(2, 9, false);
        let (_, other12) = generated(2, 12, false);
        let prev9 = sign(&b9);
        let v = |b: &str, p: Option<&[u8]>| verify(&sign(b), &pinned(), &no_ram(), p);
        assert!(v(&b9, Some(&prev9)).findings.is_empty());
        assert!(v(&b12, Some(&prev9)).findings.is_empty());
        let r = v(&b5, Some(&prev9));
        assert_eq!(rules(&r), vec![SHRUNK]);
        assert_eq!(r.findings[0].1, "5 leaves now, 9 before: the root shrank");
        // The same length or longer with a rewritten prefix.
        assert_eq!(rules(&v(&other9, Some(&prev9))), vec![NOT_APPEND_ONLY]);
        assert_eq!(rules(&v(&other12, Some(&prev9))), vec![NOT_APPEND_ONLY]);
        // Genesis: nothing to compare.
        assert!(v(&b5, None).findings.is_empty());
        // A previous certificate of nothing: the root of nothing.
        assert!(v(&b5, Some(&sign(&b0))).findings.is_empty());
        // A true prefix, and a rewritten one.
        assert!(v(&b12, Some(&sign(&b4))).findings.is_empty());
        let (_, o4) = generated(2, 4, false);
        assert_eq!(rules(&v(&b12, Some(&sign(&o4)))), vec![NOT_APPEND_ONLY]);
    }

    #[test]
    fn the_previous_certificate_must_itself_be_good() {
        let (_, b9) = generated(1, 9, false);
        let (_, b12) = generated(1, 12, false);
        let v = |p: &[u8]| verify(&sign(&b12), &pinned(), &no_ram(), Some(p));
        assert!(v(&sign(&b9)).findings.is_empty());
        let wrong_key = sign_with(&b9, &TestKey::plain(8), NAMESPACE);
        let tampered = String::from_utf8(sign(&b9))
            .unwrap()
            .replacen("leaves 9", "leaves 8", 1);
        // Signed, but the root does not match the leaves.
        let root_line = format!("root {}", to_hex(&merkle_root(&generated(1, 9, false).0)));
        let bad_root = sign(&b9.replacen(&root_line, &format!("root {}", "00".repeat(32)), 1));
        for (what, prev) in [
            ("unsigned", b9.clone().into_bytes()),
            ("wrong key", wrong_key),
            ("tampered", tampered.into_bytes()),
            ("inconsistent", bad_root),
            ("garbage", b"garbage".to_vec()),
            ("empty", vec![]),
        ] {
            let r = v(&prev);
            assert_eq!(rules(&r), vec![PREV], "{what}: {:?}", r.findings);
            assert!(
                r.findings[0].1.starts_with("the previous certificate: "),
                "{what}"
            );
        }
    }

    // ---- RAM IDEAs against the root ------------------------------------

    #[test]
    fn ram_ideas_must_cite_utterances_in_the_root() {
        let (leaves, b) = generated(1, 6, false);
        let cert = sign(&b);
        let inside = format!("U-{}", to_hex(&leaves[4]));
        let outside = format!("U-{}", to_hex(&id(77, 1)));
        let run = |source: &str| verify(&cert, &pinned(), &ram_with(source), None);
        assert!(run(&inside).findings.is_empty());
        assert!(run("D-164").findings.is_empty());
        assert!(run(&format!("D-164 {inside}")).findings.is_empty());
        let r = run(&outside);
        assert_eq!(rules(&r), vec![IDEA_ROOT]);
        assert!(r.findings[0].1.starts_with("IDEA-TOWER-0001 cites U-"));
        assert!(r.findings[0].1.contains("not in the signed root"));
        let r = run(&format!("{inside} {outside}"));
        assert_eq!(rules(&r), vec![IDEA_ROOT]);
        // Not a 64 hex id, so it cannot be a leaf.
        let r = run("U-abc123");
        assert_eq!(rules(&r), vec![IDEA_ROOT]);
        assert!(r.findings[0].1.contains("not a 64 hex"));
        // A REQ cites utterances in `source` too; other kinds, files that
        // are not records, and directories are not read.
        let req = |src: &str| {
            String::from_utf8(idea_record(src))
                .unwrap()
                .replace("kind: 1", "kind: 2")
                .replace("id: IDEA-TOWER-0001", "id: REQ-TOWER-0001")
                .replace(
                    &format!("source: {src}\n"),
                    &format!("source: {src}\nfrom: IDEA-TOWER-0001\n"),
                )
                .into_bytes()
        };
        assert!(ram::parse(&req(&outside)).is_ok());
        let mut ram = ram_with(&inside);
        ram.insert("000001-REQ-TOWER-0001.ram".to_string(), req(&inside));
        ram.insert("notes.txt".to_string(), b"U-zz".to_vec());
        ram.insert("sub/".to_string(), vec![]);
        assert_eq!(verify(&cert, &pinned(), &ram, None).findings, vec![]);
        ram.insert("000001-REQ-TOWER-0001.ram".to_string(), req(&outside));
        let r = verify(&cert, &pinned(), &ram, None);
        assert_eq!(rules(&r), vec![IDEA_ROOT]);
        assert!(r.findings[0].1.starts_with("REQ-TOWER-0001 cites U-"));
    }

    #[test]
    fn unreadable_ram_files_are_findings() {
        let (_, b) = generated(1, 3, false);
        let mut ram = ram_with("D-164");
        ram.insert(
            "000001-IDEA-TOWER-0002.ram".to_string(),
            b"garbage".to_vec(),
        );
        let r = verify(&sign(&b), &pinned(), &ram, None);
        assert_eq!(rules(&r), vec![RAM_FILE]);
        assert!(
            r.findings[0]
                .1
                .starts_with("ram/000001-IDEA-TOWER-0002.ram: ")
        );
    }

    // ---- the pin ---------------------------------------------------------

    #[test]
    fn pin_file_rules() {
        let line = key().pub_line("lora-test");
        assert!(PinnedSsh::from_pin_file(&format!("# slot\n\n{line}\n")).is_ok());
        assert!(PinnedSsh::from_pin_file(&format!("  {line}  \n# end")).is_ok());
        let e = |t: &str| PinnedSsh::from_pin_file(t).err().unwrap_or_default();
        assert_eq!(e(""), "no LORA key is pinned yet");
        assert_eq!(e("# nothing here\n\n"), "no LORA key is pinned yet");
        assert_eq!(e(&format!("{line}\n{line}\n")), "more than one key line");
        assert!(!e("ssh-rsa AAAA").is_empty());
        assert!(!e("not a key").is_empty());
        let sk = TestKey::sk(7).pub_line("lora-test");
        assert_eq!(e(&sk), "the key is not ecdsa-sha2-nistp256");
    }

    #[test]
    fn prev_arguments() {
        assert_eq!(parse_prev("none", true), Ok(None));
        assert_eq!(
            parse_prev("base/lora.cert", false),
            Ok(Some("base/lora.cert"))
        );
        assert!(parse_prev("none", false).is_err());
        assert!(parse_prev("base/lora.cert", true).is_err());
    }

    // ---- hostile input ---------------------------------------------------

    #[test]
    fn parser_refuses_the_malformed() {
        let (_, b) = generated(1, 4, false);
        let good = String::from_utf8(sign(&b)).unwrap();
        assert!(parse(good.as_bytes()).is_ok());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            ("lf only", b"\n".to_vec()),
            ("no final lf", good.trim_end().as_bytes().to_vec()),
            ("crlf", good.replace('\n', "\r\n").into_bytes()),
            ("nul", [good.as_bytes(), b"\0"].concat()),
            ("high byte", [good.as_bytes(), &[0xc3, 0xa9]].concat()),
            ("tab", good.replacen(' ', "\t", 1).into_bytes()),
            (
                "wrong magic",
                good.replacen("lora-cert/1", "lora-cert/2", 1).into_bytes(),
            ),
            ("truncated header", b"lora-cert/1\nroot ab\n".to_vec()),
            (
                "root short",
                good.replacen("root ", "root 00", 1).into_bytes(),
            ),
            (
                "upper root",
                good.replacen("root ", "root A", 1).into_bytes(),
            ),
            (
                "leaves big",
                good.replacen("leaves 4", "leaves 100001", 1).into_bytes(),
            ),
            (
                "leaves zero pad",
                good.replacen("leaves 4", "leaves 04", 1).into_bytes(),
            ),
            (
                "blank line",
                good.replacen("\nleaf ", "\n\nleaf ", 1).into_bytes(),
            ),
            (
                "unknown field",
                good.replacen("\nleaf ", "\nbogus x\nleaf ", 1).into_bytes(),
            ),
            (
                "no field",
                good.replacen("\nleaf ", "\nlonely\nleaf ", 1).into_bytes(),
            ),
            (
                "extra spaces",
                good.replacen("leaf ", "leaf  ", 1).into_bytes(),
            ),
            (
                "bad suggest",
                good.replacen("suggest IDEA", "suggest bad name IDEA", 1)
                    .into_bytes(),
            ),
            (
                "bad signer",
                good.replacen("signer test", "signer te st", 1).into_bytes(),
            ),
            (
                "two signers",
                good.replacen("sig ", "signer again\nsig ", 1).into_bytes(),
            ),
            (
                "after sig",
                format!("{good}leaf {}\n", "00".repeat(32)).into_bytes(),
            ),
            ("two sigs", format!("{good}sig 00\n").into_bytes()),
        ];
        for (what, bytes) in cases {
            let r = parse(&bytes);
            assert!(r.is_err(), "{what} was accepted");
            let rep = clean(&bytes);
            assert!(!rep.findings.is_empty(), "{what}");
            assert_eq!(rep.findings.len(), 1, "{what}");
        }
        // Order: a leaf line after the disp lines.
        let leaf_line = good
            .lines()
            .find(|l| l.starts_with("leaf "))
            .unwrap()
            .to_string();
        let moved = good.replacen(&format!("{leaf_line}\n"), "", 1).replacen(
            "\nidea ",
            &format!("\n{leaf_line}\nidea "),
            1,
        );
        assert!(parse(moved.as_bytes()).is_err());
    }

    #[test]
    fn size_and_count_caps() {
        let big = vec![b'a'; MAX_CERT + 1];
        let e = parse(&big).unwrap_err();
        assert_eq!(e.0, PARSE);
        assert!(e.1.contains("larger than"));
        let at_cap = vec![b'\n'; MAX_CERT];
        assert_eq!(parse(&at_cap).unwrap_err().1, "too many lines");
        let many = format!(
            "lora-cert/1\nroot {}\nleaves 0\ncovered 0\ndisposed chatter=0 context=0 question=0 superseded-by=0\nundisposed 0\n{}",
            "00".repeat(32),
            format!("leaf {}\n", "00".repeat(32)).repeat(MAX_LEAVES + 1)
        );
        let e = parse(many.as_bytes()).unwrap_err();
        assert_eq!(e.1, format!("line {}: too many leaves", MAX_LEAVES + 7));
        assert!(from_hex(&"00".repeat(MAX_SIG + 1), MAX_SIG).is_none());
        assert!(from_hex(&"00".repeat(MAX_SIG), MAX_SIG).is_some());
    }

    /// A literal body written by the LORA crate's encoder
    /// (`flynnos/crates/lora/src/cert.rs`, `Certificate::encode`, on branch
    /// wip/s10-lora 1418830): five leaves `[i; 32]`, `[0, 3]` quoted by one
    /// IDEA, one chatter, one superseded-by, one undisposed, one suggestion.
    /// The signature is ours, over exactly these bytes.
    const LORA_BODY: &str = "lora-cert/1
root 85e20cac1f02fda7bcdb2fc3f908568c57018c77815f1fa361acad13994f08bf
leaves 5
covered 2
disposed chatter=1 context=0 question=0 superseded-by=1
undisposed 1
leaf 0000000000000000000000000000000000000000000000000000000000000000
leaf 0101010101010101010101010101010101010101010101010101010101010101
leaf 0202020202020202020202020202020202020202020202020202020202020202
leaf 0303030303030303030303030303030303030303030303030303030303030303
leaf 0404040404040404040404040404040404040404040404040404040404040404
disp 0101010101010101010101010101010101010101010101010101010101010101 chatter
disp 0202020202020202020202020202020202020202020202020202020202020202 superseded-by 0000000000000000000000000000000000000000000000000000000000000000
idea IDEA-X-0001 0000000000000000000000000000000000000000000000000000000000000000 0303030303030303030303030303030303030303030303030303030303030303
suggest IDEA-X-0002
";

    #[test]
    fn a_body_written_by_the_lora_crate_is_read() {
        let cert = sign(LORA_BODY);
        let c = parse(&cert).unwrap();
        assert_eq!(c.leaves.len(), 5);
        assert_eq!(c.covered, 2);
        assert_eq!(c.disposed, [1, 0, 0, 1]);
        assert_eq!(c.undisposed, 1);
        assert_eq!(c.disps[1].1, Disp::SupersededBy([0; 32]));
        assert_eq!(
            c.ideas,
            vec![("IDEA-X-0001".to_string(), vec![[0; 32], [3; 32]])]
        );
        assert_eq!(c.suggests, vec!["IDEA-X-0002".to_string()]);
        assert_eq!(c.body_len, LORA_BODY.len());
        let rep = clean(&cert);
        assert_eq!(rep.findings, vec![]);
        assert_eq!(rep.undisposed, vec![[4; 32]]);
    }

    #[test]
    fn caps_are_consistent_with_each_other() {
        // The longest legal leaf and disp lines at the leaf cap fit in a certificate.
        let leaf_line = "leaf ".len() + 64 + 1;
        let disp_line = "disp ".len() + 64 + " superseded-by ".len() + 64 + 1;
        assert!(MAX_LEAVES * (leaf_line + disp_line) < MAX_CERT);
        assert_eq!(MAX_LINES, 4 * MAX_LEAVES + 16);
    }

    /// Exactly MAX_LEAVES leaves and as many disps still parse.
    #[test]
    fn the_leaf_cap_boundary() {
        let leaves: Vec<Id> = (0..MAX_LEAVES).map(|i| id(3, i)).collect();
        let disps: Vec<(Id, Disp)> = leaves
            .iter()
            .map(|l| (*l, Disp::SupersededBy(leaves[0])))
            .collect();
        let b = body(&leaves, &disps, &[], &[]);
        let cert = sign(&b);
        assert!(cert.len() < MAX_CERT);
        let c = parse(&cert).unwrap();
        assert_eq!(c.leaves.len(), MAX_LEAVES);
        assert_eq!(c.disps.len(), MAX_LEAVES);
    }

    /// Small deterministic generator (xorshift64), so no dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// Hostile input never panics, and a changed certificate is never
    /// accepted unless only the signature's own bytes changed.
    #[test]
    fn mutated_and_truncated_certificates_never_pass_or_panic() {
        let (_, b) = generated(1, 8, false);
        let cert = sign(&b);
        let body_len = b.len();
        assert!(clean(&cert).findings.is_empty());
        // Every strict prefix.
        for n in 0..cert.len() {
            let rep = clean(&cert[..n]);
            assert!(!rep.findings.is_empty(), "prefix {n}");
        }
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for round in 0..1000 {
            let mut m = cert.clone();
            for _ in 0..1 + rng.next() % 3 {
                let at = (rng.next() as usize) % m.len();
                match rng.next() % 4 {
                    0 => m[at] = rng.next() as u8,
                    1 => m[at] = b"0123456789abcdef \n"[(rng.next() % 18) as usize],
                    2 => {
                        m.remove(at);
                    }
                    _ => m.insert(at, b"0 \nlsdc"[(rng.next() % 7) as usize]),
                }
                if m.is_empty() {
                    m.push(b'x');
                }
            }
            let rep = clean(&m);
            if rep.findings.is_empty() {
                assert!(
                    m.len() >= body_len && m[..body_len] == cert[..body_len],
                    "round {round}"
                );
            }
        }
        // Random bytes and random printable lines.
        for _ in 0..500 {
            let len = (rng.next() % 600) as usize;
            let junk: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            assert!(!clean(&junk).findings.is_empty());
            let text: Vec<u8> = (0..len)
                .map(|_| b"abcdef0123 \n-"[(rng.next() % 13) as usize])
                .collect();
            assert!(!clean(&text).findings.is_empty());
        }
    }

    #[test]
    fn findings_are_capped() {
        let mut r = Report::default();
        for i in 0..MAX_FINDINGS + 50 {
            r.push((ROOT, i.to_string()));
        }
        assert_eq!(r.findings.len(), MAX_FINDINGS);
        assert_eq!(r.finding_lines()[0], "lora-root: 0");
    }

    #[test]
    fn run_reads_files_and_reports_start_failures() {
        let d = std::env::temp_dir().join(format!("xtask-lora-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("ram")).unwrap();
        let (_, b) = generated(1, 6, false);
        std::fs::write(d.join("cert"), sign(&b)).unwrap();
        std::fs::write(d.join("pin"), key().pub_line("x")).unwrap();
        std::fs::write(d.join("empty-pin"), "# none\n").unwrap();
        std::fs::write(d.join("bin-pin"), [0xff, 0xfe]).unwrap();
        let p = |n: &str| d.join(n).to_str().unwrap().to_string();
        let rep = run(&p("cert"), &p("pin"), &p("ram"), None).unwrap();
        assert!(rep.findings.is_empty());
        let e = run(&p("cert"), &p("empty-pin"), &p("ram"), None).unwrap_err();
        assert!(
            e.starts_with("lora-pin: ") && e.ends_with("no LORA key is pinned yet"),
            "{e}"
        );
        let e = run(&p("cert"), &p("bin-pin"), &p("ram"), None).unwrap_err();
        assert!(e.contains("not UTF-8"), "{e}");
        assert!(run(&p("nope"), &p("pin"), &p("ram"), None).is_err());
        assert!(run(&p("cert"), &p("nope"), &p("ram"), None).is_err());
        assert!(run(&p("cert"), &p("pin"), &p("nope"), None).is_err());
        // A directory is not a certificate.
        assert!(read_capped(&p("ram"), 100).is_err());
        // Over the cap.
        assert!(read_capped(&p("cert"), 10).is_err());
        let len = std::fs::metadata(d.join("cert")).unwrap().len() as usize;
        assert_eq!(read_capped(&p("cert"), len).unwrap().len(), len);
        assert!(read_capped(&p("cert"), len - 1).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
