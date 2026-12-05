//! The mechanical RAM to DISC import (stage 3, slice S5; RAM section 3).
//!
//! A pure function of the `ram/` record files and the `approvals/` files:
//! the same inputs give the same batches, the same bytes and the same head on
//! any machine. Nothing here reads a clock or a random source, and the hash is
//! the caller's [`disc::Digest`].
//!
//! The RAM format is parsed again here on purpose. The gate's `ram-check`
//! (xtask) and this product crate share no code, only test vectors.
//!
//! What carries over unchanged: the payload bytes, `phash`, `kind` (IDEA 1,
//! REQ 2, CARD 3, TEST 4, REG 5), `sv`, `sver`, and the stream, which is the
//! first 8 bytes of `H("grid/ram/stream/1" || ID)`. What DISC derives itself:
//! `seq`, `prev`, chain hashes, seals, times and labels. Each RAM record is
//! its own batch with its own seal, in file order, because a RAM file does not
//! say which appends were written together. Times come in as 0 with time
//! source 0 ("unknown"): RAM has no clock, and DISC allows it (D-071).
//!
//! Labels: a record that names a `card` is stamped `joshua` (4) with a basis;
//! every other record is `ai-guess` (1).
//!
//! Stand-in (see the DISC core's TODO on the label-4 basis): DISC accepts a
//! `joshua` basis only if it is the `phash` of a record in an earlier sealed
//! batch, and it has no blob lookup yet. So each approval file a CARD names
//! goes in first, byte for byte, as the payload of one record of kind
//! [`KIND_APPROVAL`] in its own batch, and the basis of the records that CARD
//! approves is that record's `phash`, `H("grid/payload/1" || file bytes)`. When
//! DISC gains `Store::blob`, the basis becomes the envelope digest itself and
//! this record goes away; the CARD payload already carries the envelope.
//!
//! Not checked here, and verified only by the gate's `xtask ram-check`: the
//! RAM chain (`prev`), the lifecycle and text rules, the pinned-key signature
//! on each approval, nonce single use, that the CARD's `approves` equals the
//! envelope's list, the envelope's created time and expiry, and that an
//! approval file hashes to its envelope. Importing is therefore safe only for
//! a tree that already passed `xtask ram-check`; this crate refuses only what
//! it cannot import faithfully. See docs/ram.md section 3 ("Into DISC" and
//! "Signed envelopes") for what carries over and for the stand-in basis.

use disc::{append, payload_hash, Ctx, Digest, Draft, Refusal, State};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::Path;

/// Kind number given to an imported approval file (stand-in, see above).
pub const KIND_APPROVAL: u16 = 8;
/// Domain tag of the stream hash.
pub const TAG_STREAM: &[u8] = b"grid/ram/stream/1";

/// `joshua`, the label a carded record gets (D-068).
const LABEL_JOSHUA: u8 = 4;
/// `ai-guess`, the label of every other record.
const LABEL_AI_GUESS: u8 = 1;

/// The files of a RAM ledger: `(file name, bytes)` pairs, in any order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RamFiles {
    /// `ram/<seq>-<ID>.ram`: the names without a directory.
    pub records: Vec<(String, Vec<u8>)>,
    /// `approvals/<envelope>.approval`.
    pub approvals: Vec<(String, Vec<u8>)>,
}

/// One DISC batch: its drafts and the context to append them with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub drafts: Vec<Draft>,
    pub ctx: Ctx,
}

/// Why the files cannot be imported. `name` is always a file name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    /// A record file name is not `<six digits>-<ID>.ram`.
    FileName { name: String },
    /// The file numbers are not 0, 1, 2 ... without a gap or a repeat.
    Sequence { expected: u64, name: String },
    /// The header or the payload cannot be read.
    Format { name: String, why: &'static str },
    /// The header `seq` is not the number in the file name.
    SeqMismatch { name: String },
    /// `phash` is not the hash of the payload.
    PayloadHash { name: String },
    /// The kind is not the one the ID's prefix says.
    KindMismatch { name: String },
    /// A record names a card that is not an earlier CARD with an envelope.
    CardUnknown { name: String, card: String },
    /// No `approvals/<envelope>.approval` for a CARD's envelope.
    MissingApproval { envelope: String },
    /// Two files with the same name in `approvals`.
    DuplicateApproval { name: String },
    /// DISC refused batch `index` (0 based, in import order).
    Disc { index: usize, refusal: Refusal },
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ImportError {}

/// The context every imported batch uses: time 0 from source 0 (unknown),
/// ceiling `joshua`, no rule set (there is no LASER before stage 4), one step.
pub fn import_ctx() -> Ctx {
    Ctx {
        t_src: 0,
        tsrc: 0,
        ceiling: LABEL_JOSHUA,
        rules: [0u8; 32],
        steps: 1,
        signer: 0,
    }
}

/// The envelope `stream` of an ID: the first 8 bytes of
/// `H("grid/ram/stream/1" || ID)`, big-endian.
pub fn stream_of<D: Digest>(d: &D, id: &str) -> u64 {
    let h = d.digest(&[TAG_STREAM, id.as_bytes()]);
    let mut b = [0u8; 8];
    b.copy_from_slice(&h[..8]);
    u64::from_be_bytes(b)
}

/// `<six digits>-<ID>.ram` to `(seq, ID)`.
fn parse_name(name: &str) -> Option<(u64, &str)> {
    let stem = name.strip_suffix(".ram")?;
    let (seq, id) = stem.split_once('-')?;
    if seq.len() != 6 || !seq.bytes().all(|b| b.is_ascii_digit()) || kind_of_id(id).is_none() {
        return None;
    }
    Some((seq.parse().ok()?, id))
}

/// The RAM kind an ID's prefix names: `IDEA-...` 1 to `REG-...` 5.
fn kind_of_id(id: &str) -> Option<u16> {
    let (prefix, rest) = id.split_once('-')?;
    if rest.is_empty() {
        return None;
    }
    match prefix {
        "IDEA" => Some(1),
        "REQ" => Some(2),
        "CARD" => Some(3),
        "TEST" => Some(4),
        "REG" => Some(5),
        _ => None,
    }
}

/// A decimal number without a sign, a space or a leading zero.
fn num<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// 64 lowercase hex digits.
fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The header fields the import reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RamHeader {
    seq: u64,
    kind: u16,
    sv: u16,
    sver: u32,
    phash: [u8; 32],
}

fn unhex(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        // `s` was checked by `is_hex64`: every pair is two hex digits.
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0);
    }
    out
}

/// The seven header lines, in order: `v seq kind sv sver prev phash`.
fn parse_header(head: &str) -> Result<RamHeader, &'static str> {
    let lines: Vec<&str> = head.split('\n').collect();
    if lines.len() != 7 {
        return Err("the header does not have seven lines");
    }
    let mut vals = [""; 7];
    for (i, (line, key)) in lines
        .iter()
        .zip(["v", "seq", "kind", "sv", "sver", "prev", "phash"])
        .enumerate()
    {
        match line.split_once(": ") {
            Some((k, v)) if k == key => vals[i] = v,
            _ => return Err("a header line is missing or out of order"),
        }
    }
    if vals[0] != "1" {
        return Err("version is not 1");
    }
    if !is_hex64(vals[5]) || !is_hex64(vals[6]) {
        return Err("prev or phash is not 64 lowercase hex digits");
    }
    Ok(RamHeader {
        seq: num(vals[1]).ok_or("bad seq")?,
        kind: num(vals[2]).ok_or("bad kind")?,
        sv: num(vals[3]).ok_or("bad sv")?,
        sver: num(vals[4]).ok_or("bad sver")?,
        phash: unhex(vals[6]),
    })
}

/// The header text and the payload bytes: the split is at the first empty line.
fn split_file(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let at = bytes.windows(2).position(|w| w == b"\n\n")?;
    let head = std::str::from_utf8(&bytes[..at]).ok()?;
    Some((head, &bytes[at + 2..]))
}

/// The payload fields the import reads.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Fields {
    id: String,
    card: Option<String>,
    envelope: Option<String>,
}

/// Read `id`, `card` and `envelope` from the field lines (the part of the
/// payload before its first empty line; the text is never read).
fn parse_fields(payload: &[u8]) -> Result<Fields, &'static str> {
    let s = std::str::from_utf8(payload).map_err(|_| "the payload is not UTF-8")?;
    let block = s.split_once("\n\n").map_or(s, |(f, _)| f);
    let (mut id, mut card, mut envelope) = (None, None, None);
    for line in block.split('\n') {
        let (slot, v) = match line.split_once(": ") {
            Some(("id", v)) => (&mut id, v),
            Some(("card", v)) => (&mut card, v),
            Some(("envelope", v)) => (&mut envelope, v),
            _ => continue,
        };
        // ram-check refuses a repeated field; so does the import.
        if slot.replace(v.to_string()).is_some() {
            return Err("a field is repeated");
        }
    }
    if envelope.as_deref().is_some_and(|e| !is_hex64(e)) {
        return Err("the envelope is not 64 lowercase hex digits");
    }
    Ok(Fields {
        id: id.ok_or("the payload has no id")?,
        card,
        envelope,
    })
}

/// Turn the RAM files into DISC batches, in file order: for each record, its
/// batch, preceded by the batch of the approval file its CARD names (once per
/// file).
pub fn import_batches<D: Digest>(files: &RamFiles, d: &D) -> Result<Vec<Batch>, ImportError> {
    let mut named: Vec<(u64, &str, &str, &[u8])> = Vec::new();
    for (name, bytes) in &files.records {
        let (seq, id) =
            parse_name(name).ok_or_else(|| ImportError::FileName { name: name.clone() })?;
        named.push((seq, id, name, bytes));
    }
    named.sort_by_key(|n| n.0);
    let mut approvals: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for (n, b) in &files.approvals {
        if approvals.insert(n.as_str(), b.as_slice()).is_some() {
            return Err(ImportError::DuplicateApproval { name: n.clone() });
        }
    }
    let mut envelopes: BTreeMap<String, String> = BTreeMap::new();
    let mut imported: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for (i, (seq, name_id, name, bytes)) in named.into_iter().enumerate() {
        let fail = |why| ImportError::Format {
            name: name.to_string(),
            why,
        };
        if seq != i as u64 {
            return Err(ImportError::Sequence {
                expected: i as u64,
                name: name.to_string(),
            });
        }
        let (head, payload) =
            split_file(bytes).ok_or_else(|| fail("no empty line after the header"))?;
        let h = parse_header(head).map_err(fail)?;
        if h.seq != seq {
            return Err(ImportError::SeqMismatch {
                name: name.to_string(),
            });
        }
        if h.phash != payload_hash(d, payload) {
            return Err(ImportError::PayloadHash {
                name: name.to_string(),
            });
        }
        let f = parse_fields(payload).map_err(fail)?;
        if f.id != name_id || kind_of_id(&f.id) != Some(h.kind) {
            return Err(ImportError::KindMismatch {
                name: name.to_string(),
            });
        }
        if let (3, Some(e)) = (h.kind, &f.envelope) {
            envelopes.insert(f.id.clone(), e.clone());
        }
        let mut label = LABEL_AI_GUESS;
        let mut basis = None;
        if let Some(card) = &f.card {
            let envelope = envelopes
                .get(card)
                .ok_or_else(|| ImportError::CardUnknown {
                    name: name.to_string(),
                    card: card.clone(),
                })?;
            let file = format!("{envelope}.approval");
            let blob =
                approvals
                    .get(file.as_str())
                    .ok_or_else(|| ImportError::MissingApproval {
                        envelope: envelope.clone(),
                    })?;
            if imported.insert(envelope.clone()) {
                out.push(Batch {
                    drafts: vec![Draft {
                        kind: KIND_APPROVAL,
                        sv: 1,
                        stream: stream_of(d, envelope),
                        sver: 1,
                        label: LABEL_AI_GUESS,
                        credential: false,
                        basis: None,
                        payload: blob.to_vec(),
                    }],
                    ctx: import_ctx(),
                });
            }
            label = LABEL_JOSHUA;
            basis = Some(payload_hash(d, blob));
        }
        out.push(Batch {
            drafts: vec![Draft {
                kind: h.kind,
                sv: h.sv,
                stream: stream_of(d, &f.id),
                sver: h.sver,
                label,
                credential: false,
                basis,
                payload: payload.to_vec(),
            }],
            ctx: import_ctx(),
        });
    }
    Ok(out)
}

/// Import and append every batch to an empty ledger.
pub fn import<D: Digest>(files: &RamFiles, d: &D) -> Result<State, ImportError> {
    let mut st = State::new();
    for (index, b) in import_batches(files, d)?.iter().enumerate() {
        st = append(&st, &b.drafts, &b.ctx, d)
            .map_err(|refusal| ImportError::Disc { index, refusal })?;
    }
    Ok(st)
}

/// Read the files of a `ram/` directory (every `*.ram`; `HEAD` and anything
/// else is ignored) and an `approvals/` directory (every `*.approval`; a
/// missing directory is empty). Names come back without the directory.
pub fn read_dirs(ram: &Path, approvals: &Path) -> io::Result<RamFiles> {
    Ok(RamFiles {
        records: read_matching(ram, ".ram")?,
        approvals: match read_matching(approvals, ".approval") {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            other => other?,
        },
    })
}

fn read_matching(dir: &Path, suffix: &str) -> io::Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "a file name is not UTF-8"))?;
        if name.ends_with(suffix) {
            out.push((name, std::fs::read(entry.path())?));
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests;
