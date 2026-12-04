//! `xtask ram-seal`: write canonical RAM records from a plain draft
//! (docs/ram.md section 8, D-164). The writer fills `seq`, `sver`, `rev`
//! (when left out), the hashes and the chain; it then runs the whole
//! `ram-check` over the old and the new records and writes nothing if the
//! check finds anything. Same draft and same `ram/` give the same bytes.

use crate::ram::{self, Hash, Kind, NoVerifierYet, Op, Record};
use std::collections::BTreeMap;

/// The fields a draft entry may set; `id` and `op` come from the `record`
/// line, `text-sha256` is always computed, the text comes from `|` lines.
const DRAFT_KEYS: [&str; 13] = [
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
];

/// One entry of a draft.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    /// The draft line of the `record` line (1-based), for messages.
    pub line: usize,
    pub id: String,
    pub op: Op,
    pub fields: BTreeMap<String, String>,
    pub text: Option<String>,
}

/// Parse a draft: `record <ID> <op>`, then `key: value` lines, then the text
/// as `|` lines. Blank lines and `#` lines between lines are ignored.
pub fn parse_draft(src: &str) -> Result<Vec<Entry>, String> {
    if let Some(b) = src
        .bytes()
        .find(|&b| b != b'\n' && !(0x20..=0x7e).contains(&b))
    {
        return Err(format!("byte 0x{b:02x} is not printable ASCII or LF"));
    }
    let mut out: Vec<Entry> = vec![];
    let mut text: Vec<String> = vec![];
    for (i, line) in src.lines().enumerate() {
        let n = i + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("record ") {
            finish(&mut out, &mut text);
            let (id, op) = rest
                .split_once(' ')
                .ok_or(format!("line {n}: want `record <ID> <op>`"))?;
            if ram::id_kind(id).is_none() {
                return Err(format!("line {n}: {id} is not a RAM ID"));
            }
            let op = Op::from_name(op).ok_or(format!("line {n}: unknown op {op}"))?;
            out.push(Entry {
                line: n,
                id: id.to_string(),
                op,
                fields: BTreeMap::new(),
                text: None,
            });
            continue;
        }
        let Some(e) = out.last_mut() else {
            return Err(format!("line {n}: a line before the first `record` line"));
        };
        if let Some(rest) = line.strip_prefix('|') {
            if rest.is_empty() {
                text.push(String::new());
            } else if let Some(t) = rest.strip_prefix(' ') {
                text.push(t.to_string());
            } else {
                return Err(format!("line {n}: a text line is `|` or `| text`"));
            }
            continue;
        }
        if !text.is_empty() {
            return Err(format!("line {n}: a field after the text of {}", e.id));
        }
        let (k, v) = line
            .split_once(": ")
            .ok_or(format!("line {n}: want `key: value`"))?;
        if !DRAFT_KEYS.contains(&k) {
            return Err(format!("line {n}: unknown field {k}"));
        }
        if v.is_empty() || e.fields.insert(k.to_string(), v.to_string()).is_some() {
            return Err(format!("line {n}: {k} is empty or given twice"));
        }
    }
    finish(&mut out, &mut text);
    Ok(out)
}

/// Close the text of the last entry: lines joined, one final LF.
fn finish(out: &mut [Entry], text: &mut Vec<String>) {
    if text.is_empty() {
        return;
    }
    if let Some(e) = out.last_mut() {
        e.text = Some(format!("{}\n", text.join("\n")));
    }
    text.clear();
}

fn words(v: &str) -> Vec<String> {
    v.split_whitespace().map(str::to_string).collect()
}

/// What the writer knows about the records so far.
struct State {
    next_seq: u64,
    prev: Hash,
    sver: BTreeMap<String, u32>,
    rev: BTreeMap<String, u32>,
    envelope: BTreeMap<String, Hash>,
}

impl State {
    /// Replay the existing records (sorted by `seq`) for the chain end.
    fn of(records: &[Record]) -> State {
        let mut s = State {
            next_seq: 0,
            prev: [0; 32],
            sver: BTreeMap::new(),
            rev: BTreeMap::new(),
            envelope: BTreeMap::new(),
        };
        for r in records {
            s.push(r);
        }
        s
    }

    fn push(&mut self, r: &Record) {
        let basis = r.card.as_ref().and_then(|c| self.envelope.get(c)).copied();
        self.prev = r.chain_hash(basis.as_ref());
        self.next_seq = r.seq + 1;
        *self.sver.entry(r.id.clone()).or_insert(0) += 1;
        self.rev.insert(r.id.clone(), r.rev);
        if let Some(e) = r.envelope {
            self.envelope.insert(r.id.clone(), e);
        }
    }

    /// The record for `e`, chained after everything pushed so far.
    fn build(&self, e: &Entry) -> Result<Record, String> {
        let kind = ram::id_kind(&e.id).ok_or(format!("{}: not a RAM ID", e.id))?;
        let last = self.rev.get(&e.id).copied();
        let rev = match e.fields.get("rev") {
            Some(v) => v
                .parse()
                .map_err(|_| format!("{}: rev: not a number", e.id))?,
            None => match e.op {
                Op::Propose | Op::Split => 1,
                Op::Revise => last.unwrap_or(0) + 1,
                _ => last.unwrap_or(1),
            },
        };
        if e.op.has_text() != e.text.is_some() {
            return Err(format!(
                "{}: op {} {}",
                e.id,
                e.op.name(),
                if e.op.has_text() {
                    "needs a text"
                } else {
                    "takes no text"
                }
            ));
        }
        let list = |k: &str| e.fields.get(k).map(|v| words(v)).unwrap_or_default();
        let one = |k: &str| e.fields.get(k).cloned();
        let envelope = match e.fields.get("envelope") {
            Some(v) => Some(ram::parse_hex(v).ok_or(format!("{}: envelope: not 64 hex", e.id))?),
            None => None,
        };
        let mut r = Record {
            v: 1,
            seq: self.next_seq,
            kind,
            sv: 1,
            sver: self.sver.get(&e.id).copied().unwrap_or(0) + 1,
            prev: self.prev,
            phash: [0; 32],
            id: e.id.clone(),
            op: e.op,
            rev,
            source: list("source"),
            from: list("from"),
            split_from: one("split-from"),
            into: one("into"),
            covers: list("covers"),
            test: one("test"),
            reason: one("reason"),
            review: one("review"),
            decision: one("decision"),
            card: one("card"),
            envelope,
            approves: list("approves"),
            text_sha256: e.text.as_deref().map(ram::text_hash),
            text: e.text.clone(),
        };
        r = ram::canonical(&r);
        r.phash = r.payload_hash();
        Ok(r)
    }
}

/// The file name of a record.
pub fn file_name(r: &Record) -> String {
    format!("{:06}-{}.ram", r.seq, r.id)
}

/// Seal `draft` after the records in `existing` (name -> bytes of `ram/`).
/// Returns the new files (name, bytes) in order, then the new `HEAD` (name
/// `HEAD`: the only entry the caller overwrites), or every reason it refuses:
/// a draft that does not parse, or any finding of `ram-check` over the old
/// and the new records together.
pub fn seal(
    existing: &BTreeMap<String, Vec<u8>>,
    draft: &str,
    today: &str,
) -> Result<Vec<(String, String)>, Vec<String>> {
    let entries = parse_draft(draft).map_err(|e| vec![e])?;
    let mut old: Vec<Record> = vec![];
    for (name, bytes) in existing {
        if name == ram::HEAD {
            continue;
        }
        let r = ram::parse(bytes).map_err(|e| vec![format!("existing {name}: {e}")])?;
        old.push(r);
    }
    old.sort_by_key(|r| r.seq);
    let mut state = State::of(&old);
    let mut files: Vec<(String, String)> = vec![];
    for e in &entries {
        let r = state
            .build(e)
            .map_err(|m| vec![format!("line {}: {m}", e.line)])?;
        if r.kind == Kind::Card && r.card.is_some() {
            return Err(vec![format!("line {}: a CARD carries no card", e.line)]);
        }
        state.push(&r);
        files.push((file_name(&r), r.render()));
    }
    let mut head = existing.clone();
    if !files.is_empty() {
        let seq = state.next_seq - 1;
        files.push((ram::HEAD.to_string(), ram::head_text(seq, &state.prev)));
    }
    for (n, c) in &files {
        if n == ram::HEAD {
            head.insert(n.clone(), c.clone().into_bytes());
            continue;
        }
        if head.insert(n.clone(), c.clone().into_bytes()).is_some() {
            return Err(vec![format!("{n}: a record with this seq and ID exists")]);
        }
    }
    let opts = ram::Options {
        today,
        reverify_all: false,
    };
    let rep = ram::check(&head, existing, opts, &NoVerifierYet);
    if rep.findings.is_empty() {
        Ok(files)
    } else {
        Err(rep.findings.iter().map(|f| f.to_string()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TODAY: &str = "2026-12-04";
    const OPTS: ram::Options<'static> = ram::Options {
        today: TODAY,
        reverify_all: false,
    };
    const H64: &str = "abababababababababababababababababababababababababababababababab";

    const SEED_DRAFT: &str = "\
# the three seed records
record IDEA-TOWER-0001 propose
source: D-164
| Every requirement the gate tracks is a plain record that a check can read,
| so nothing the owner asked for can be lost or quietly changed.

record REQ-TOWER-0001 propose
source: D-164 D-072
from: IDEA-TOWER-0001
| The RAM check refuses a record whose text changed without a revision bump.

record TEST-TOWER-0001 propose
covers: REQ-TOWER-0001@1
test: crates/xtask/src/ram.rs::tests::reword_without_rev_bump_fails
| Rewording a requirement in a new record that keeps the old revision fails.
";

    fn none() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::new()
    }

    fn sealed(draft: &str) -> BTreeMap<String, Vec<u8>> {
        let mut m = none();
        for (n, c) in seal(&none(), draft, TODAY).unwrap() {
            m.insert(n, c.into_bytes());
        }
        m
    }

    fn err(r: Result<Vec<(String, String)>, Vec<String>>) -> String {
        r.unwrap_err().join("\n")
    }

    // ---- the draft parser ----

    #[test]
    fn parse_draft_reads_entries_fields_and_text() {
        let d = "# c\n\nrecord REQ-TS-0001 propose\nsource: D-008 D-164\n\
                 | one\n|\n| two\nrecord REQ-TS-0002 accept\ncard: CARD-TS-0001\n";
        let v = parse_draft(d).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].line, 3);
        assert_eq!(v[0].id, "REQ-TS-0001");
        assert_eq!(v[0].op, Op::Propose);
        assert_eq!(v[0].fields.get("source").unwrap(), "D-008 D-164");
        assert_eq!(v[0].text.as_deref(), Some("one\n\ntwo\n"));
        assert_eq!(v[1].line, 8);
        assert_eq!(v[1].op, Op::Accept);
        assert_eq!(v[1].text, None);
        assert_eq!(v[1].fields.get("card").unwrap(), "CARD-TS-0001");
    }

    #[test]
    fn parse_draft_of_nothing_is_empty() {
        assert!(parse_draft("").unwrap().is_empty());
        assert!(parse_draft("# only a comment\n\n").unwrap().is_empty());
    }

    #[test]
    fn parse_draft_refuses_each_malformed_line() {
        for (d, want) in [
            ("record REQ-TS-0001\n", "line 1: want `record <ID> <op>`"),
            ("record nope propose\n", "line 1: nope is not a RAM ID"),
            ("record REQ-TS-0001 bake\n", "line 1: unknown op bake"),
            (
                "source: D-1\n",
                "line 1: a line before the first `record` line",
            ),
            ("| text\n", "line 1: a line before the first `record` line"),
            (
                "record REQ-TS-0001 propose\nsource D-1\n",
                "line 2: want `key: value`",
            ),
            (
                "record REQ-TS-0001 propose\nnote: x\n",
                "line 2: unknown field note",
            ),
            (
                "record REQ-TS-0001 propose\ntext-sha256: ab\n",
                "line 2: unknown field text-sha256",
            ),
            (
                "record REQ-TS-0001 propose\nsource: D-1\nsource: D-2\n",
                "line 3: source is empty or given twice",
            ),
            (
                "record REQ-TS-0001 propose\nreason: \n",
                "line 2: reason is empty or given twice",
            ),
            (
                "record REQ-TS-0001 propose\n|text\n",
                "line 2: a text line is `|` or `| text`",
            ),
            (
                "record REQ-TS-0001 propose\n| text\nsource: D-1\n",
                "line 3: a field after the text of REQ-TS-0001",
            ),
        ] {
            assert_eq!(parse_draft(d).unwrap_err(), want, "{d:?}");
        }
        assert!(
            parse_draft("record REQ-TS-0001 propose\n| caf\u{e9}\n")
                .unwrap_err()
                .contains("0xc3")
        );
        assert!(
            parse_draft("record REQ-TS-0001 propose\n\t| x\n")
                .unwrap_err()
                .contains("0x09")
        );
    }

    #[test]
    fn a_comment_inside_the_text_is_not_text() {
        let d = "record REQ-TS-0001 propose\n| a\n# gone\n| b\n";
        assert_eq!(parse_draft(d).unwrap()[0].text.as_deref(), Some("a\nb\n"));
    }

    // ---- the cross-check vector from the independent writer ----

    /// The seed was first written by an independent Python writer
    /// (ramgen.py). Sealing the same three records must give the same bytes:
    /// the hashes and the chain agree between the two writers.
    #[test]
    fn seed_vector_matches_the_independent_writer() {
        let v = seal(&none(), SEED_DRAFT, TODAY).unwrap();
        assert_eq!(v.len(), 4);
        assert_eq!(v[3].0, "HEAD");
        assert_eq!(
            v[3].1,
            "seq: 2\nhead: 9a5364d3918b641a864873c7e50de0e68a3dc6b4bb6af81f8c91e2173b8a7e10\n"
        );
        assert_eq!(v[0].0, "000000-IDEA-TOWER-0001.ram");
        assert_eq!(v[1].0, "000001-REQ-TOWER-0001.ram");
        assert_eq!(v[2].0, "000002-TEST-TOWER-0001.ram");
        assert!(v[0].1.contains(
            "text-sha256: 20058be8f2421370fde7e6807ac325344c34c9bb7fa80b879eb0492b4d951a96\n"
        ));
        assert!(
            v[1].1.contains(
                "prev: 1af7fae6c111263d323ba3e5b10f904c4cd3526e7061aa22cc7344a0e4304b5d\n"
            )
        );
        assert!(
            v[1].1.contains(
                "phash: 93966327e214de99cac8d9248ab8270a84b09215893c49e9dd44960f8cff98f1\n"
            )
        );
        assert!(v[1].1.contains(
            "text-sha256: bda3a0214a76c0e70f420f4722aeea83ea2719a0cb8be01ff7e6d215de80b70b\n"
        ));
        assert!(
            v[0].1
                .starts_with("v: 1\nseq: 0\nkind: 1\nsv: 1\nsver: 1\nprev: 0000")
        );
    }

    // ---- sealing ----

    #[test]
    fn sealed_records_pass_the_check_and_are_deterministic() {
        let a = seal(&none(), SEED_DRAFT, TODAY).unwrap();
        let b = seal(&none(), SEED_DRAFT, TODAY).unwrap();
        assert_eq!(a, b);
        let head = sealed(SEED_DRAFT);
        let rep = ram::check(&head, &none(), OPTS, &NoVerifierYet);
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
        assert_eq!(rep.records, 3);
        assert_eq!(head[ram::HEAD], a[3].1.clone().into_bytes());
    }

    #[test]
    fn lists_are_sorted_and_deduplicated() {
        let d = "record IDEA-TS-0001 propose\nsource: D-164 D-008 D-164\n| x\n";
        let v = seal(&none(), d, TODAY).unwrap();
        assert!(v[0].1.contains("\nsource: D-008 D-164\n"), "{}", v[0].1);
    }

    #[test]
    fn appending_continues_seq_chain_and_sver() {
        let old = sealed(SEED_DRAFT);
        let d = "record REQ-TOWER-0001 revise\nsource: D-072 D-164\nfrom: IDEA-TOWER-0001\n\
                 | The RAM check refuses a record whose text changed without a new revision.\n\
                 record REQ-TOWER-0002 propose\nsource: D-164\n| Another behaviour.\n";
        let v = seal(&old, d, TODAY).unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(v[2].0, "HEAD");
        assert!(v[2].1.starts_with("seq: 4\nhead: "));
        assert_eq!(v[0].0, "000003-REQ-TOWER-0001.ram");
        assert_eq!(v[1].0, "000004-REQ-TOWER-0002.ram");
        assert!(v[0].1.contains("sver: 2\n"));
        assert!(v[0].1.contains("\nrev: 2\n"));
        assert!(v[1].1.contains("sver: 1\n"));
        // The two new files extend the old chain.
        let mut head = old.clone();
        for (n, c) in &v {
            head.insert(n.clone(), c.clone().into_bytes());
        }
        let rep = ram::check(&head, &old, OPTS, &NoVerifierYet);
        assert!(rep.findings.is_empty(), "{:?}", rep.findings);
        // Sealing in two steps gives the same bytes as in one.
        let all = format!("{SEED_DRAFT}\n{d}");
        let one = seal(&none(), &all, TODAY).unwrap();
        assert_eq!(one[3], v[0]);
        assert_eq!(one[4], v[1]);
        assert_eq!(one[5], v[2]);
        assert_eq!(one[..3], seal(&none(), SEED_DRAFT, TODAY).unwrap()[..3]);
    }

    #[test]
    fn an_explicit_rev_is_used_and_checked() {
        let old = sealed(SEED_DRAFT);
        let d = "record REQ-TOWER-0001 revise\nrev: 5\nsource: D-164\n| New words.\n";
        assert!(err(seal(&old, d, TODAY)).contains("ram-text-rev"));
        let d = "record IDEA-TS-0001 propose\nrev: x\nsource: D-164\n| a\n";
        assert_eq!(
            err(seal(&none(), d, TODAY)),
            "line 1: IDEA-TS-0001: rev: not a number"
        );
    }

    #[test]
    fn rewording_without_a_new_text_is_refused() {
        let old = sealed(SEED_DRAFT);
        let d = "record REQ-TOWER-0001 revise\nsource: D-072 D-164\nfrom: IDEA-TOWER-0001\n\
                 | The RAM check refuses a record whose text changed without a revision bump.\n";
        assert!(err(seal(&old, d, TODAY)).contains("ram-text-rev"));
    }

    #[test]
    fn refuses_what_ram_check_refuses() {
        // An ID that already exists.
        let old = sealed(SEED_DRAFT);
        let d = "record IDEA-TOWER-0001 propose\nsource: D-164\n| again\n";
        assert!(err(seal(&old, d, TODAY)).contains("ram-id-reused"));
        // A REQ with no source.
        let d = "record REQ-TS-0001 propose\n| x\n";
        assert!(err(seal(&none(), d, TODAY)).contains("ram-parse"));
        // Text that is not public (a run of five digits).
        let d = "record REQ-TS-0001 propose\nsource: D-1234\n| a 12345 b\n";
        assert!(err(seal(&none(), d, TODAY)).contains("ram-text-public"));
        // A state change needs a card, and no card is trusted yet.
        let d = "record REQ-TOWER-0001 accept\ncard: CARD-TOWER-0001\n";
        assert!(!err(seal(&old, d, TODAY)).is_empty());
        // A reference to an ID that was never created.
        let d = "record REQ-TS-0001 propose\nsource: D-164\nfrom: IDEA-TS-0009\n| x\n";
        assert!(err(seal(&none(), d, TODAY)).contains("ram-p1-missing-id"));
    }

    #[test]
    fn refuses_a_text_that_does_not_fit_the_op() {
        let d = "record IDEA-TS-0001 propose\nsource: D-164\n";
        assert_eq!(
            err(seal(&none(), d, TODAY)),
            "line 1: IDEA-TS-0001: op propose needs a text"
        );
        let d = "record IDEA-TS-0001 tombstone\ndecision: D-164\n| x\n";
        assert_eq!(
            err(seal(&none(), d, TODAY)),
            "line 1: IDEA-TS-0001: op tombstone takes no text"
        );
    }

    #[test]
    fn refuses_a_bad_envelope_and_a_card_with_a_card() {
        let d = format!(
            "record CARD-TS-0001 propose\nenvelope: abc\napproves: REQ-TS-0001:accept:1:{H64}\n| x\n"
        );
        assert_eq!(
            err(seal(&none(), &d, TODAY)),
            "line 1: CARD-TS-0001: envelope: not 64 hex"
        );
        let h = "ab".repeat(32);
        let d = format!(
            "record CARD-TS-0001 propose\nenvelope: {h}\napproves: REQ-TS-0001:accept:1:{H64}\n\
             card: CARD-TS-0002\n| x\n"
        );
        assert_eq!(
            err(seal(&none(), &d, TODAY)),
            "line 1: a CARD carries no card"
        );
    }

    #[test]
    fn a_card_record_seals_and_chains() {
        let h = "ab".repeat(32);
        let d = format!(
            "record CARD-TS-0001 propose\nenvelope: {h}\napproves: REQ-TS-0001:accept:1:{H64}\n| x\n"
        );
        let v = seal(&none(), &d, TODAY).unwrap();
        assert!(v[0].1.contains(&format!("\nenvelope: {h}\n")));
        assert!(
            v[0].1
                .contains(&format!("\napproves: REQ-TS-0001:accept:1:{H64}\n"))
        );
    }

    #[test]
    fn an_existing_record_that_does_not_parse_stops_the_seal() {
        let mut old = none();
        old.insert("000000-IDEA-TS-0001.ram".into(), b"junk".to_vec());
        let e = err(seal(&old, SEED_DRAFT, TODAY));
        assert!(e.starts_with("existing 000000-IDEA-TS-0001.ram: "), "{e}");
    }

    #[test]
    fn a_draft_that_does_not_parse_stops_the_seal() {
        assert_eq!(
            err(seal(&none(), "oops\n", TODAY)),
            "line 1: a line before the first `record` line"
        );
    }

    #[test]
    fn a_name_that_is_taken_is_refused() {
        // The existing record's content says seq 0 but its file is named 1,
        // so the next seq is 1 and the new file would take the same name.
        let d = "record IDEA-TS-0001 propose\nsource: D-164\n| x\n";
        let mut old = none();
        for (n, c) in seal(&none(), d, TODAY).unwrap() {
            if n == ram::HEAD {
                continue;
            }
            assert_eq!(n, "000000-IDEA-TS-0001.ram");
            old.insert("000001-IDEA-TS-0001.ram".into(), c.into_bytes());
        }
        // Content seq is 0, so the next seq is 1: the same name.
        assert_eq!(
            err(seal(&old, d, TODAY)),
            "000001-IDEA-TS-0001.ram: a record with this seq and ID exists"
        );
    }

    #[test]
    fn file_name_pads_the_seq() {
        let d = "record IDEA-TS-0001 propose\nsource: D-164\n| x\n";
        assert_eq!(
            seal(&none(), d, TODAY).unwrap()[0].0,
            "000000-IDEA-TS-0001.ram"
        );
        let mut r = ram::parse(sealed(d).values().next().unwrap()).unwrap();
        r.seq = 12;
        assert_eq!(file_name(&r), "000012-IDEA-TS-0001.ram");
    }
}
