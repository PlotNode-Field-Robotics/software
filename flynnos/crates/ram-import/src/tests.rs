use super::*;
use disc::{decode_all, encode_all, replay, verify_chain, Head, Store};
use disc_sha256::{sha256, Sha256Digest};
use disc_store_file::MemStore;
use std::fs;
use std::path::PathBuf;

const D: Sha256Digest = Sha256Digest;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Tests run with the package root as the working directory, so paths are
/// relative to it (no `env!`: that is a test-cfg escape hatch).
fn root(sub: &str) -> PathBuf {
    PathBuf::from(sub)
}

/// A RAM record file: a header with the real `phash` and a zero `prev`.
fn rec(seq: u64, kind: u16, sver: u32, payload: &str) -> Vec<u8> {
    rec_bytes(seq, kind, sver, payload.as_bytes())
}

fn rec_bytes(seq: u64, kind: u16, sver: u32, payload: &[u8]) -> Vec<u8> {
    let ph = hex(&payload_hash(&D, payload));
    let head = format!(
        "v: 1\nseq: {seq}\nkind: {kind}\nsv: 1\nsver: {sver}\nprev: {}\nphash: {ph}\n\n",
        "0".repeat(64)
    );
    [head.as_bytes(), payload].concat()
}

fn idea(seq: u64, sver: u32) -> (String, Vec<u8>) {
    (
        format!("{seq:06}-IDEA-T-0001.ram"),
        rec(seq, 1, sver, "id: IDEA-T-0001\nop: propose\nrev: 1\n"),
    )
}

const ENV_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ENV_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn card(seq: u64, n: u32, env: &str) -> (String, Vec<u8>) {
    (
        format!("{seq:06}-CARD-T-000{n}.ram"),
        rec(
            seq,
            3,
            1,
            &format!("id: CARD-T-000{n}\nop: propose\nrev: 1\nenvelope: {env}\n"),
        ),
    )
}

fn carded(seq: u64, sver: u32, card: &str) -> (String, Vec<u8>) {
    (
        format!("{seq:06}-REQ-T-0001.ram"),
        rec(
            seq,
            2,
            sver,
            &format!("id: REQ-T-0001\nop: accept\nrev: 1\ncard: {card}\n"),
        ),
    )
}

fn approval(env: &str) -> (String, Vec<u8>) {
    (
        format!("{env}.approval"),
        format!("approval bytes for {env}\n").into_bytes(),
    )
}

fn files(records: Vec<(String, Vec<u8>)>, approvals: Vec<(String, Vec<u8>)>) -> RamFiles {
    RamFiles { records, approvals }
}

fn fixture() -> RamFiles {
    read_dirs(&root("fixtures/ram"), &root("fixtures/approvals")).unwrap()
}

/// The first 263 records of main's own `ram/` (seq 0 to 262). The pinned head
/// below holds only while those files stay as they are: a re-pin, renumbering
/// or rewrite of the seed records breaks it on purpose, and the vectors must
/// then be re-derived independently.
fn seed() -> RamFiles {
    let mut f = read_dirs(&root("../../../ram"), &root("../../../approvals")).unwrap();
    f.records
        .retain(|(n, _)| n[..6].parse::<u64>().unwrap() <= 262);
    f
}

fn err(f: &RamFiles) -> ImportError {
    import_batches(f, &D).unwrap_err()
}

fn fmt_err(f: &RamFiles) -> &'static str {
    match err(f) {
        ImportError::Format { why, .. } => why,
        e => panic!("not a format error: {e:?}"),
    }
}

#[test]
fn constants_and_the_import_context() {
    assert_eq!(KIND_APPROVAL, 8);
    assert_eq!(TAG_STREAM, b"grid/ram/stream/1");
    assert_eq!(LABEL_JOSHUA, 4);
    assert_eq!(LABEL_AI_GUESS, 1);
    let c = import_ctx();
    assert_eq!((c.t_src, c.tsrc, c.ceiling), (0, 0, 4));
    assert_eq!((c.rules, c.steps, c.signer), ([0u8; 32], 1, 0));
}

#[test]
fn stream_of_known_answers() {
    // python3 hashlib: first 8 bytes of sha256(b"grid/ram/stream/1" + ID), big-endian.
    assert_eq!(stream_of(&D, "IDEA-DEMO-0001"), 0x3151b71bcf2c3d97);
    assert_eq!(stream_of(&D, "REQ-DEMO-0001"), 0x232acdc572965f22);
}

#[test]
fn file_names() {
    assert_eq!(
        parse_name("000012-REQ-TOWER-0007.ram"),
        Some((12, "REQ-TOWER-0007"))
    );
    assert_eq!(parse_name("000000-IDEA-A-1.ram"), Some((0, "IDEA-A-1")));
    assert_eq!(parse_name("000262-REG-A-1.ram"), Some((262, "REG-A-1")));
    assert_eq!(parse_name("999999-REG-A-1.ram"), Some((999_999, "REG-A-1")));
    for bad in [
        "00012-REQ-TOWER-0007.ram",
        "0000012-REQ-TOWER-0007.ram",
        "000012-REQ-TOWER-0007.txt",
        "000012-REQ-TOWER-0007",
        "000012-XYZ-TOWER-0007.ram",
        "00001a-REQ-TOWER-0007.ram",
        "+00012-REQ-TOWER-0007.ram",
        "-00012-REQ-TOWER-0007.ram",
        "000012REQ-TOWER-0007.ram",
        "HEAD",
    ] {
        assert_eq!(parse_name(bad), None, "{bad}");
    }
}

#[test]
fn id_prefixes_name_the_kind() {
    for (id, k) in [
        ("IDEA-A-0001", 1),
        ("REQ-A-0001", 2),
        ("CARD-A-0001", 3),
        ("TEST-A-0001", 4),
        ("REG-A-0001", 5),
    ] {
        assert_eq!(kind_of_id(id), Some(k));
    }
    for bad in ["IDEA", "IDEA-", "NOPE-A-0001", "idea-A-0001", ""] {
        assert_eq!(kind_of_id(bad), None, "{bad}");
    }
}

#[test]
fn numbers_are_plain_decimal() {
    assert_eq!(num::<u64>("0"), Some(0));
    assert_eq!(num::<u64>("17"), Some(17));
    assert_eq!(num::<u16>("65535"), Some(65535));
    assert_eq!(num::<u16>("65536"), None);
    for bad in ["", "01", "+1", "-1", " 1", "1 ", "1a", "0x1"] {
        assert_eq!(num::<u64>(bad), None, "{bad:?}");
    }
}

#[test]
fn hex_values_are_64_lowercase_digits() {
    assert!(is_hex64(ENV_A));
    assert!(is_hex64(&"0123456789abcdef".repeat(4)));
    assert!(!is_hex64(&ENV_A[1..]));
    assert!(!is_hex64(&format!("{ENV_A}a")));
    assert!(!is_hex64(&"A".repeat(64)));
    assert!(!is_hex64(&"g".repeat(64)));
    let mut h = [0u8; 32];
    h[0] = 0x01;
    h[1] = 0xab;
    h[31] = 0xff;
    assert_eq!(unhex(&hex(&h)), h);
}

fn head_text(v: &[(&str, &str)]) -> String {
    v.iter()
        .map(|(k, x)| format!("{k}: {x}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn good_head() -> Vec<(&'static str, String)> {
    vec![
        ("v", "1".into()),
        ("seq", "3".into()),
        ("kind", "2".into()),
        ("sv", "1".into()),
        ("sver", "4".into()),
        ("prev", "1".repeat(64)),
        ("phash", "ab".repeat(32)),
    ]
}

fn head_with(i: usize, v: &str) -> String {
    let mut h = good_head();
    h[i].1 = v.to_string();
    h.iter()
        .map(|(k, x)| format!("{k}: {x}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_header_is_read_field_by_field() {
    let h = parse_header(&head_with(0, "1")).unwrap();
    assert_eq!(
        h,
        RamHeader {
            seq: 3,
            kind: 2,
            sv: 1,
            sver: 4,
            phash: [0xab; 32]
        }
    );
    assert_eq!(parse_header(&head_with(2, "5")).unwrap().kind, 5);
    assert_eq!(parse_header(&head_with(3, "9")).unwrap().sv, 9);
}

#[test]
fn a_bad_header_is_refused_with_a_reason() {
    assert_eq!(parse_header(&head_with(0, "2")), Err("version is not 1"));
    for i in [1, 2, 3, 4] {
        assert!(parse_header(&head_with(i, "01")).is_err());
        assert!(parse_header(&head_with(i, "x")).is_err());
    }
    assert!(parse_header(&head_with(2, "65536")).is_err());
    assert!(parse_header(&head_with(3, "65536")).is_err());
    assert!(parse_header(&head_with(4, &(u64::from(u32::MAX) + 1).to_string())).is_err());
    assert!(parse_header(&head_with(5, "short")).is_err());
    assert!(parse_header(&head_with(6, &"AB".repeat(32))).is_err());
    // wrong order, a missing line, an extra line, no space after the colon
    let g = good_head();
    let swapped: Vec<(&str, &str)> = [1, 0, 2, 3, 4, 5, 6]
        .iter()
        .map(|&i| (g[i].0, g[i].1.as_str()))
        .collect();
    assert!(parse_header(&head_text(&swapped)).is_err());
    let short = head_with(0, "1").rsplit_once('\n').unwrap().0.to_string();
    assert!(parse_header(&short).is_err());
    assert!(parse_header(&format!("{}\nextra: 1", head_with(0, "1"))).is_err());
    assert!(parse_header(&head_with(1, "3").replace("seq: 3", "seq:3")).is_err());
}

#[test]
fn a_file_splits_at_its_first_empty_line() {
    assert_eq!(
        split_file(b"a\nb\n\nc\n\nd\n"),
        Some(("a\nb", &b"c\n\nd\n"[..]))
    );
    assert_eq!(split_file(b"a\n\n"), Some(("a", &b""[..])));
    assert_eq!(split_file(b"a\nb\n"), None);
    assert_eq!(split_file(b"\xff\n\nx"), None);
}

#[test]
fn payload_fields_are_read_before_the_text() {
    let f = parse_fields(b"id: CARD-A-0001\nop: propose\nenvelope: ").unwrap_err();
    assert!(f.contains("envelope"));
    let p = "id: REQ-A-0001\nop: accept\ncard: CARD-A-0001\n";
    assert_eq!(
        parse_fields(p.as_bytes()),
        Ok(Fields {
            id: "REQ-A-0001".into(),
            card: Some("CARD-A-0001".into()),
            envelope: None
        })
    );
    let p = format!("id: CARD-A-0001\nenvelope: {ENV_A}\n");
    assert_eq!(
        parse_fields(p.as_bytes()).unwrap().envelope.as_deref(),
        Some(ENV_A)
    );
    // a field-looking line inside the text is not read
    let p = "id: IDEA-A-0001\nop: propose\ntext-sha256: x\n\ncard: CARD-A-0001\nid: other\n";
    let f = parse_fields(p.as_bytes()).unwrap();
    assert_eq!((f.id.as_str(), f.card), ("IDEA-A-0001", None));
    assert_eq!(parse_fields(b"op: x\n"), Err("the payload has no id"));
    assert!(parse_fields(b"id: IDEA-A-0001\n\xff").is_err());
}

#[test]
fn the_synthetic_fixture_imports_to_the_expected_head() {
    let f = fixture();
    assert_eq!(f.records.len(), 9);
    assert_eq!(f.approvals.len(), 1);
    let st = import(&f, &D).unwrap();
    // Independent derivation (python3 hashlib and struct, from the envelope):
    // 9 RAM records and 1 approval blob, each with a seal.
    assert_eq!(st.records().len(), 20);
    assert_eq!(
        st.head(),
        Some(Head {
            seq: 19,
            h: unhex("3b475a4ad8528bea3ce6dcc2ab8150a18d28bbe3e1d253dc88fe76bfbdf34fcf")
        })
    );
    let bytes = encode_all(st.records()).unwrap();
    assert_eq!(bytes.len(), 4444);
    assert_eq!(
        hex(&sha256(&bytes)),
        "266fc256ebcf2577f8b0256a88cf801d0e478a81bae8e3ba4c4ca2032f3f0d4e"
    );
}

#[test]
fn every_batch_is_one_record_and_its_seal() {
    let bs = import_batches(&fixture(), &D).unwrap();
    assert_eq!(bs.len(), 10);
    for b in &bs {
        assert_eq!(b.drafts.len(), 1);
        assert_eq!(b.ctx, import_ctx());
    }
    let st = import(&fixture(), &D).unwrap();
    for (i, r) in st.records().iter().enumerate() {
        assert_eq!(r.header.kind == 0, i % 2 == 1, "seal at every odd seq");
        assert_eq!(r.header.t, 0);
        assert_eq!(r.header.flags & disc::FLAG_CLAMPED, 0);
    }
}

#[test]
fn old_pages_get_time_unknown_in_their_seals() {
    let st = import(&fixture(), &D).unwrap();
    for r in st.records().iter().filter(|r| r.header.kind == 0) {
        let s = disc::Seal::decode(&r.payload).unwrap();
        assert_eq!((s.tsrc, s.rules, s.count, s.steps), (0, [0u8; 32], 1, 1));
    }
}

#[test]
fn payloads_carry_over_unchanged() {
    let f = fixture();
    let st = import(&f, &D).unwrap();
    let ram: Vec<&Vec<u8>> = f.records.iter().map(|(_, b)| b).collect();
    let imported: Vec<&disc::Record> = st
        .records()
        .iter()
        .filter(|r| r.header.kind != 0 && r.header.kind != KIND_APPROVAL)
        .collect();
    assert_eq!(imported.len(), ram.len());
    for (r, file) in imported.iter().zip(ram) {
        let (_, payload) = split_file(file).unwrap();
        let (head, _) = split_file(file).unwrap();
        let h = parse_header(head).unwrap();
        assert_eq!(r.payload, payload);
        assert_eq!(r.header.phash, h.phash);
        assert_eq!(
            (r.header.kind, r.header.sv, r.header.sver),
            (h.kind, h.sv, h.sver)
        );
        let id = parse_fields(payload).unwrap().id;
        assert_eq!(r.header.stream, stream_of(&D, &id));
    }
}

#[test]
fn carded_records_are_joshua_with_the_approval_as_basis() {
    let f = fixture();
    let st = import(&f, &D).unwrap();
    let blobs: Vec<&disc::Record> = st
        .records()
        .iter()
        .filter(|r| r.header.kind == KIND_APPROVAL)
        .collect();
    assert_eq!(blobs.len(), 1);
    // the approval file, byte for byte, in its own batch before its first user
    assert_eq!(blobs[0].payload, f.approvals[0].1);
    assert_eq!(blobs[0].header.seq, 12);
    assert_eq!(blobs[0].header.label, 1);
    assert_eq!(blobs[0].header.basis, None);
    assert_eq!(blobs[0].header.sver, 1);
    let env = f.approvals[0].0.strip_suffix(".approval").unwrap();
    assert_eq!(blobs[0].header.stream, stream_of(&D, env));
    let want = payload_hash(&D, &f.approvals[0].1);
    let mut joshua = 0;
    for r in st.records().iter().filter(|r| r.header.kind != 0) {
        let carded = parse_fields(&r.payload)
            .map(|f| f.card.is_some())
            .unwrap_or(false);
        assert_eq!(r.header.label == 4, carded);
        assert_eq!(r.header.basis.is_some(), carded);
        assert_eq!(r.header.flags & disc::FLAG_BASIS != 0, carded);
        if carded {
            joshua += 1;
            assert_eq!(r.header.basis, Some(want));
        }
    }
    assert_eq!(joshua, 3);
}

#[test]
fn a_shared_approval_is_imported_once() {
    let f = files(
        vec![
            card(0, 1, ENV_A),
            carded(1, 1, "CARD-T-0001"),
            (
                "000002-REQ-T-0002.ram".into(),
                rec(
                    2,
                    2,
                    1,
                    "id: REQ-T-0002\nop: accept\nrev: 1\ncard: CARD-T-0001\n",
                ),
            ),
        ],
        vec![approval(ENV_A), approval(ENV_B)],
    );
    let bs = import_batches(&f, &D).unwrap();
    assert_eq!(bs.len(), 4);
    assert_eq!(
        bs.iter()
            .filter(|b| b.drafts[0].kind == KIND_APPROVAL)
            .count(),
        1
    );
    assert_eq!(bs[1].drafts[0].kind, KIND_APPROVAL);
    assert_eq!(bs[1].drafts[0].payload, approval(ENV_A).1);
    assert_eq!(bs[2].drafts[0].basis, bs[3].drafts[0].basis);
    assert!(import(&f, &D).is_ok());
}

#[test]
fn two_approvals_make_two_blobs() {
    let f = files(
        vec![
            card(0, 1, ENV_A),
            card(1, 2, ENV_B),
            carded(2, 1, "CARD-T-0001"),
            carded(3, 2, "CARD-T-0002"),
        ],
        vec![approval(ENV_A), approval(ENV_B)],
    );
    let bs = import_batches(&f, &D).unwrap();
    assert_eq!(bs.len(), 6);
    assert_eq!(bs[4].drafts[0].kind, KIND_APPROVAL);
    assert_eq!(bs[4].drafts[0].payload, approval(ENV_B).1);
    assert_ne!(bs[3].drafts[0].basis, bs[5].drafts[0].basis);
    assert_eq!(
        bs[5].drafts[0].basis,
        Some(payload_hash(&D, &approval(ENV_B).1))
    );
    assert!(import(&f, &D).is_ok());
}

#[test]
fn replay_is_byte_identical() {
    for f in [fixture(), seed()] {
        let st = import(&f, &D).unwrap();
        let bytes = encode_all(st.records()).unwrap();
        // a re-export from an empty store: same bytes, same head
        let again = import(&f, &D).unwrap();
        assert_eq!(encode_all(again.records()).unwrap(), bytes);
        assert_eq!(again.head(), st.head());
        // decode the export and replay it: the stored state, byte for byte
        let back = decode_all(&bytes).unwrap();
        let rp = replay(&back, &D).unwrap();
        assert_eq!(rp, st);
        assert_eq!(encode_all(rp.records()).unwrap(), bytes);
        assert_eq!(verify_chain(&back, &D).unwrap(), st.head());
    }
}

#[test]
fn a_store_round_trip_gives_the_same_state() {
    let f = fixture();
    let st = import(&f, &D).unwrap();
    let mut store = MemStore::new();
    let mut before = State::new();
    for (index, b) in import_batches(&f, &D).unwrap().iter().enumerate() {
        let after = append(&before, &b.drafts, &b.ctx, &D).unwrap();
        disc::persist(&mut store, &before, &after).unwrap();
        before = after;
        assert_eq!(store.len().unwrap() as usize, 2 * (index + 1));
    }
    assert_eq!(before, st);
    assert_eq!(disc::load(&store, &D).unwrap(), st);
}

#[test]
fn the_import_does_not_depend_on_the_order_of_the_input() {
    let f = fixture();
    let mut r = f.clone();
    r.records.reverse();
    r.approvals.reverse();
    assert_eq!(
        import_batches(&r, &D).unwrap(),
        import_batches(&f, &D).unwrap()
    );
    let mut rot = f.clone();
    rot.records.rotate_left(4);
    assert_eq!(
        import(&rot, &D).unwrap().head(),
        import(&f, &D).unwrap().head()
    );
}

#[test]
fn the_seed_records_import_to_the_expected_head() {
    let f = seed();
    assert_eq!(f.records.len(), 263);
    let st = import(&f, &D).unwrap();
    // Independent derivation with python3 hashlib and struct over main's
    // ram/ records seq 0 to 262 (all label 1: the seed holds no CARD).
    assert_eq!(st.records().len(), 526);
    assert_eq!(
        st.head(),
        Some(Head {
            seq: 525,
            h: unhex("a7e22e1529fb4809a248a10ec459e523e0bf56a8eea93785aa5b7f5c6d45de91")
        })
    );
    let bytes = encode_all(st.records()).unwrap();
    assert_eq!(bytes.len(), 130765);
    assert_eq!(
        hex(&sha256(&bytes)),
        "9822b88366a3564a8e28c07954bc552b82a10f63aa5d1646c29e4302f0a4fcd7"
    );
    assert!(st
        .records()
        .iter()
        .all(|r| r.header.label <= 1 && r.header.basis.is_none()));
}

#[test]
fn repeated_fields_and_duplicate_approvals_are_refused() {
    for p in [
        "id: IDEA-T-0001\nid: IDEA-T-0001\nop: propose\n",
        "id: REQ-T-0001\ncard: CARD-T-0001\ncard: CARD-T-0001\n",
        &format!("id: CARD-T-0001\nenvelope: {ENV_A}\nenvelope: {ENV_A}\n"),
    ] {
        assert_eq!(
            parse_fields(p.as_bytes()),
            Err("a field is repeated"),
            "{p}"
        );
    }
    let mut f = files(
        vec![card(0, 1, ENV_A)],
        vec![approval(ENV_A), approval(ENV_A)],
    );
    assert_eq!(
        err(&f),
        ImportError::DuplicateApproval {
            name: format!("{ENV_A}.approval")
        }
    );
    f.approvals[1].1 = b"other".to_vec();
    assert!(matches!(err(&f), ImportError::DuplicateApproval { .. }));
    f.approvals.pop();
    assert!(import_batches(&f, &D).is_ok());
}

#[test]
fn a_bad_file_name_is_refused() {
    let mut f = files(vec![idea(0, 1)], vec![]);
    f.records[0].0 = "0-IDEA-T-0001.ram".into();
    assert_eq!(
        err(&f),
        ImportError::FileName {
            name: "0-IDEA-T-0001.ram".into()
        }
    );
}

#[test]
fn a_gap_or_a_repeat_in_the_numbers_is_refused() {
    let gap = files(vec![idea(0, 1), idea(2, 2)], vec![]);
    assert_eq!(
        err(&gap),
        ImportError::Sequence {
            expected: 1,
            name: "000002-IDEA-T-0001.ram".into()
        }
    );
    let late = files(vec![idea(1, 1)], vec![]);
    assert_eq!(
        err(&late),
        ImportError::Sequence {
            expected: 0,
            name: "000001-IDEA-T-0001.ram".into()
        }
    );
    let twice = files(vec![idea(0, 1), idea(0, 2)], vec![]);
    assert!(matches!(
        err(&twice),
        ImportError::Sequence { expected: 1, .. }
    ));
}

#[test]
fn a_header_that_cannot_be_read_is_refused() {
    let mut f = files(vec![idea(0, 1)], vec![]);
    f.records[0].1 = b"v: 1\nseq: 0\n".to_vec();
    assert_eq!(fmt_err(&f), "no empty line after the header");
    let mut f = files(vec![idea(0, 1)], vec![]);
    f.records[0].1 = b"v: 2\nseq: 0\nkind: 1\nsv: 1\nsver: 1\nprev: 0\nphash: 0\n\nx".to_vec();
    assert_eq!(fmt_err(&f), "version is not 1");
    let mut f = files(vec![idea(0, 1)], vec![]);
    f.records[0].1 = b"v: 1\nseq: 0\n\nid: IDEA-T-0001\n".to_vec();
    assert_eq!(fmt_err(&f), "the header does not have seven lines");
}

#[test]
fn a_payload_that_cannot_be_read_is_refused() {
    let mut f = files(vec![idea(0, 1)], vec![]);
    f.records[0].1 = rec(0, 1, 1, "op: propose\n");
    assert_eq!(fmt_err(&f), "the payload has no id");
    f.records[0].1 = rec(0, 1, 1, "id: IDEA-T-0001\nop: propose\nrev: 1\n\u{e9}\n");
    // UTF-8 but not ASCII still imports: only invalid UTF-8 is refused
    assert!(import_batches(&f, &D).is_ok());
    f.records[0].1 = rec_bytes(0, 1, 1, b"id: IDEA-T-0001\n\xff");
    assert_eq!(fmt_err(&f), "the payload is not UTF-8");
}

#[test]
fn a_header_seq_that_is_not_the_file_number_is_refused() {
    let mut f = files(vec![idea(0, 1)], vec![]);
    f.records[0].1 = rec(1, 1, 1, "id: IDEA-T-0001\nop: propose\nrev: 1\n");
    assert_eq!(
        err(&f),
        ImportError::SeqMismatch {
            name: "000000-IDEA-T-0001.ram".into()
        }
    );
}

#[test]
fn a_payload_that_does_not_match_its_phash_is_refused() {
    let mut f = files(vec![idea(0, 1)], vec![]);
    let n = f.records[0].1.len();
    f.records[0].1[n - 2] ^= 1;
    assert_eq!(
        err(&f),
        ImportError::PayloadHash {
            name: "000000-IDEA-T-0001.ram".into()
        }
    );
}

#[test]
fn a_kind_or_an_id_that_disagrees_is_refused() {
    let want = ImportError::KindMismatch {
        name: "000000-IDEA-T-0001.ram".into(),
    };
    let mut f = files(vec![idea(0, 1)], vec![]);
    f.records[0].1 = rec(0, 2, 1, "id: IDEA-T-0001\nop: propose\nrev: 1\n");
    assert_eq!(err(&f), want);
    f.records[0].1 = rec(0, 1, 1, "id: IDEA-T-0002\nop: propose\nrev: 1\n");
    assert_eq!(err(&f), want);
    f.records[0].1 = rec(0, 1, 1, "id: IDEA-T-0001\nop: propose\nrev: 1\n");
    assert!(import_batches(&f, &D).is_ok());
}

#[test]
fn a_card_that_does_not_exist_is_refused() {
    let f = files(vec![carded(0, 1, "CARD-T-0001")], vec![approval(ENV_A)]);
    assert_eq!(
        err(&f),
        ImportError::CardUnknown {
            name: "000000-REQ-T-0001.ram".into(),
            card: "CARD-T-0001".into()
        }
    );
    // the CARD must come first
    let f = files(
        vec![carded(0, 1, "CARD-T-0001"), card(1, 1, ENV_A)],
        vec![approval(ENV_A)],
    );
    assert!(matches!(err(&f), ImportError::CardUnknown { .. }));
}

#[test]
fn a_record_that_is_not_a_card_never_names_an_envelope_for_one() {
    // an `envelope` field on a non-CARD record does not make it a card
    let f = files(
        vec![
            (
                "000000-REQ-T-0002.ram".into(),
                rec(
                    0,
                    2,
                    1,
                    &format!("id: REQ-T-0002\nop: x\nenvelope: {ENV_A}\n"),
                ),
            ),
            carded(1, 1, "REQ-T-0002"),
        ],
        vec![approval(ENV_A)],
    );
    assert!(matches!(err(&f), ImportError::CardUnknown { .. }));
}

#[test]
fn a_missing_approval_file_is_refused() {
    let f = files(
        vec![card(0, 1, ENV_A), carded(1, 1, "CARD-T-0001")],
        vec![approval(ENV_B)],
    );
    assert_eq!(
        err(&f),
        ImportError::MissingApproval {
            envelope: ENV_A.into()
        }
    );
    // a CARD nobody uses needs no approval file
    let f = files(vec![card(0, 1, ENV_A)], vec![]);
    assert_eq!(import_batches(&f, &D).unwrap().len(), 1);
}

#[test]
fn a_card_with_a_malformed_envelope_is_refused() {
    let f = files(vec![card(0, 1, "not-hex")], vec![]);
    assert!(fmt_err(&f).contains("envelope"));
}

#[test]
fn a_stale_sver_is_refused_by_disc_with_the_batch_index() {
    let f = files(vec![idea(0, 1), idea(1, 3)], vec![]);
    assert_eq!(
        import(&f, &D).unwrap_err(),
        ImportError::Disc {
            index: 1,
            refusal: Refusal::StaleVersion {
                index: 0,
                current: 1
            }
        }
    );
    let f = files(vec![idea(0, 0)], vec![]);
    assert_eq!(
        import(&f, &D).unwrap_err(),
        ImportError::Disc {
            index: 0,
            refusal: Refusal::StaleVersion {
                index: 0,
                current: 0
            }
        }
    );
}

#[test]
fn an_empty_ledger_imports_to_the_empty_state() {
    let st = import(&RamFiles::default(), &D).unwrap();
    assert_eq!(st, State::new());
    assert_eq!(st.head(), None);
    assert_eq!(import_batches(&RamFiles::default(), &D).unwrap(), vec![]);
}

#[test]
fn errors_print_and_are_errors() {
    let e = ImportError::MissingApproval {
        envelope: "x".into(),
    };
    assert_eq!(e.to_string(), format!("{e:?}"));
    let _: &dyn std::error::Error = &e;
}

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!("ram-import-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn read_dirs_takes_ram_and_approval_files_only() {
    let t = Tmp::new("dirs");
    let (ram, appr) = (t.0.join("ram"), t.0.join("approvals"));
    fs::create_dir_all(&ram).unwrap();
    fs::create_dir_all(&appr).unwrap();
    fs::write(ram.join("000001-IDEA-T-0001.ram"), b"b").unwrap();
    fs::write(ram.join("000000-IDEA-T-0001.ram"), b"a").unwrap();
    fs::write(ram.join("HEAD"), b"seq: 1\n").unwrap();
    fs::write(appr.join("x.approval"), b"p").unwrap();
    fs::write(appr.join("README"), b"no").unwrap();
    let f = read_dirs(&ram, &appr).unwrap();
    assert_eq!(
        f.records,
        vec![
            ("000000-IDEA-T-0001.ram".to_string(), b"a".to_vec()),
            ("000001-IDEA-T-0001.ram".to_string(), b"b".to_vec())
        ]
    );
    assert_eq!(f.approvals, vec![("x.approval".to_string(), b"p".to_vec())]);
}

#[test]
fn a_missing_approvals_directory_is_empty_but_a_missing_ram_directory_fails() {
    let t = Tmp::new("missing");
    let ram = t.0.join("ram");
    fs::create_dir_all(&ram).unwrap();
    let f = read_dirs(&ram, &t.0.join("nope")).unwrap();
    assert!(f.records.is_empty() && f.approvals.is_empty());
    let e = read_dirs(&t.0.join("nope"), &t.0.join("nope")).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound);
}
