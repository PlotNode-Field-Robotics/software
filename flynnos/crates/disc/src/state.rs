//! The ledger state, the chain head, and replay (`verify_chain`).
//!
//! `replay` folds records one by one and checks every rule `append` enforces
//! that can be seen in the records: canonical headers, gap-free `seq`, `prev`,
//! `phash`, monotone `t` and b2 only on a clamp, the stream version count, a
//! seal after every batch that covers it exactly, a canonical seal header, one
//! `t`, b2 and epoch per batch, and a sealed basis for label `joshua`. What it
//! cannot see (the ceiling, the caller's `t_src`) it does not check.

use crate::digest::{payload_hash, Digest};
use crate::header::{
    FormatError, Record, FLAG_CLAMPED, FLAG_CREDENTIAL, LABEL_JOSHUA, LABEL_OUTSIDE,
};
use crate::seal::{Seal, SEAL_KIND, SEAL_SV};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// The chain head: sequence number and chain hash of the newest record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub seq: u64,
    pub h: [u8; 32],
}

/// The ledger as a value. Always ends on a batch seal (or is empty).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    records: Vec<Record>,
    head: Option<Head>,
    t_prev: Option<i64>,
    epoch: u16,
    streams: BTreeMap<u64, u32>,
    sealed: BTreeSet<[u8; 32]>,
}

impl Default for State {
    fn default() -> Self {
        State::new()
    }
}

impl State {
    /// The empty ledger, writer epoch 1.
    pub fn new() -> State {
        State {
            records: Vec::new(),
            head: None,
            t_prev: None,
            epoch: 1,
            streams: BTreeMap::new(),
            sealed: BTreeSet::new(),
        }
    }

    /// Every record, in `seq` order.
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// `(seq, h)` of the newest record; `None` for the empty ledger.
    pub fn head(&self) -> Option<Head> {
        self.head
    }

    /// The `prev` the next record must carry: zeros for seq 0.
    pub(crate) fn prev_hash(&self) -> [u8; 32] {
        match self.head {
            Some(h) => h.h,
            None => [0u8; 32],
        }
    }

    pub(crate) fn t_prev(&self) -> Option<i64> {
        self.t_prev
    }

    pub(crate) fn epoch(&self) -> u16 {
        self.epoch
    }

    /// The stream's version: the `sver` of its newest record (records are
    /// numbered from 1 within a stream; seals are not counted). 0 if none.
    pub(crate) fn stream_version(&self, stream: u64) -> u32 {
        self.streams.get(&stream).copied().unwrap_or(0)
    }

    /// Is this payload hash that of a non-seal record in a sealed batch?
    pub(crate) fn is_sealed(&self, phash: &[u8; 32]) -> bool {
        self.sealed.contains(phash)
    }

    /// Test setup: pretend `stream` already has `v` records.
    #[cfg(test)]
    pub(crate) fn set_stream_version(&mut self, stream: u64, v: u32) {
        self.streams.insert(stream, v);
    }

    /// Add a validated record whose chain hash is `h`.
    pub(crate) fn push(&mut self, r: Record, h: [u8; 32]) {
        let hd = r.header;
        if hd.kind != SEAL_KIND {
            self.streams.insert(hd.stream, hd.sver);
        }
        self.head = Some(Head { seq: hd.seq, h });
        self.t_prev = Some(hd.t);
        self.epoch = hd.epoch;
        self.records.push(r);
    }

    /// A seal was pushed: the batch from index `first` is now in the ledger.
    pub(crate) fn commit(&mut self, first: usize) {
        for r in &self.records[first..] {
            if r.header.kind != SEAL_KIND {
                self.sealed.insert(r.header.phash);
            }
        }
    }
}

/// Why a history does not verify, and at which record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyError {
    pub seq: u64,
    pub kind: VerifyKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyKind {
    Format(FormatError),
    /// `seq` is not the record's index.
    Seq,
    /// `prev` is not the chain hash of the record before.
    Prev,
    /// `phash` does not match the payload.
    Phash,
    /// `t` went backwards.
    Time,
    /// Flag b2 set, but `t` is not the previous `t`.
    Clamp,
    /// The epoch went down.
    Epoch,
    /// `sver` is not the stream's version plus one.
    Sver,
    /// Label `joshua` with a basis that is in no sealed batch.
    Basis,
    /// A seal's `first` or `count` does not match its batch.
    SealCoverage,
    /// A seal header is not label 0, stream 0, sver 0, `sv` 1, no basis, no b1.
    SealHeader,
    /// A record of a batch has another `t`, b2 or epoch than the one before it.
    BatchShape,
    /// The history ends before a batch's seal.
    Incomplete,
}

/// Fold `records` into a state, checking every rule. Fails at the first bad
/// record.
pub fn replay<D: Digest>(records: &[Record], d: &D) -> Result<State, VerifyError> {
    let mut st = State::new();
    let mut first = 0usize;
    for (i, r) in records.iter().enumerate() {
        let seq = i as u64;
        let fail = |kind| VerifyError { seq, kind };
        let hd = &r.header;
        hd.check().map_err(|e| fail(VerifyKind::Format(e)))?;
        if usize::try_from(hd.plen) != Ok(r.payload.len()) {
            return Err(fail(VerifyKind::Format(FormatError::PayloadLen)));
        }
        if hd.seq != seq {
            return Err(fail(VerifyKind::Seq));
        }
        if hd.prev != st.prev_hash() {
            return Err(fail(VerifyKind::Prev));
        }
        if hd.phash != payload_hash(d, &r.payload) {
            return Err(fail(VerifyKind::Phash));
        }
        if matches!(st.t_prev(), Some(p) if hd.t < p) {
            return Err(fail(VerifyKind::Time));
        }
        if hd.flags & FLAG_CLAMPED != 0 && st.t_prev() != Some(hd.t) {
            return Err(fail(VerifyKind::Clamp));
        }
        if hd.epoch < st.epoch() {
            return Err(fail(VerifyKind::Epoch));
        }
        if i > first {
            let p = &records[i - 1].header;
            if hd.t != p.t || (hd.flags ^ p.flags) & FLAG_CLAMPED != 0 || hd.epoch != p.epoch {
                return Err(fail(VerifyKind::BatchShape));
            }
        }
        let is_seal = hd.kind == SEAL_KIND;
        if is_seal {
            let plain = hd.label == LABEL_OUTSIDE
                && hd.stream == 0
                && hd.sver == 0
                && hd.sv == SEAL_SV
                && hd.basis.is_none()
                && hd.flags & FLAG_CREDENTIAL == 0;
            if !plain {
                return Err(fail(VerifyKind::SealHeader));
            }
            let s = Seal::decode(&r.payload).map_err(|e| fail(VerifyKind::Format(e)))?;
            let count = i - first;
            if s.first != first as u64 || count == 0 || usize::from(s.count) != count {
                return Err(fail(VerifyKind::SealCoverage));
            }
        } else {
            if st.stream_version(hd.stream).checked_add(1) != Some(hd.sver) {
                return Err(fail(VerifyKind::Sver));
            }
            if hd.label == LABEL_JOSHUA && !hd.basis.is_some_and(|b| st.is_sealed(&b)) {
                return Err(fail(VerifyKind::Basis));
            }
        }
        let h = hd.chain_hash(d).map_err(|e| fail(VerifyKind::Format(e)))?;
        st.push(r.clone(), h);
        if is_seal {
            st.commit(first);
            first = i + 1;
        }
    }
    if first != records.len() {
        return Err(VerifyError {
            seq: records.len() as u64,
            kind: VerifyKind::Incomplete,
        });
    }
    Ok(st)
}

/// Check a whole history and return its head (`None` when empty).
pub fn verify_chain<D: Digest>(records: &[Record], d: &D) -> Result<Option<Head>, VerifyError> {
    replay(records, d).map(|s| s.head())
}

/// The exported history: every record's canonical bytes, back to back.
pub fn encode_all(records: &[Record]) -> Result<Vec<u8>, FormatError> {
    let mut out = Vec::new();
    for r in records {
        out.extend_from_slice(&r.encode()?);
    }
    Ok(out)
}

/// Read an exported history; refuses non-canonical bytes and trailing junk.
pub fn decode_all(mut b: &[u8]) -> Result<Vec<Record>, FormatError> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (r, n) = Record::decode(b)?;
        out.push(r);
        b = &b[n..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::append::{append, Ctx};
    use crate::header::{Header, FLAG_BASIS};
    use crate::testutil::{ctx, draft, rechain, Sha};

    /// Three batches: two records, then one clamped, then one `joshua` record
    /// whose basis is the phash of record 0. Seven records, seqs 0..=6.
    fn history() -> State {
        let s = append(
            &State::new(),
            &[draft(1, 7, 1, 1, b"hello"), draft(2, 8, 1, 2, b"world")],
            &ctx(1000),
            &Sha,
        )
        .unwrap();
        let mut cred = draft(1, 7, 2, 1, b"again");
        cred.credential = true;
        let s = append(&s, &[cred], &ctx(500), &Sha).unwrap();
        let mut j = draft(3, 9, 1, 4, b"ok");
        j.basis = Some(s.records()[0].header.phash);
        append(&s, &[j], &ctx(3000), &Sha).unwrap()
    }

    fn err(rs: &[Record]) -> VerifyError {
        verify_chain(rs, &Sha).unwrap_err()
    }

    fn at(seq: u64, kind: VerifyKind) -> VerifyError {
        VerifyError { seq, kind }
    }

    #[test]
    fn the_empty_history_verifies_with_no_head() {
        assert_eq!(verify_chain(&[], &Sha), Ok(None));
        assert_eq!(replay(&[], &Sha), Ok(State::new()));
        assert_eq!(State::default(), State::new());
        assert_eq!(State::new().head(), None);
        assert_eq!(State::new().prev_hash(), [0u8; 32]);
        assert_eq!(State::new().epoch(), 1);
        assert_eq!(State::new().t_prev(), None);
    }

    #[test]
    fn replay_rebuilds_the_exact_state_and_head() {
        let s = history();
        assert_eq!(s.records().len(), 7);
        let r = replay(s.records(), &Sha).unwrap();
        assert_eq!(r, s);
        assert_eq!(verify_chain(s.records(), &Sha), Ok(s.head()));
        assert_eq!(s.head().unwrap().seq, 6);
        assert_eq!(r.t_prev(), Some(3000));
    }

    #[test]
    fn history_replays_byte_identical() {
        let s = history();
        let bytes = encode_all(s.records()).unwrap();
        let decoded = decode_all(&bytes).unwrap();
        assert_eq!(decoded, s.records());
        let r = replay(&decoded, &Sha).unwrap();
        assert_eq!(encode_all(r.records()).unwrap(), bytes);
        assert_eq!(r.head(), s.head());
        // every prefix that ends on a seal also verifies, with its own head
        for n in [3usize, 5, 7] {
            let p = replay(&s.records()[..n], &Sha).unwrap();
            assert_eq!(p.head().unwrap().seq, (n - 1) as u64);
        }
        // appending after a replay equals appending to the original
        let next = [draft(1, 7, 3, 1, b"more")];
        let a = append(&s, &next, &ctx(4000), &Sha).unwrap();
        let b = append(&r, &next, &ctx(4000), &Sha).unwrap();
        assert_eq!(encode_all(a.records()), encode_all(b.records()));
        assert_eq!(a.head(), b.head());
    }

    #[test]
    fn state_accessors() {
        let s = history();
        assert_eq!(s.stream_version(7), 2);
        assert_eq!(s.stream_version(8), 1);
        assert_eq!(s.stream_version(1234), 0);
        assert_eq!(s.prev_hash(), s.head().unwrap().h);
        assert_eq!(s.epoch(), 1);
        // sealed phashes are queryable; unknown ones are not
        assert!(s.is_sealed(&s.records()[0].header.phash));
        assert!(!s.is_sealed(&[0xee; 32]));
    }

    #[test]
    fn decode_all_refuses_junk_and_truncation() {
        let bytes = encode_all(history().records()).unwrap();
        assert_eq!(decode_all(&[]), Ok(Vec::new()));
        assert_eq!(
            decode_all(&bytes[..bytes.len() - 1]),
            Err(FormatError::Short)
        );
        let mut junk = bytes.clone();
        junk.push(0);
        assert_eq!(decode_all(&junk), Err(FormatError::Short));
        let mut v2 = bytes;
        v2[0] = 2;
        assert_eq!(decode_all(&v2), Err(FormatError::Version));
    }

    #[test]
    fn encode_all_refuses_a_bad_record() {
        let mut rs = history().records().to_vec();
        rs[1].header.epoch = 0;
        assert_eq!(encode_all(&rs), Err(FormatError::Epoch));
        assert_eq!(encode_all(&[]), Ok(Vec::new()));
    }

    /// Flip every byte of every payload: the payload hash catches it.
    #[test]
    fn payload_tamper_is_caught_at_that_record() {
        let good = history().records().to_vec();
        for i in 0..good.len() {
            for p in 0..good[i].payload.len() {
                let mut rs = good.clone();
                rs[i].payload[p] ^= 1;
                assert_eq!(err(&rs), at(i as u64, VerifyKind::Phash));
            }
        }
    }

    /// Change each header field of each record, without repairing the chain:
    /// history either fails to verify (at that record or the next) or, for the
    /// last record, ends in a different head.
    #[test]
    fn every_header_field_tamper_is_detected() {
        let good = history().records().to_vec();
        let head = verify_chain(&good, &Sha).unwrap();
        for i in 0..good.len() {
            let h = good[i].header;
            let mut variants = alloc::vec![
                Header {
                    seq: h.seq + 1,
                    ..h
                },
                Header {
                    epoch: h.epoch + 1,
                    ..h
                },
                Header { t: h.t + 1, ..h },
                Header {
                    kind: h.kind + 1,
                    ..h
                },
                Header { sv: h.sv + 1, ..h },
                Header {
                    stream: h.stream + 1,
                    ..h
                },
                Header {
                    sver: h.sver + 1,
                    ..h
                },
                Header {
                    label: if h.label == 0 { 1 } else { h.label - 1 },
                    ..h
                },
                Header {
                    flags: h.flags ^ crate::header::FLAG_CREDENTIAL,
                    ..h
                },
                Header {
                    plen: h.plen + 1,
                    ..h
                },
                Header {
                    phash: flip(h.phash),
                    ..h
                },
                Header {
                    prev: flip(h.prev),
                    ..h
                },
            ];
            if let Some(b) = h.basis {
                variants.push(Header {
                    basis: Some(flip(b)),
                    ..h
                });
            }
            for v in variants {
                let mut rs = good.clone();
                rs[i].header = v;
                match verify_chain(&rs, &Sha) {
                    Err(e) => assert!(e.seq == i as u64 || e.seq == i as u64 + 1, "{e:?}"),
                    Ok(hd) => {
                        assert_eq!(i, good.len() - 1);
                        assert_ne!(hd, head);
                    }
                }
            }
        }
    }

    fn flip(mut x: [u8; 32]) -> [u8; 32] {
        x[0] ^= 1;
        x
    }

    #[test]
    fn dropped_reordered_and_foreign_records_are_refused() {
        let good = history().records().to_vec();
        // drop the first record
        assert_eq!(err(&good[1..]), at(0, VerifyKind::Seq));
        // drop a middle record
        let mut gap = good.clone();
        gap.remove(1);
        assert_eq!(err(&gap), at(1, VerifyKind::Seq));
        // swap two records
        let mut sw = good.clone();
        sw.swap(0, 1);
        assert_eq!(err(&sw), at(0, VerifyKind::Seq));
        // a record repeated
        let mut rep = good.clone();
        rep.insert(2, good[1].clone());
        assert_eq!(err(&rep), at(2, VerifyKind::Seq));
        // right seq, wrong prev
        let mut p = good.clone();
        p[3].header.prev = [1u8; 32];
        assert_eq!(err(&p), at(3, VerifyKind::Prev));
        let mut p0 = good.clone();
        p0[0].header.prev = [1u8; 32];
        assert_eq!(err(&p0), at(0, VerifyKind::Prev));
    }

    #[test]
    fn a_batch_without_its_seal_is_incomplete() {
        let good = history().records().to_vec();
        assert_eq!(err(&good[..6]), at(6, VerifyKind::Incomplete));
        assert_eq!(err(&good[..1]), at(1, VerifyKind::Incomplete));
        assert_eq!(err(&good[..4]), at(4, VerifyKind::Incomplete));
        assert!(verify_chain(&good[..5], &Sha).is_ok());
    }

    #[test]
    fn seal_coverage_must_match_the_batch() {
        let good = history().records().to_vec();
        let forge = |f: &dyn Fn(&mut Seal)| {
            let mut rs = good.clone();
            let mut s = Seal::decode(&rs[2].payload).unwrap();
            f(&mut s);
            rs[2].payload = s.encode().to_vec();
            rechain(&mut rs);
            rs
        };
        let c = VerifyKind::SealCoverage;
        assert_eq!(err(&forge(&|s| s.first = 1)), at(2, c));
        assert_eq!(err(&forge(&|s| s.count = 1)), at(2, c));
        assert_eq!(err(&forge(&|s| s.count = 3)), at(2, c));
        assert_eq!(err(&forge(&|s| s.count = 0)), at(2, c));
        // untouched fields do not matter
        assert!(verify_chain(&forge(&|s| s.rules = [9u8; 32]), &Sha).is_ok());
        assert!(verify_chain(&forge(&|s| s.signer = 9), &Sha).is_ok());
        // an empty batch: a seal straight after a seal, whose first is right
        let mut rs = good.clone();
        let mut empty = good[2].clone();
        empty.payload = Seal {
            first: 3,
            count: 0,
            rules: [0u8; 32],
            steps: 1,
            tsrc: 1,
            signer: 0,
        }
        .encode()
        .to_vec();
        rs.insert(3, empty);
        rechain(&mut rs);
        assert_eq!(err(&rs), at(3, c));
    }

    #[test]
    fn a_malformed_seal_payload_is_refused() {
        let mut rs = history().records().to_vec();
        rs[2].payload.pop();
        rechain(&mut rs);
        assert_eq!(
            err(&rs),
            at(2, VerifyKind::Format(FormatError::SealPayload))
        );
        let mut rs = history().records().to_vec();
        rs[2].payload[43] = 5;
        rechain(&mut rs);
        assert_eq!(
            err(&rs),
            at(2, VerifyKind::Format(FormatError::SealPayload))
        );
    }

    #[test]
    fn non_canonical_headers_are_refused_before_anything_else() {
        let good = history().records().to_vec();
        let f = |c: &dyn Fn(&mut Header)| {
            let mut rs = good.clone();
            c(&mut rs[1].header);
            rs
        };
        let fmt = |e| at(1, VerifyKind::Format(e));
        assert_eq!(err(&f(&|h| h.flags |= 8)), fmt(FormatError::ReservedFlags));
        assert_eq!(err(&f(&|h| h.label = 5)), fmt(FormatError::Label));
        assert_eq!(err(&f(&|h| h.epoch = 0)), fmt(FormatError::Epoch));
        assert_eq!(
            err(&f(&|h| h.flags |= FLAG_BASIS)),
            fmt(FormatError::BasisFlag)
        );
        assert_eq!(err(&f(&|h| h.label = 3)), fmt(FormatError::BasisRequired));
        assert_eq!(err(&f(&|h| h.plen += 1)), fmt(FormatError::PayloadLen));
        assert_eq!(err(&f(&|h| h.plen -= 1)), fmt(FormatError::PayloadLen));
    }

    #[test]
    fn time_may_not_go_backwards_and_b2_needs_a_clamp() {
        let good = history().records().to_vec();
        // record 3 is the clamped batch (t 1000 kept); lower it below record 2
        let mut rs = good.clone();
        rs[3].header.t = 999;
        rs[3].header.flags &= !FLAG_CLAMPED;
        rechain(&mut rs);
        assert_eq!(err(&rs), at(3, VerifyKind::Time));
        // same t is fine
        let mut rs = good.clone();
        rs[3].header.flags &= !FLAG_CLAMPED;
        rs[4].header.flags &= !FLAG_CLAMPED;
        rechain(&mut rs);
        assert!(verify_chain(&rs, &Sha).is_ok());
        // b2 on a record whose t differs from the one before
        let mut rs = good.clone();
        rs[5].header.flags |= FLAG_CLAMPED;
        rechain(&mut rs);
        assert_eq!(err(&rs), at(5, VerifyKind::Clamp));
    }

    #[test]
    fn seal_headers_must_be_plain() {
        let good = history().records().to_vec();
        let forge = |f: &dyn Fn(&mut Header)| {
            let mut rs = good.clone();
            f(&mut rs[2].header);
            rechain(&mut rs);
            rs
        };
        let k = VerifyKind::SealHeader;
        assert_eq!(err(&forge(&|h| h.label = 1)), at(2, k));
        assert_eq!(err(&forge(&|h| h.stream = 1)), at(2, k));
        assert_eq!(err(&forge(&|h| h.sver = 1)), at(2, k));
        assert_eq!(err(&forge(&|h| h.sv = 2)), at(2, k));
        assert_eq!(
            err(&forge(&|h| h.flags |= crate::header::FLAG_CREDENTIAL)),
            at(2, k)
        );
        assert_eq!(
            err(&forge(&|h| {
                h.flags |= FLAG_BASIS;
                h.basis = Some([1u8; 32]);
            })),
            at(2, k)
        );
    }

    #[test]
    fn a_batch_shares_one_time_clamp_flag_and_epoch() {
        let good = history().records().to_vec();
        // record 1 and the seal 2 share record 0's t
        let mut rs = good.clone();
        rs[1].header.t += 1;
        rechain(&mut rs);
        assert_eq!(err(&rs), at(1, VerifyKind::BatchShape));
        let mut rs = good.clone();
        rs[2].header.t += 1;
        rechain(&mut rs);
        assert_eq!(err(&rs), at(2, VerifyKind::BatchShape));
        // b2 must agree inside the batch (batch 2 is clamped, records 3 and 4)
        let mut rs = good.clone();
        rs[4].header.flags &= !FLAG_CLAMPED;
        rechain(&mut rs);
        assert_eq!(err(&rs), at(4, VerifyKind::BatchShape));
        // another credential bit does not matter
        let mut rs = good.clone();
        rs[1].header.flags |= crate::header::FLAG_CREDENTIAL;
        rechain(&mut rs);
        assert!(verify_chain(&rs, &Sha).is_ok());
        // a different t in the next batch is fine
        assert_ne!(good[2].header.t, good[5].header.t);
    }

    #[test]
    fn epoch_may_rise_but_never_fall() {
        let good = history().records().to_vec();
        let mut up = good.clone();
        for r in up[3..].iter_mut() {
            r.header.epoch = 2;
        }
        rechain(&mut up);
        let s = verify_chain(&up, &Sha);
        assert!(s.is_ok());
        assert_eq!(replay(&up, &Sha).unwrap().epoch(), 2);
        let mut down = good.clone();
        down[3].header.epoch = 2;
        down[4].header.epoch = 2;
        rechain(&mut down);
        assert_eq!(err(&down), at(5, VerifyKind::Epoch));
        // the epoch may not change inside a batch
        let mut mid = good.clone();
        mid[4].header.epoch = 2;
        rechain(&mut mid);
        assert_eq!(err(&mid), at(4, VerifyKind::BatchShape));
    }

    #[test]
    fn stream_versions_must_count_up() {
        let good = history().records().to_vec();
        for (i, v) in [(0usize, 0u32), (0, 2), (1, 2), (3, 1), (3, 3), (5, 2)] {
            let mut rs = good.clone();
            rs[i].header.sver = v;
            rechain(&mut rs);
            assert_eq!(err(&rs), at(i as u64, VerifyKind::Sver));
        }
    }

    #[test]
    fn joshua_needs_a_basis_in_an_earlier_sealed_batch() {
        let good = history().records().to_vec();
        assert_eq!(good[5].header.label, 4);
        // a basis nobody sealed
        let mut rs = good.clone();
        rs[5].header.basis = Some([1u8; 32]);
        rechain(&mut rs);
        assert_eq!(err(&rs), at(5, VerifyKind::Basis));
        // a basis from the same open batch (record 4 is the seal; use a new batch)
        let mut two = good[..5].to_vec();
        let mut first = good[5].clone();
        first.header.label = 1;
        first.header.flags = 0;
        first.header.basis = None;
        first.header.stream = 11;
        let mut second = good[5].clone();
        second.header.stream = 11;
        second.header.sver = 2;
        second.header.basis = Some(payload_hash(&Sha, &first.payload));
        two.push(first);
        two.push(second);
        let mut seal = good[6].clone();
        seal.payload = Seal {
            first: 5,
            count: 2,
            rules: [0u8; 32],
            steps: 1,
            tsrc: 1,
            signer: 0,
        }
        .encode()
        .to_vec();
        two.push(seal);
        rechain(&mut two);
        assert_eq!(err(&two), at(6, VerifyKind::Basis));
        // the real history is fine
        assert!(verify_chain(&good, &Sha).is_ok());
    }

    #[test]
    fn replay_accepts_what_append_makes_across_many_shapes() {
        let mut s = State::new();
        let mut t = 100i64;
        for round in 0..6u32 {
            let c = Ctx {
                t_src: t,
                tsrc: (round % 5) as u8,
                ceiling: 2,
                rules: [round as u8; 32],
                steps: round as u8,
                signer: 0,
            };
            let mut batch = Vec::new();
            for k in 0..=(round % 3) {
                let stream = u64::from(k);
                batch.push(draft(
                    1 + k as u16,
                    stream,
                    s.stream_version(stream) + 1,
                    3,
                    b"x",
                ));
            }
            s = append(&s, &batch, &c, &Sha).unwrap();
            t += if round % 2 == 0 { 50 } else { -80 };
            assert_eq!(replay(s.records(), &Sha).unwrap(), s);
        }
        assert_eq!(s.head().unwrap().seq as usize, s.records().len() - 1);
    }
}
