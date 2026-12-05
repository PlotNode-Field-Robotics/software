//! `append`: the one function that writes the ledger.
//!
//! Pure: it takes a state and a batch and returns a new state, or a typed
//! refusal and nothing else (the old state is not touched). DISC fills in
//! `seq`, `prev`, `t`, flag b2, the stamped label, the payload hash, the chain
//! hash and the closing seal. It never reads a payload.

use crate::digest::{payload_hash, Digest};
use crate::header::{
    FormatError, Header, Record, FLAG_BASIS, FLAG_CLAMPED, FLAG_CREDENTIAL, LABEL_DOCUMENT,
    LABEL_JOSHUA, LABEL_OUTSIDE,
};
use crate::seal::{Seal, SEAL_KIND, SEAL_SV, TSRC_MAX};
use crate::state::State;
use alloc::vec::Vec;

/// One write a caller asks for. The caller never sets `seq`, `prev`, `t` or
/// flags b0 and b2; the kernel does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    /// Item kind; kind 0 is the seal and is reserved.
    pub kind: u16,
    pub sv: u16,
    pub stream: u64,
    /// The version this write creates: the stream's current version plus one
    /// (records are numbered from 1 within a stream, as RAM numbers them).
    /// Anything else is a stale write and is refused (optimistic check).
    pub sver: u32,
    /// The lowest label among the inputs; DISC lowers it to the ceiling.
    pub label: u8,
    /// Flag b1: the payload is a credential.
    pub credential: bool,
    /// The approval-envelope or document digest behind labels 3 and 4.
    pub basis: Option<[u8; 32]>,
    pub payload: Vec<u8>,
}

/// What the caller injects for one batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ctx {
    /// The caller's clock reading, ms since 1970 UTC.
    pub t_src: i64,
    /// Where `t_src` came from (0..=4).
    pub tsrc: u8,
    /// The highest label this caller may stamp.
    pub ceiling: u8,
    /// LASER rule-set fingerprint (zeros before stage 4).
    pub rules: [u8; 32],
    /// The caller's step count.
    pub steps: u8,
    /// Slot in the box's pinned key list.
    pub signer: u8,
}

/// Why a batch was refused. The state is unchanged in every case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    EmptyBatch,
    /// More than 65535 drafts (the seal counts in a `u16`).
    BatchTooLarge,
    /// `tsrc` above 4.
    TimeSource,
    /// The label ceiling is above `joshua`.
    Ceiling,
    /// Draft `index` uses kind 0, the seal.
    ReservedKind {
        index: usize,
    },
    /// Draft `index` has a payload over `u32::MAX` bytes.
    PayloadTooLarge {
        index: usize,
    },
    /// Draft `index` asks for a label above `joshua`.
    Label {
        index: usize,
    },
    /// Draft `index` is stamped `document` or `joshua` without a basis.
    BasisRequired {
        index: usize,
    },
    /// Draft `index` is stamped `joshua`, but its basis is in no sealed batch.
    BasisNotInLedger {
        index: usize,
    },
    /// Draft `index` is not the stream's next version (`current` + 1).
    StaleVersion {
        index: usize,
        current: u32,
    },
    /// The stream's version cannot grow any more.
    StreamFull {
        index: usize,
    },
    /// A header or seal came out non-canonical.
    Format(FormatError),
}

/// Fill in the kernel's fields of `h`, hash, and push onto `st`.
fn emit<D: Digest>(st: &mut State, d: &D, mut h: Header, payload: Vec<u8>) -> Result<(), Refusal> {
    h.seq = st.records().len() as u64;
    h.prev = st.prev_hash();
    h.phash = payload_hash(d, &payload);
    let hash = h.chain_hash(d).map_err(Refusal::Format)?;
    st.push(Record { header: h, payload }, hash);
    Ok(())
}

/// Append one all-or-nothing batch: the drafts, then one seal.
pub fn append<D: Digest>(
    state: &State,
    batch: &[Draft],
    ctx: &Ctx,
    d: &D,
) -> Result<State, Refusal> {
    if batch.is_empty() {
        return Err(Refusal::EmptyBatch);
    }
    let count = u16::try_from(batch.len()).map_err(|_| Refusal::BatchTooLarge)?;
    if ctx.tsrc > TSRC_MAX {
        return Err(Refusal::TimeSource);
    }
    if ctx.ceiling > LABEL_JOSHUA {
        return Err(Refusal::Ceiling);
    }
    // Time never goes backwards (D-071).
    let (t, clamp) = match state.t_prev() {
        Some(p) if ctx.t_src < p => (p, FLAG_CLAMPED),
        _ => (ctx.t_src, 0),
    };
    let first = state.records().len();
    let mut st = state.clone();
    for (index, dr) in batch.iter().enumerate() {
        if dr.kind == SEAL_KIND {
            return Err(Refusal::ReservedKind { index });
        }
        if dr.label > LABEL_JOSHUA {
            return Err(Refusal::Label { index });
        }
        let plen =
            u32::try_from(dr.payload.len()).map_err(|_| Refusal::PayloadTooLarge { index })?;
        // Lowest label wins: the inputs' label, capped by the caller's ceiling.
        let label = dr.label.min(ctx.ceiling);
        if label >= LABEL_DOCUMENT && dr.basis.is_none() {
            return Err(Refusal::BasisRequired { index });
        }
        // `state`, not `st`: a basis must be in an earlier, sealed batch.
        if label == LABEL_JOSHUA && !dr.basis.is_some_and(|b| state.is_sealed(&b)) {
            return Err(Refusal::BasisNotInLedger { index });
        }
        let current = st.stream_version(dr.stream);
        let next = current
            .checked_add(1)
            .ok_or(Refusal::StreamFull { index })?;
        if dr.sver != next {
            return Err(Refusal::StaleVersion { index, current });
        }
        let flags = clamp
            | if dr.basis.is_some() { FLAG_BASIS } else { 0 }
            | if dr.credential { FLAG_CREDENTIAL } else { 0 };
        let h = Header {
            seq: 0,
            epoch: st.epoch(),
            t,
            kind: dr.kind,
            sv: dr.sv,
            stream: dr.stream,
            sver: dr.sver,
            label,
            flags,
            plen,
            phash: [0u8; 32],
            prev: [0u8; 32],
            basis: dr.basis,
        };
        emit(&mut st, d, h, dr.payload.clone())?;
    }
    let seal = Seal {
        first: first as u64,
        count,
        rules: ctx.rules,
        steps: ctx.steps,
        tsrc: ctx.tsrc,
        signer: ctx.signer,
    };
    let payload = seal.encode().to_vec();
    let h = Header {
        seq: 0,
        epoch: st.epoch(),
        t,
        kind: SEAL_KIND,
        sv: SEAL_SV,
        stream: 0,
        sver: 0,
        label: LABEL_OUTSIDE,
        flags: clamp,
        plen: payload.len() as u32,
        phash: [0u8; 32],
        prev: [0u8; 32],
        basis: None,
    };
    emit(&mut st, d, h, payload)?;
    st.commit(first);
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{LABEL_AI_GUESS, LABEL_RESEARCH};
    use crate::state::{encode_all, Head};
    use crate::testutil::{ctx, draft, hex, unhex32, Sha};

    /// Known answers, derived with python3 hashlib and struct from the
    /// envelope (ledger-envelope.md section 1, 2): one draft (kind 1, sv 1,
    /// stream 7, sver 0, label 1, payload "hello") at t 1000, tsrc 1, rules 0,
    /// steps 1, signer 0, then its seal.
    const EXPORT: &str = "010000000000000000000100000000000003e8000100010000000000000007000000010100000000057399169b7ac3dce8f879cf00ba60b8ede40c27f8d4c7738d72f9595154a42b52000000000000000000000000000000000000000000000000000000000000000068656c6c6f010000000000000001000100000000000003e80000000100000000000000000000000000000000002de645e1d168e167b35c80a52af2b4bc56a345aadeb8fe60bf5fe430922df37b8d54db794a4cfb1cf63980dc008a3df22cfd26592baae191f78face5c5137ca983000000000000000000010000000000000000000000000000000000000000000000000000000000000000010100";

    fn one(t: i64) -> (State, Ctx) {
        let c = ctx(t);
        let s = append(&State::new(), &[draft(1, 7, 1, 1, b"hello")], &c, &Sha).unwrap();
        (s, c)
    }

    #[test]
    fn golden_batch_bytes_and_head() {
        let (s, _) = one(1000);
        assert_eq!(hex(&encode_all(s.records()).unwrap()), EXPORT);
        assert_eq!(
            s.head(),
            Some(Head {
                seq: 1,
                h: unhex32("840003c79b2b98f5358eb422fc1b452a60e9333e9ff91aa6252f7931987c5a02")
            })
        );
        assert_eq!(s.records().len(), 2);
    }

    #[test]
    fn append_is_pure_and_deterministic() {
        let before = State::new();
        let a = append(&before, &[draft(1, 7, 1, 1, b"hello")], &ctx(1000), &Sha).unwrap();
        let b = append(&before, &[draft(1, 7, 1, 1, b"hello")], &ctx(1000), &Sha).unwrap();
        assert_eq!(a, b);
        assert_eq!(before, State::new());
        assert!(before.records().is_empty());
        assert_eq!(before.head(), None);
    }

    #[test]
    fn chain_links_every_record_to_the_one_before() {
        let (s, c) = one(1000);
        let s = append(
            &s,
            &[draft(1, 7, 2, 1, b"a"), draft(2, 8, 1, 1, b"b")],
            &c,
            &Sha,
        )
        .unwrap();
        let rs = s.records();
        assert_eq!(rs.len(), 5);
        assert_eq!(rs[0].header.prev, [0u8; 32]);
        for i in 0..5 {
            assert_eq!(rs[i].header.seq, i as u64);
            if i > 0 {
                assert_eq!(
                    rs[i].header.prev,
                    rs[i - 1].header.chain_hash(&Sha).unwrap()
                );
            }
        }
        assert_eq!(s.head().unwrap().seq, 4);
        assert_eq!(s.head().unwrap().h, rs[4].header.chain_hash(&Sha).unwrap());
    }

    #[test]
    fn the_seal_describes_its_batch() {
        let c = Ctx {
            t_src: 9,
            tsrc: 3,
            ceiling: 4,
            rules: [7u8; 32],
            steps: 5,
            signer: 2,
        };
        let s = append(&State::new(), &[draft(1, 1, 1, 1, b"x")], &ctx(1), &Sha).unwrap();
        let s = append(
            &s,
            &[draft(1, 2, 1, 1, b"y"), draft(1, 3, 1, 1, b"z")],
            &c,
            &Sha,
        )
        .unwrap();
        let seal = &s.records()[4];
        assert_eq!(seal.header.kind, SEAL_KIND);
        assert_eq!(seal.header.sv, SEAL_SV);
        assert_eq!(
            (seal.header.stream, seal.header.sver, seal.header.label),
            (0, 0, 0)
        );
        assert_eq!(seal.header.flags, 0);
        assert_eq!(seal.header.plen as usize, seal.payload.len());
        let dec = Seal::decode(&seal.payload).unwrap();
        assert_eq!(
            dec,
            Seal {
                first: 2,
                count: 2,
                rules: [7u8; 32],
                steps: 5,
                tsrc: 3,
                signer: 2
            }
        );
    }

    #[test]
    fn refusals_leave_the_state_alone() {
        let (s, c) = one(1000);
        let before = s.clone();
        let cases: [(&[Draft], Ctx, Refusal); 3] = [
            (&[], c, Refusal::EmptyBatch),
            (
                &[draft(0, 1, 1, 1, b"")],
                c,
                Refusal::ReservedKind { index: 0 },
            ),
            (
                &[draft(2, 9, 1, 1, b"ok"), draft(2, 7, 1, 1, b"")],
                c,
                Refusal::StaleVersion {
                    index: 1,
                    current: 1,
                },
            ),
        ];
        for (batch, cx, want) in cases {
            assert_eq!(append(&s, batch, &cx, &Sha), Err(want));
            assert_eq!(s, before);
        }
    }

    #[test]
    fn empty_and_oversized_batches() {
        assert_eq!(
            append(&State::new(), &[], &ctx(0), &Sha),
            Err(Refusal::EmptyBatch)
        );
        let big: Vec<Draft> = (0..65536u64).map(|i| draft(1, i, 1, 1, b"")).collect();
        assert_eq!(
            append(&State::new(), &big, &ctx(0), &Sha),
            Err(Refusal::BatchTooLarge)
        );
    }

    #[test]
    fn time_source_and_ceiling_are_range_checked() {
        let d = [draft(1, 1, 1, 1, b"x")];
        for tsrc in 0..=4u8 {
            let c = Ctx { tsrc, ..ctx(5) };
            let s = append(&State::new(), &d, &c, &Sha).unwrap();
            assert_eq!(Seal::decode(&s.records()[1].payload).unwrap().tsrc, tsrc);
        }
        assert_eq!(
            append(&State::new(), &d, &Ctx { tsrc: 5, ..ctx(5) }, &Sha),
            Err(Refusal::TimeSource)
        );
        assert_eq!(
            append(
                &State::new(),
                &d,
                &Ctx {
                    ceiling: 5,
                    ..ctx(5)
                },
                &Sha
            ),
            Err(Refusal::Ceiling)
        );
        assert!(append(
            &State::new(),
            &d,
            &Ctx {
                ceiling: 4,
                ..ctx(5)
            },
            &Sha
        )
        .is_ok());
        assert!(append(
            &State::new(),
            &d,
            &Ctx {
                ceiling: 0,
                ..ctx(5)
            },
            &Sha
        )
        .is_ok());
    }

    #[test]
    fn reserved_kind_and_label_name_the_draft() {
        let ok = draft(1, 1, 1, 1, b"x");
        let r = append(
            &State::new(),
            &[ok.clone(), draft(0, 2, 1, 1, b"")],
            &ctx(1),
            &Sha,
        );
        assert_eq!(r, Err(Refusal::ReservedKind { index: 1 }));
        let r = append(
            &State::new(),
            &[ok.clone(), draft(1, 3, 1, 1, b"y"), draft(1, 2, 1, 5, b"")],
            &ctx(1),
            &Sha,
        );
        assert_eq!(r, Err(Refusal::Label { index: 2 }));
    }

    #[test]
    fn stamped_label_is_the_lowest_of_label_and_ceiling() {
        let cases = [
            (2u8, 4u8, 2u8),
            (4, 1, 1),
            (0, 4, 0),
            (1, 1, 1),
            (2, 0, 0),
            (3, 2, 2),
        ];
        for (label, ceiling, want) in cases {
            let mut dr = draft(1, 1, 1, label, b"x");
            dr.basis = Some([9u8; 32]);
            let c = Ctx { ceiling, ..ctx(1) };
            let s = append(&State::new(), &[dr], &c, &Sha).unwrap();
            assert_eq!(s.records()[0].header.label, want);
        }
        assert_eq!((LABEL_AI_GUESS, LABEL_RESEARCH), (1, 2));
    }

    #[test]
    fn document_and_joshua_labels_need_a_basis() {
        let c = ctx(1);
        for label in [3u8, 4] {
            let r = append(&State::new(), &[draft(1, 1, 1, label, b"x")], &c, &Sha);
            assert_eq!(r, Err(Refusal::BasisRequired { index: 0 }));
        }
        // A document label with a basis is fine, with any digest.
        let mut dr = draft(1, 1, 1, 3, b"x");
        dr.basis = Some([5u8; 32]);
        let s = append(&State::new(), &[dr.clone()], &c, &Sha).unwrap();
        let h = s.records()[0].header;
        assert_eq!(
            (h.label, h.flags, h.basis),
            (3, FLAG_BASIS, Some([5u8; 32]))
        );
        // The ceiling can lower the label below the demand.
        let low = Ctx { ceiling: 2, ..c };
        let s = append(&State::new(), &[draft(1, 1, 1, 4, b"x")], &low, &Sha).unwrap();
        assert_eq!(s.records()[0].header.label, 2);
    }

    #[test]
    fn joshua_needs_a_basis_already_sealed_in_the_ledger() {
        let (s, c) = one(1000);
        let known = s.records()[0].header.phash;
        let mut dr = draft(2, 8, 1, 4, b"approved");
        dr.basis = Some([1u8; 32]);
        assert_eq!(
            append(&s, &[dr.clone()], &c, &Sha),
            Err(Refusal::BasisNotInLedger { index: 0 })
        );
        dr.basis = Some(known);
        let s2 = append(&s, &[dr], &c, &Sha).unwrap();
        assert_eq!(s2.records()[2].header.label, 4);
        // A seal is not a basis, whatever its payload hash.
        let seal_hash = s.records()[1].header.phash;
        let mut on_seal = draft(2, 8, 1, 4, b"q");
        on_seal.basis = Some(seal_hash);
        assert_eq!(
            append(&s, &[on_seal], &c, &Sha),
            Err(Refusal::BasisNotInLedger { index: 0 })
        );
        // A record of the same, still open batch does not count.
        let first = draft(2, 8, 1, 1, b"zzz");
        let mut joshua = draft(2, 8, 2, 4, b"q");
        joshua.basis = Some(payload_hash(&Sha, b"zzz"));
        let r = append(&State::new(), &[first, joshua], &c, &Sha);
        assert_eq!(r, Err(Refusal::BasisNotInLedger { index: 1 }));
    }

    #[test]
    fn stale_stream_version_is_refused() {
        let (s, c) = one(1000);
        // stream 7 is at version 1
        assert_eq!(
            append(&s, &[draft(1, 7, 1, 1, b"x")], &c, &Sha),
            Err(Refusal::StaleVersion {
                index: 0,
                current: 1
            })
        );
        assert_eq!(
            append(&s, &[draft(1, 7, 3, 1, b"x")], &c, &Sha),
            Err(Refusal::StaleVersion {
                index: 0,
                current: 1
            })
        );
        assert!(append(&s, &[draft(1, 7, 2, 1, b"x")], &c, &Sha).is_ok());
        // an unseen stream starts at 0, so its first record is version 1
        assert_eq!(
            append(&s, &[draft(1, 99, 0, 1, b"x")], &c, &Sha),
            Err(Refusal::StaleVersion {
                index: 0,
                current: 0
            })
        );
        assert!(append(&s, &[draft(1, 99, 1, 1, b"x")], &c, &Sha).is_ok());
        // within one batch the version moves on after each draft
        let two = [draft(1, 5, 1, 1, b"a"), draft(1, 5, 2, 1, b"b")];
        let t = append(&State::new(), &two, &c, &Sha).unwrap();
        assert_eq!(t.records()[1].header.sver, 2);
        let dup = [draft(1, 5, 1, 1, b"a"), draft(1, 5, 1, 1, b"b")];
        assert_eq!(
            append(&State::new(), &dup, &c, &Sha),
            Err(Refusal::StaleVersion {
                index: 1,
                current: 1
            })
        );
    }

    #[test]
    fn a_full_stream_is_refused() {
        let mut s = State::new();
        s.set_stream_version(3, u32::MAX);
        let r = append(&s, &[draft(1, 3, u32::MAX, 1, b"x")], &ctx(1), &Sha);
        assert_eq!(r, Err(Refusal::StreamFull { index: 0 }));
        s.set_stream_version(3, u32::MAX - 1);
        assert!(append(&s, &[draft(1, 3, u32::MAX, 1, b"x")], &ctx(1), &Sha).is_ok());
    }

    #[test]
    fn time_is_clamped_never_backwards_and_flagged() {
        let (s, _) = one(1000);
        // later: kept, not flagged
        let later = append(&s, &[draft(1, 8, 1, 1, b"x")], &ctx(2000), &Sha).unwrap();
        assert_eq!(
            (later.records()[2].header.t, later.records()[2].header.flags),
            (2000, 0)
        );
        assert_eq!(
            (later.records()[3].header.t, later.records()[3].header.flags),
            (2000, 0)
        );
        // equal: kept, not flagged
        let same = append(&s, &[draft(1, 8, 1, 1, b"x")], &ctx(1000), &Sha).unwrap();
        assert_eq!(
            (same.records()[2].header.t, same.records()[2].header.flags),
            (1000, 0)
        );
        // earlier: clamped to the last t, b2 on every record of the batch and the seal
        let early = append(
            &s,
            &[draft(1, 8, 1, 1, b"x"), draft(1, 9, 1, 1, b"y")],
            &ctx(10),
            &Sha,
        )
        .unwrap();
        for i in 2..5 {
            assert_eq!(early.records()[i].header.t, 1000);
            assert_eq!(early.records()[i].header.flags, FLAG_CLAMPED);
        }
        // the first record of an empty ledger is never clamped, even if negative
        let neg = append(&State::new(), &[draft(1, 1, 1, 1, b"x")], &ctx(-5), &Sha).unwrap();
        assert_eq!(
            (neg.records()[0].header.t, neg.records()[0].header.flags),
            (-5, 0)
        );
    }

    #[test]
    fn flags_follow_the_draft() {
        let mut cred = draft(1, 1, 1, 1, b"x");
        cred.credential = true;
        let mut based = draft(1, 2, 1, 1, b"x");
        based.basis = Some([3u8; 32]);
        let mut both = draft(1, 3, 1, 1, b"x");
        both.credential = true;
        both.basis = Some([3u8; 32]);
        let plain = draft(1, 4, 1, 1, b"x");
        let (s, _) = one(1000);
        let s = append(&s, &[cred, based, both, plain], &ctx(10), &Sha).unwrap();
        let f: Vec<u8> = s.records()[2..6].iter().map(|r| r.header.flags).collect();
        // t was clamped (10 < 1000), so b2 is on everywhere
        assert_eq!(
            f,
            [
                FLAG_CREDENTIAL | 4,
                FLAG_BASIS | 4,
                FLAG_BASIS | FLAG_CREDENTIAL | 4,
                4
            ]
        );
        let s = append(&s, &[draft(1, 1, 2, 1, b"x")], &ctx(5000), &Sha).unwrap();
        assert_eq!(s.records()[7].header.flags, 0);
    }

    #[test]
    fn records_carry_the_draft_fields() {
        let c = ctx(77);
        let mut dr = draft(0x1234, 0x0102030405060708, 1, 2, b"payload");
        dr.sv = 0x0506;
        let s = append(&State::new(), &[dr], &c, &Sha).unwrap();
        let h = s.records()[0].header;
        assert_eq!(
            (h.epoch, h.kind, h.sv, h.stream, h.sver, h.label),
            (1, 0x1234, 0x0506, 0x0102030405060708, 1, 2)
        );
        assert_eq!(h.plen, 7);
        assert_eq!(h.phash, payload_hash(&Sha, b"payload"));
        assert_eq!(s.records()[0].payload, b"payload");
    }

    #[test]
    fn append_after_a_higher_epoch_keeps_that_epoch() {
        let (s, c) = one(1000);
        let mut rs = s.records().to_vec();
        for r in rs.iter_mut() {
            r.header.epoch = 2;
        }
        crate::testutil::rechain(&mut rs);
        let s2 = crate::state::replay(&rs, &Sha).unwrap();
        let s3 = append(&s2, &[draft(1, 7, 2, 1, b"x")], &c, &Sha).unwrap();
        assert!(s3.records()[2..].iter().all(|r| r.header.epoch == 2));
    }
}
