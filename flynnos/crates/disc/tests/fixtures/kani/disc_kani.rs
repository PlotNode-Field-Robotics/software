//! Kani proof harnesses for the DISC core (stage 3, slice S3).
//!
//! This file is not part of any Cargo package. `.github/workflows/proofs.yml`
//! copies it as `src/lib.rs` into a throwaway package that depends on the
//! `disc` crate by path, then runs `cargo kani` there. Under plain cargo the
//! file is an empty crate (everything is behind `cfg(kani)`), so nothing here
//! is shipped, tested or mutated by the product workspace. It sits under
//! `tests/fixtures/` because that is the one place the gate lets a `.rs` file
//! stay outside every package target (`unreached-source`, docs/gate.md).
//!
//! The hash is replaced by `Lin`, a toy digest that is provably sensitive to
//! any single changed byte. SHA-256 is out of reach for a model checker. What
//! the harnesses prove is therefore the structure of DISC (what is hashed,
//! what is compared, what is refused), not the strength of a real hash:
//! collision resistance stays an assumption (D-072).
//!
//! Every harness is bounded: fixed-size buffers, one or two batches, one
//! draft per batch, payloads of one or two bytes. The unwinding limits are
//! set on each harness and Kani's unwinding assertions stay on (they are on
//! by default; do not pass `--no-unwinding-checks`).
//!
//! Harnesses (names are what `proofs.yml` runs, one by one):
//! - `header_roundtrip`: every header that encodes decodes back to itself
//!   and uses exactly the bytes it was encoded to; one that does not encode
//!   fails `check`.
//! - `header_decode_is_canonical`: whatever `decode` accepts, `encode`
//!   reproduces byte for byte (non-canonical bytes are refused).
//! - `header_refuses_short`, `header_refuses_version`,
//!   `header_refuses_reserved_flags`, `header_refuses_label`,
//!   `header_refuses_epoch_zero`: the named defect gives the named refusal.
//! - `seal_roundtrip`, `seal_refuses_wrong_length`: the 45-byte payload.
//! - `chain_tamper_detected`: flipping any bits of any one byte of an
//!   exported ledger is refused by `decode_all` or `verify_chain`, or moves
//!   the chain head.
//! - `append_leaves_input_alone`: for any draft and context, `append` does
//!   not change the state it was given, whether it answers Ok or Err, and on
//!   Ok the old records are a prefix, `seq` has no gap, `t` is clamped as
//!   specified, b2 says so, and the label is the lowest of draft and ceiling.
//! - `replay_reproduces_append`: replaying the records of two appended
//!   batches gives back exactly the state `append` built, with the same head,
//!   also after a round trip through the exported bytes.

#[cfg(kani)]
mod proofs {
    use disc::{
        append, decode_all, encode_all, replay, verify_chain, Ctx, Digest, Draft, FormatError,
        Header, Seal, State, BASE_LEN, BASIS_LEN, FLAG_CLAMPED, SEAL_LEN,
    };

    /// A digest that changes whenever any one byte of the input changes:
    /// byte `i` is multiplied by an odd number (invertible mod 256) and added
    /// into lane `i % 32`. Not collision resistant. Only for these proofs.
    struct Lin;

    impl Digest for Lin {
        fn digest(&self, parts: &[&[u8]]) -> [u8; 32] {
            let mut out = [0u8; 32];
            let mut i: usize = 0;
            for part in parts {
                for &b in part.iter() {
                    let w = ((i as u8) << 1) | 1;
                    let lane = i % 32;
                    out[lane] = out[lane].wrapping_add(b.wrapping_mul(w));
                    i += 1;
                }
            }
            out
        }
    }

    fn ctx(t_src: i64) -> Ctx {
        Ctx {
            t_src,
            tsrc: 1,
            ceiling: 4,
            rules: [0u8; 32],
            steps: 1,
            signer: 0,
        }
    }

    fn draft(sver: u32, payload: &[u8]) -> Draft {
        Draft {
            kind: 1,
            sv: 1,
            stream: 7,
            sver,
            label: 1,
            credential: false,
            basis: None,
            payload: payload.to_vec(),
        }
    }

    fn any_header() -> Header {
        let has_basis: bool = kani::any();
        let basis: [u8; 32] = kani::any();
        Header {
            seq: kani::any(),
            epoch: kani::any(),
            t: kani::any(),
            kind: kani::any(),
            sv: kani::any(),
            stream: kani::any(),
            sver: kani::any(),
            label: kani::any(),
            flags: kani::any(),
            plen: kani::any(),
            phash: kani::any(),
            prev: kani::any(),
            basis: if has_basis { Some(basis) } else { None },
        }
    }

    #[kani::proof]
    #[kani::unwind(140)]
    fn header_roundtrip() {
        let h = any_header();
        match h.encode() {
            Ok(bytes) => {
                let want = if h.basis.is_some() {
                    BASE_LEN + BASIS_LEN
                } else {
                    BASE_LEN
                };
                assert!(bytes.len() == want);
                let (g, used) = Header::decode(&bytes).expect("canonical bytes decode");
                assert!(g == h);
                assert!(used == bytes.len());
            }
            Err(_) => {
                assert!(h.check().is_err());
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(140)]
    fn header_decode_is_canonical() {
        let buf: [u8; 137] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= 137);
        if let Ok((h, used)) = Header::decode(&buf[..n]) {
            assert!(used <= n);
            let again = h.encode().expect("an accepted header re-encodes");
            assert!(again.len() == used);
            assert!(again[..] == buf[..used]);
        }
    }

    #[kani::proof]
    #[kani::unwind(140)]
    fn header_refuses_short() {
        let buf: [u8; 137] = kani::any();
        let n: usize = kani::any();
        kani::assume(n < BASE_LEN);
        assert!(Header::decode(&buf[..n]) == Err(FormatError::Short));
        // A basis flag with only the base bytes present is also short.
        let mut b = buf;
        b[0] = 1;
        b[36] |= 1;
        let m: usize = kani::any();
        kani::assume(m >= BASE_LEN && m < BASE_LEN + BASIS_LEN);
        assert!(Header::decode(&b[..m]) == Err(FormatError::Short));
    }

    #[kani::proof]
    #[kani::unwind(140)]
    fn header_refuses_version() {
        let buf: [u8; 137] = kani::any();
        kani::assume(buf[0] != 1);
        assert!(Header::decode(&buf) == Err(FormatError::Version));
    }

    #[kani::proof]
    #[kani::unwind(140)]
    fn header_refuses_reserved_flags() {
        let buf: [u8; 137] = kani::any();
        kani::assume(buf[0] == 1);
        kani::assume(buf[36] & 0xF8 != 0);
        assert!(Header::decode(&buf) == Err(FormatError::ReservedFlags));
    }

    #[kani::proof]
    #[kani::unwind(140)]
    fn header_refuses_label() {
        let buf: [u8; 137] = kani::any();
        kani::assume(buf[0] == 1);
        kani::assume(buf[36] & 0xF8 == 0);
        kani::assume(buf[35] > 4);
        assert!(Header::decode(&buf) == Err(FormatError::Label));
    }

    #[kani::proof]
    #[kani::unwind(140)]
    fn header_refuses_epoch_zero() {
        let buf: [u8; 137] = kani::any();
        kani::assume(buf[0] == 1);
        kani::assume(buf[36] & 0xF8 == 0);
        kani::assume(buf[35] <= 4);
        kani::assume(buf[9] == 0 && buf[10] == 0);
        // A document or joshua label needs a basis (refused first); skip it.
        kani::assume(buf[35] < 3 || buf[36] & 1 == 1);
        assert!(Header::decode(&buf) == Err(FormatError::Epoch));
    }

    #[kani::proof]
    fn seal_roundtrip() {
        let s = Seal {
            first: kani::any(),
            count: kani::any(),
            rules: kani::any(),
            steps: kani::any(),
            tsrc: kani::any(),
            signer: kani::any(),
        };
        let bytes = s.encode();
        if s.tsrc <= 4 {
            assert!(Seal::decode(&bytes) == Ok(s));
        } else {
            assert!(Seal::decode(&bytes) == Err(FormatError::SealPayload));
        }
    }

    #[kani::proof]
    #[kani::unwind(60)]
    fn seal_refuses_wrong_length() {
        let buf: [u8; 48] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= 48 && n != SEAL_LEN);
        assert!(Seal::decode(&buf[..n]) == Err(FormatError::SealPayload));
    }

    #[kani::proof]
    #[kani::unwind(150)]
    fn chain_tamper_detected() {
        let s = append(&State::new(), &[draft(1, b"hi")], &ctx(1000), &Lin).expect("append");
        let head = s.head();
        let mut bytes = encode_all(s.records()).expect("encode");
        let i: usize = kani::any();
        kani::assume(i < bytes.len());
        let m: u8 = kani::any();
        kani::assume(m != 0);
        bytes[i] ^= m;
        let detected = match decode_all(&bytes) {
            Err(_) => true,
            Ok(rs) => match verify_chain(&rs, &Lin) {
                Err(_) => true,
                Ok(h) => h != head,
            },
        };
        assert!(detected);
    }

    #[kani::proof]
    #[kani::unwind(150)]
    fn append_leaves_input_alone() {
        let base = append(&State::new(), &[draft(1, b"hi")], &ctx(1000), &Lin).expect("append");
        let before = base.clone();
        let basis_present: bool = kani::any();
        let basis: [u8; 32] = kani::any();
        let d = Draft {
            kind: kani::any(),
            sv: kani::any(),
            stream: kani::any(),
            sver: kani::any(),
            label: kani::any(),
            credential: kani::any(),
            basis: if basis_present { Some(basis) } else { None },
            payload: [kani::any::<u8>()].to_vec(),
        };
        let c = Ctx {
            t_src: kani::any(),
            tsrc: kani::any(),
            ceiling: kani::any(),
            rules: kani::any(),
            steps: kani::any(),
            signer: kani::any(),
        };
        if let Ok(new) = append(&base, core::slice::from_ref(&d), &c, &Lin) {
            let (old, now) = (before.records(), new.records());
            assert!(now.len() == old.len() + 2);
            assert!(now[..old.len()] == old[..]);
            for (k, r) in now.iter().enumerate() {
                assert!(r.header.seq == k as u64);
            }
            // The draft is record 2, its seal record 3; the previous time is 1000.
            let clamped = c.t_src < 1000;
            let t = if clamped { 1000 } else { c.t_src };
            assert!(now[2].header.t == t && now[3].header.t == t);
            assert!((now[2].header.flags & FLAG_CLAMPED != 0) == clamped);
            assert!(now[2].header.label == d.label.min(c.ceiling));
            assert!(now[2].header.label <= c.ceiling);
            assert!(now[2].header.prev == now[1].header.chain_hash(&Lin).expect("hash"));
        }
        // Ok or Err, the state that was passed in is exactly as it was.
        assert!(base == before);
    }

    #[kani::proof]
    #[kani::unwind(150)]
    fn replay_reproduces_append() {
        let c1 = ctx(kani::any());
        let c2 = ctx(kani::any());
        let s1 = append(&State::new(), &[draft(1, &[kani::any::<u8>()])], &c1, &Lin).expect("1");
        let s2 = append(&s1, &[draft(2, &[kani::any::<u8>()])], &c2, &Lin).expect("2");
        assert!(replay(s2.records(), &Lin) == Ok(s2.clone()));
        assert!(verify_chain(s2.records(), &Lin) == Ok(s2.head()));
        let bytes = encode_all(s2.records()).expect("encode");
        let back = decode_all(&bytes).expect("decode");
        assert!(back[..] == s2.records()[..]);
        assert!(replay(&back, &Lin) == Ok(s2));
    }
}
