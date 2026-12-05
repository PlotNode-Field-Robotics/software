//! The 105-byte header and the record (header plus payload).
//!
//! Canonical form: version 1, flags only b0..b2, label 0..=4, a basis exactly
//! when flag b0 is set, a basis for labels `document` and `joshua`, epoch at
//! least 1. Anything else is refused on encode and on decode.

use crate::digest::{chain_hash, Digest};
use alloc::vec::Vec;

/// Format version 1 (SHA-256).
pub const VERSION: u8 = 1;
/// Header length without a basis.
pub const BASE_LEN: usize = 105;
/// Length of the optional basis.
pub const BASIS_LEN: usize = 32;
/// Flag b0: a basis follows the header.
pub const FLAG_BASIS: u8 = 1;
/// Flag b1: credential payload.
pub const FLAG_CREDENTIAL: u8 = 2;
/// Flag b2: the time was clamped.
pub const FLAG_CLAMPED: u8 = 4;
/// The flags this version defines; every other bit is reserved.
const FLAG_MASK: u8 = FLAG_BASIS | FLAG_CREDENTIAL | FLAG_CLAMPED;

/// Provenance labels, lowest first (D-068, D-090).
pub const LABEL_OUTSIDE: u8 = 0;
pub const LABEL_AI_GUESS: u8 = 1;
pub const LABEL_RESEARCH: u8 = 2;
pub const LABEL_DOCUMENT: u8 = 3;
pub const LABEL_JOSHUA: u8 = 4;

/// Why bytes or a header are not canonical.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// Fewer bytes than the header or its payload needs.
    Short,
    /// The version byte is not 1.
    Version,
    /// A flag outside b0..b2 is set.
    ReservedFlags,
    /// The label is above `joshua`.
    Label,
    /// Flag b0 and the presence of a basis disagree.
    BasisFlag,
    /// Label `document` or `joshua` without a basis.
    BasisRequired,
    /// Epoch 0.
    Epoch,
    /// `plen` is not the payload's length.
    PayloadLen,
    /// A seal payload is not canonical.
    SealPayload,
}

/// One ledger header. The version byte is implied (always 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub seq: u64,
    pub epoch: u16,
    pub t: i64,
    pub kind: u16,
    pub sv: u16,
    pub stream: u64,
    pub sver: u32,
    pub label: u8,
    pub flags: u8,
    pub plen: u32,
    pub phash: [u8; 32],
    pub prev: [u8; 32],
    pub basis: Option<[u8; 32]>,
}

impl Header {
    /// Refuse a header that is not canonical.
    pub fn check(&self) -> Result<(), FormatError> {
        if self.flags & !FLAG_MASK != 0 {
            return Err(FormatError::ReservedFlags);
        }
        if self.label > LABEL_JOSHUA {
            return Err(FormatError::Label);
        }
        if (self.flags & FLAG_BASIS != 0) != self.basis.is_some() {
            return Err(FormatError::BasisFlag);
        }
        if self.label >= LABEL_DOCUMENT && self.basis.is_none() {
            return Err(FormatError::BasisRequired);
        }
        if self.epoch == 0 {
            return Err(FormatError::Epoch);
        }
        Ok(())
    }

    /// The canonical bytes: 105, or 137 with a basis.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        self.check()?;
        let mut o = Vec::with_capacity(BASE_LEN + BASIS_LEN);
        o.push(VERSION);
        o.extend_from_slice(&self.seq.to_be_bytes());
        o.extend_from_slice(&self.epoch.to_be_bytes());
        o.extend_from_slice(&self.t.to_be_bytes());
        o.extend_from_slice(&self.kind.to_be_bytes());
        o.extend_from_slice(&self.sv.to_be_bytes());
        o.extend_from_slice(&self.stream.to_be_bytes());
        o.extend_from_slice(&self.sver.to_be_bytes());
        o.push(self.label);
        o.push(self.flags);
        o.extend_from_slice(&self.plen.to_be_bytes());
        o.extend_from_slice(&self.phash);
        o.extend_from_slice(&self.prev);
        if let Some(b) = &self.basis {
            o.extend_from_slice(b);
        }
        Ok(o)
    }

    /// Read one header from the front of `b`; returns it and the bytes used.
    pub fn decode(b: &[u8]) -> Result<(Header, usize), FormatError> {
        if b.len() < BASE_LEN {
            return Err(FormatError::Short);
        }
        if b[0] != VERSION {
            return Err(FormatError::Version);
        }
        let flags = b[36];
        let used = if flags & FLAG_BASIS != 0 {
            BASE_LEN + BASIS_LEN
        } else {
            BASE_LEN
        };
        if b.len() < used {
            return Err(FormatError::Short);
        }
        let h = Header {
            seq: u64::from_be_bytes(arr(&b[1..9])),
            epoch: u16::from_be_bytes(arr(&b[9..11])),
            t: i64::from_be_bytes(arr(&b[11..19])),
            kind: u16::from_be_bytes(arr(&b[19..21])),
            sv: u16::from_be_bytes(arr(&b[21..23])),
            stream: u64::from_be_bytes(arr(&b[23..31])),
            sver: u32::from_be_bytes(arr(&b[31..35])),
            label: b[35],
            flags,
            plen: u32::from_be_bytes(arr(&b[37..41])),
            phash: arr(&b[41..73]),
            prev: arr(&b[73..105]),
            basis: if used > BASE_LEN {
                Some(arr(&b[105..137]))
            } else {
                None
            },
        };
        h.check()?;
        Ok((h, used))
    }

    /// `H("grid/disc/1" || canonical bytes)`.
    pub fn chain_hash<D: Digest>(&self, d: &D) -> Result<[u8; 32], FormatError> {
        Ok(chain_hash(d, &self.encode()?))
    }
}

/// Copy a slice of exactly `N` bytes into an array (callers slice exactly).
fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(b);
    a
}

/// A header and its payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub header: Header,
    pub payload: Vec<u8>,
}

impl Record {
    /// Header bytes followed by the payload. Refuses a non-canonical header
    /// and a `plen` that is not the payload's length.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if usize::try_from(self.header.plen) != Ok(self.payload.len()) {
            return Err(FormatError::PayloadLen);
        }
        let mut o = self.header.encode()?;
        o.extend_from_slice(&self.payload);
        Ok(o)
    }

    /// Read one record from the front of `b`; returns it and the bytes used.
    pub fn decode(b: &[u8]) -> Result<(Record, usize), FormatError> {
        let (header, n) = Header::decode(b)?;
        let plen = usize::try_from(header.plen).map_err(|_| FormatError::Short)?;
        let end = n.checked_add(plen).ok_or(FormatError::Short)?;
        if b.len() < end {
            return Err(FormatError::Short);
        }
        Ok((
            Record {
                header,
                payload: b[n..end].to_vec(),
            },
            end,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex, unhex, unhex32, Sha};

    const A_HEX: &str = "010000000000000000000100000000000003e8000100010000000000000007000000000100000000057399169b7ac3dce8f879cf00ba60b8ede40c27f8d4c7738d72f9595154a42b520000000000000000000000000000000000000000000000000000000000000000";
    const B_HEX: &str = "0100000000000000030001fffffffffffffffb0102030401020304050607080a0b0c0d04070000000027f0e75d4f0dd39d20ca458aaad8cc01e525e614c675cd45a1ca600f88572c94aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    /// Golden header A (python3 struct.pack, see digest.rs known answers).
    fn a() -> Header {
        Header {
            seq: 0,
            epoch: 1,
            t: 1000,
            kind: 1,
            sv: 1,
            stream: 7,
            sver: 0,
            label: 1,
            flags: 0,
            plen: 5,
            phash: unhex32("7399169b7ac3dce8f879cf00ba60b8ede40c27f8d4c7738d72f9595154a42b52"),
            prev: [0u8; 32],
            basis: None,
        }
    }

    /// Golden header B: every field distinct, a basis, flags b0|b1|b2, label 4.
    fn b() -> Header {
        Header {
            seq: 3,
            epoch: 1,
            t: -5,
            kind: 0x0102,
            sv: 0x0304,
            stream: 0x0102030405060708,
            sver: 0x0a0b0c0d,
            label: 4,
            flags: 7,
            plen: 0,
            phash: unhex32("27f0e75d4f0dd39d20ca458aaad8cc01e525e614c675cd45a1ca600f88572c94"),
            prev: [0xaa; 32],
            basis: Some(unhex32(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            )),
        }
    }

    #[test]
    fn constants() {
        assert_eq!(VERSION, 1);
        assert_eq!(BASE_LEN, 105);
        assert_eq!(BASIS_LEN, 32);
        assert_eq!((FLAG_BASIS, FLAG_CREDENTIAL, FLAG_CLAMPED), (1, 2, 4));
        assert_eq!(
            (
                LABEL_OUTSIDE,
                LABEL_AI_GUESS,
                LABEL_RESEARCH,
                LABEL_DOCUMENT,
                LABEL_JOSHUA
            ),
            (0, 1, 2, 3, 4)
        );
    }

    #[test]
    fn encode_golden_105_and_137_bytes() {
        let ea = a().encode().unwrap();
        assert_eq!(ea.len(), 105);
        assert_eq!(hex(&ea), A_HEX);
        let eb = b().encode().unwrap();
        assert_eq!(eb.len(), 137);
        assert_eq!(hex(&eb), B_HEX);
        assert_eq!(A_HEX.len(), 210);
        assert_eq!(B_HEX.len(), 274);
    }

    #[test]
    fn chain_hash_known_answers() {
        assert_eq!(
            hex(&a().chain_hash(&Sha).unwrap()),
            "732b947e643995a20c99ca77525eab0d038264bd8cf6d47c93d03acd86aa0d1f"
        );
        assert_eq!(
            hex(&b().chain_hash(&Sha).unwrap()),
            "70d1e20b17d33bcf897f0da3b615078d673e506c51cf6bbd13e0a40cecdb0278"
        );
        let bad = Header { epoch: 0, ..a() };
        assert_eq!(bad.chain_hash(&Sha), Err(FormatError::Epoch));
    }

    #[test]
    fn decode_golden_and_report_length() {
        assert_eq!(Header::decode(&unhex(A_HEX)), Ok((a(), 105)));
        assert_eq!(Header::decode(&unhex(B_HEX)), Ok((b(), 137)));
        // Extra bytes after the header are not consumed.
        let mut more = unhex(A_HEX);
        more.extend_from_slice(&[1, 2, 3]);
        assert_eq!(Header::decode(&more), Ok((a(), 105)));
    }

    /// Every field change changes the bytes, the chain hash, and decodes back.
    #[test]
    fn every_field_is_in_the_bytes_and_the_hash() {
        for base in [a(), b()] {
            let mut v = alloc::vec![
                Header {
                    seq: base.seq + 1,
                    ..base
                },
                Header {
                    epoch: base.epoch + 1,
                    ..base
                },
                Header {
                    t: base.t + 1,
                    ..base
                },
                Header {
                    kind: base.kind + 1,
                    ..base
                },
                Header {
                    sv: base.sv + 1,
                    ..base
                },
                Header {
                    stream: base.stream + 1,
                    ..base
                },
                Header {
                    sver: base.sver + 1,
                    ..base
                },
                Header {
                    label: base.label - 1,
                    ..base
                },
                Header {
                    flags: base.flags ^ FLAG_CREDENTIAL,
                    ..base
                },
                Header {
                    plen: base.plen + 1,
                    ..base
                },
                Header {
                    phash: flip(base.phash),
                    ..base
                },
                Header {
                    prev: flip(base.prev),
                    ..base
                },
            ];
            if let Some(bs) = base.basis {
                v.push(Header {
                    basis: Some(flip(bs)),
                    ..base
                });
            }
            let ok = base.encode().unwrap();
            let okh = base.chain_hash(&Sha).unwrap();
            for h in v {
                let e = h.encode().unwrap();
                assert_ne!(e, ok);
                assert_ne!(h.chain_hash(&Sha).unwrap(), okh);
                assert_eq!(Header::decode(&e), Ok((h, e.len())));
            }
        }
    }

    fn flip(mut x: [u8; 32]) -> [u8; 32] {
        x[7] ^= 1;
        x
    }

    /// Flipping any bit of canonical bytes either fails to decode or decodes to
    /// a different header whose canonical bytes are exactly the flipped bytes.
    #[test]
    fn non_canonical_bytes_never_decode_to_themselves_silently() {
        for hex_in in [A_HEX, B_HEX] {
            let good = unhex(hex_in);
            let orig = Header::decode(&good).unwrap().0;
            for pos in 0..good.len() {
                for bit in 0..8 {
                    let mut bad = good.clone();
                    bad[pos] ^= 1 << bit;
                    if let Ok((h, n)) = Header::decode(&bad) {
                        assert_eq!(h.encode().unwrap(), bad[..n]);
                        assert_ne!(h, orig);
                    }
                }
            }
        }
    }

    #[test]
    fn decode_refuses_short_input() {
        let ea = unhex(A_HEX);
        assert_eq!(Header::decode(&[]), Err(FormatError::Short));
        assert_eq!(Header::decode(&ea[..104]), Err(FormatError::Short));
        assert!(Header::decode(&ea[..105]).is_ok());
        let eb = unhex(B_HEX);
        assert_eq!(Header::decode(&eb[..105]), Err(FormatError::Short));
        assert_eq!(Header::decode(&eb[..136]), Err(FormatError::Short));
        assert!(Header::decode(&eb[..137]).is_ok());
    }

    #[test]
    fn decode_refuses_other_versions() {
        let mut e = unhex(A_HEX);
        for v in [0u8, 2, 0xff] {
            e[0] = v;
            assert_eq!(Header::decode(&e), Err(FormatError::Version));
        }
    }

    #[test]
    fn decode_refuses_reserved_flags_labels_epoch_and_missing_basis() {
        let mut e = unhex(A_HEX);
        for f in [8u8, 16, 32, 64, 128, 0xf8] {
            e[36] = f;
            assert_eq!(Header::decode(&e), Err(FormatError::ReservedFlags));
        }
        let mut e = unhex(A_HEX);
        e[36] = 0;
        e[35] = 5;
        assert_eq!(Header::decode(&e), Err(FormatError::Label));
        e[35] = 3; // `document` without a basis
        assert_eq!(Header::decode(&e), Err(FormatError::BasisRequired));
        e[35] = 4; // `joshua` without a basis
        assert_eq!(Header::decode(&e), Err(FormatError::BasisRequired));
        e[35] = 2;
        assert!(Header::decode(&e).is_ok());
        e[9] = 0;
        e[10] = 0;
        assert_eq!(Header::decode(&e), Err(FormatError::Epoch));
    }

    #[test]
    fn check_and_encode_refuse_each_non_canonical_header() {
        assert_eq!(a().check(), Ok(()));
        assert_eq!(b().check(), Ok(()));
        let cases = [
            (Header { flags: 8, ..a() }, FormatError::ReservedFlags),
            (Header { flags: 0x80, ..a() }, FormatError::ReservedFlags),
            (Header { label: 5, ..a() }, FormatError::Label),
            (
                Header {
                    flags: FLAG_BASIS,
                    ..a()
                },
                FormatError::BasisFlag,
            ),
            (
                Header {
                    basis: Some([1u8; 32]),
                    ..a()
                },
                FormatError::BasisFlag,
            ),
            (Header { label: 3, ..a() }, FormatError::BasisRequired),
            (Header { label: 4, ..a() }, FormatError::BasisRequired),
            (Header { epoch: 0, ..a() }, FormatError::Epoch),
        ];
        for (h, e) in cases {
            assert_eq!(h.check(), Err(e));
            assert_eq!(h.encode(), Err(e));
        }
        // Labels 0..=2 need no basis; 3 and 4 with one are fine.
        for l in 0..=2 {
            assert_eq!(Header { label: l, ..a() }.check(), Ok(()));
        }
        for l in [3, 4] {
            let h = Header {
                label: l,
                flags: FLAG_BASIS,
                basis: Some([1u8; 32]),
                ..a()
            };
            assert_eq!(h.check(), Ok(()));
        }
        // A basis without any label demand is fine too.
        let h = Header {
            flags: FLAG_BASIS,
            basis: Some([1u8; 32]),
            ..a()
        };
        assert_eq!(h.check(), Ok(()));
    }

    fn rec() -> Record {
        Record {
            header: a(),
            payload: b"hello".to_vec(),
        }
    }

    #[test]
    fn record_encode_and_decode_round_trip() {
        let e = rec().encode().unwrap();
        assert_eq!(e.len(), 110);
        assert_eq!(e[..105], unhex(A_HEX)[..]);
        assert_eq!(e[105..], *b"hello");
        assert_eq!(Record::decode(&e), Ok((rec(), 110)));
        // trailing bytes are left alone
        let mut more = e.clone();
        more.push(9);
        assert_eq!(Record::decode(&more), Ok((rec(), 110)));
        // an empty payload and a basis
        let r = Record {
            header: b(),
            payload: Vec::new(),
        };
        let e = r.encode().unwrap();
        assert_eq!(e.len(), 137);
        assert_eq!(Record::decode(&e), Ok((r, 137)));
    }

    #[test]
    fn record_refuses_wrong_payload_length_and_short_bytes() {
        let long = Record {
            payload: b"hello!".to_vec(),
            ..rec()
        };
        assert_eq!(long.encode(), Err(FormatError::PayloadLen));
        let short = Record {
            payload: b"hell".to_vec(),
            ..rec()
        };
        assert_eq!(short.encode(), Err(FormatError::PayloadLen));
        let bad = Record {
            header: Header { epoch: 0, ..a() },
            ..rec()
        };
        assert_eq!(bad.encode(), Err(FormatError::Epoch));
        let e = rec().encode().unwrap();
        assert_eq!(Record::decode(&e[..109]), Err(FormatError::Short));
        assert_eq!(Record::decode(&e[..105]), Err(FormatError::Short));
        assert_eq!(Record::decode(&e[..50]), Err(FormatError::Short));
        // a huge declared length is short, not a panic
        let huge = Header {
            plen: u32::MAX,
            ..a()
        }
        .encode()
        .unwrap();
        assert_eq!(Record::decode(&huge), Err(FormatError::Short));
    }

    /// Acceptance vector: the first three records of RAM (branch wip/s10-ram,
    /// ram/000000..000002, header fields from docs/ram.md section 3) give RAM's
    /// own chain hashes: each next `prev` and `ram/HEAD`. Reproduced with python3
    /// hashlib from the record files before it was written here.
    #[test]
    fn ram_seed_headers_give_rams_chain_hashes() {
        // (seq, kind, stream, sver, plen, phash, expected chain hash)
        let rows: [(u64, u16, u64, u32, u32, &str, &str); 3] = [
            (
                0,
                1,
                0x1cd467352025ba4e,
                1,
                270,
                "389254f4748ca74acb7bd7b175f801a6a64e99a3af8cf0daeb5b160936713ed1",
                "1af7fae6c111263d323ba3e5b10f904c4cd3526e7061aa22cc7344a0e4304b5d",
            ),
            (
                1,
                2,
                0x0c78a157e935b590,
                1,
                234,
                "93966327e214de99cac8d9248ab8270a84b09215893c49e9dd44960f8cff98f1",
                "1dee2d410cbc8627bbdd03acb63087fdb4b9a27658fd18a0624fa878ab186fec",
            ),
            (
                2,
                4,
                0x24ae2ddb4e215a1c,
                1,
                286,
                "42b52901b2f078ccaf6e72c765839efb5b4f732abbc865b5965f742bca2ec19d",
                "9a5364d3918b641a864873c7e50de0e68a3dc6b4bb6af81f8c91e2173b8a7e10",
            ),
        ];
        let mut prev = [0u8; 32];
        for (seq, kind, stream, sver, plen, phash, want) in rows {
            let h = Header {
                seq,
                epoch: 1,
                t: 0,
                kind,
                sv: 1,
                stream,
                sver,
                label: LABEL_AI_GUESS,
                flags: 0,
                plen,
                phash: unhex32(phash),
                prev,
                basis: None,
            };
            prev = h.chain_hash(&Sha).unwrap();
            assert_eq!(hex(&prev), want);
        }
    }
}
