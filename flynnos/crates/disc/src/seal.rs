//! The batch seal: kind 0, the last record of every all-or-nothing batch.
//!
//! Payload (45 bytes): `first u64 | count u16 | rules [32] | steps u8 |
//! tsrc u8 | signer u8`. The signature is stored beside the record, outside
//! the hash, so it is not part of DISC's bytes.
//!
//! TODO(Q1, owner question pending): an `ext u8` bitmask with the idempotency
//! key and the saga step label goes here, in the seal and not in the record
//! header. Do not implement it until the owner answers Q1.

use crate::header::FormatError;

/// Kind number of the seal.
pub const SEAL_KIND: u16 = 0;
/// Payload schema version of the seal.
pub const SEAL_SV: u16 = 1;
/// Length of the seal payload.
pub const SEAL_LEN: usize = 45;
/// Highest defined time source: 0 unknown, 1 RTC, 2 NTP, 3 GPS, 4 set by Joshua.
pub(crate) const TSRC_MAX: u8 = 4;

/// The seal payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seal {
    /// Sequence number of the batch's first record.
    pub first: u64,
    /// Number of records before the seal.
    pub count: u16,
    /// Fingerprint of the rule set (zeros before LASER exists).
    pub rules: [u8; 32],
    /// The caller's step count.
    pub steps: u8,
    /// Time source of the batch's `t`.
    pub tsrc: u8,
    /// Slot in the box's pinned key list.
    pub signer: u8,
}

impl Seal {
    pub fn encode(&self) -> [u8; SEAL_LEN] {
        let mut o = [0u8; SEAL_LEN];
        o[0..8].copy_from_slice(&self.first.to_be_bytes());
        o[8..10].copy_from_slice(&self.count.to_be_bytes());
        o[10..42].copy_from_slice(&self.rules);
        o[42] = self.steps;
        o[43] = self.tsrc;
        o[44] = self.signer;
        o
    }

    /// Exactly 45 bytes and a defined time source, else refused.
    pub fn decode(b: &[u8]) -> Result<Seal, FormatError> {
        if b.len() != SEAL_LEN || b[43] > TSRC_MAX {
            return Err(FormatError::SealPayload);
        }
        let mut first = [0u8; 8];
        first.copy_from_slice(&b[0..8]);
        let mut count = [0u8; 2];
        count.copy_from_slice(&b[8..10]);
        let mut rules = [0u8; 32];
        rules.copy_from_slice(&b[10..42]);
        Ok(Seal {
            first: u64::from_be_bytes(first),
            count: u16::from_be_bytes(count),
            rules,
            steps: b[42],
            tsrc: b[43],
            signer: b[44],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex, unhex};

    fn sample() -> Seal {
        Seal {
            first: 0x0102030405060708,
            count: 0x0a0b,
            rules: [0xcd; 32],
            steps: 3,
            tsrc: 4,
            signer: 9,
        }
    }

    #[test]
    fn constants() {
        assert_eq!(SEAL_KIND, 0);
        assert_eq!(SEAL_SV, 1);
        assert_eq!(SEAL_LEN, 45);
        assert_eq!(TSRC_MAX, 4);
    }

    #[test]
    fn encode_golden_and_field_positions() {
        let s = Seal {
            first: 0,
            count: 1,
            rules: [0u8; 32],
            steps: 1,
            tsrc: 1,
            signer: 0,
        };
        // 8 bytes first, 2 count, 32 rules, then steps, tsrc, signer.
        assert_eq!(
            hex(&s.encode()),
            "000000000000000000010000000000000000000000000000000000000000000000000000000000000000010100"
        );
        let e = sample().encode();
        assert_eq!(e[0..8], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(e[8..10], [0x0a, 0x0b]);
        assert_eq!(e[10..42], [0xcd; 32]);
        assert_eq!(e[42..45], [3, 4, 9]);
    }

    #[test]
    fn decode_round_trips() {
        assert_eq!(Seal::decode(&sample().encode()), Ok(sample()));
        let s = Seal {
            first: 0,
            count: 1,
            rules: [0u8; 32],
            steps: 1,
            tsrc: 1,
            signer: 0,
        };
        assert_eq!(Seal::decode(&unhex(&hex(&s.encode()))), Ok(s));
    }

    #[test]
    fn decode_refuses_bad_length_and_time_source() {
        let e = sample().encode();
        assert_eq!(Seal::decode(&e[..44]), Err(FormatError::SealPayload));
        let mut long = e.to_vec();
        long.push(0);
        assert_eq!(Seal::decode(&long), Err(FormatError::SealPayload));
        assert_eq!(Seal::decode(&[]), Err(FormatError::SealPayload));
        let mut bad = e;
        bad[43] = 5;
        assert_eq!(Seal::decode(&bad), Err(FormatError::SealPayload));
        bad[43] = 4;
        assert!(Seal::decode(&bad).is_ok());
        bad[43] = 0;
        assert!(Seal::decode(&bad).is_ok());
    }
}
