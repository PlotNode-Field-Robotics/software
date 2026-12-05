//! The injected hash function (D-072). DISC assumes only collision resistance.

/// Domain tag of the payload hash.
pub const TAG_PAYLOAD: &[u8] = b"grid/payload/1";
/// Domain tag of the chain hash.
pub const TAG_CHAIN: &[u8] = b"grid/disc/1";

/// A 32-byte hash function, handed in from outside. `digest` hashes the
/// concatenation of `parts`, so callers never need to allocate to join them.
pub trait Digest {
    fn digest(&self, parts: &[&[u8]]) -> [u8; 32];
}

/// `H("grid/payload/1" || payload)`: what the chain commits to.
pub fn payload_hash<D: Digest>(d: &D, payload: &[u8]) -> [u8; 32] {
    d.digest(&[TAG_PAYLOAD, payload])
}

/// `H("grid/disc/1" || canonical header bytes)`.
pub fn chain_hash<D: Digest>(d: &D, canonical_header: &[u8]) -> [u8; 32] {
    d.digest(&[TAG_CHAIN, canonical_header])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex, unhex, Sha};

    #[test]
    fn tags_are_the_envelope_tags() {
        assert_eq!(TAG_PAYLOAD, b"grid/payload/1");
        assert_eq!(TAG_CHAIN, b"grid/disc/1");
    }

    #[test]
    fn payload_hash_known_answer() {
        // python3 hashlib: sha256(b"grid/payload/1" + b"hello")
        assert_eq!(
            hex(&payload_hash(&Sha, b"hello")),
            "7399169b7ac3dce8f879cf00ba60b8ede40c27f8d4c7738d72f9595154a42b52"
        );
        assert_ne!(payload_hash(&Sha, b"hello"), payload_hash(&Sha, b"hellp"));
    }

    #[test]
    fn chain_hash_known_answer() {
        // python3 hashlib: sha256(b"grid/disc/1" + golden header A)
        let a = unhex(
            "010000000000000000000100000000000003e8000100010000000000000007000000000100000000057399169b7ac3dce8f879cf00ba60b8ede40c27f8d4c7738d72f9595154a42b520000000000000000000000000000000000000000000000000000000000000000",
        );
        assert_eq!(
            hex(&chain_hash(&Sha, &a)),
            "732b947e643995a20c99ca77525eab0d038264bd8cf6d47c93d03acd86aa0d1f"
        );
    }

    #[test]
    fn the_tags_separate_the_two_hashes() {
        // The same bytes hash differently under the two domains.
        assert_ne!(payload_hash(&Sha, b"x"), chain_hash(&Sha, b"x"));
    }
}
