extern crate std;

use super::*;

/// Decode 64 hex characters (test helper).
fn unhex(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64, "digest hex must be 64 characters");
    let raw = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let hi = (raw[2 * i] as char).to_digit(16).unwrap();
        let lo = (raw[2 * i + 1] as char).to_digit(16).unwrap();
        *o = (hi * 16 + lo) as u8;
    }
    out
}

/// Test vectors shared with `lora::sha256` (RT-16.b): the SHA-256 of `n`
/// bytes of b'a', for every length around the 55/56/63/64/65 padding
/// boundaries and the second-block boundaries. The first five rows are
/// copied from LORA's `sha256_padding_boundaries`; the rest were produced
/// with an independent implementation. The two crates share these rows by
/// value, never by code.
const SHARED_A_VECTORS: [(usize, &str); 17] = [
    (
        0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        1,
        "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
    ),
    (
        54,
        "a3f01b6939256127582ac8ae9fb47a382a244680806a3f613a118851c1ca1d47",
    ),
    (
        55,
        "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
    ),
    (
        56,
        "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
    ),
    (
        57,
        "f13b2d724659eb3bf47f2dd6af1accc87b81f09f59f2b75e5c0bed6589dfe8c6",
    ),
    (
        63,
        "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
    ),
    (
        64,
        "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
    ),
    (
        65,
        "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
    ),
    (
        119,
        "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb",
    ),
    (
        120,
        "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c",
    ),
    (
        121,
        "e9615320128cc7a3d6078e9af05603188e5ccbf0d07d8b735d3df5e8e0c1281f",
    ),
    (
        127,
        "c57e9278af78fa3cab38667bef4ce29d783787a2f731d4e12200270f0c32320a",
    ),
    (
        128,
        "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e",
    ),
    (
        129,
        "c12cb024a2e5551cca0e08fce8f1c5e314555cc3fef6329ee994a3db752166ae",
    ),
    (
        191,
        "311834ddbafe20677dddbf9f4beb2b5b0b9e6ee97dddb70fce4e8f62c1b7518d",
    ),
    (
        192,
        "7cee24628d290c16183532716cc5a8a889bc951b4b0a1507c32b8e29cee01052",
    ),
];

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const TWO_BLOCK_MSG: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const TWO_BLOCK: &str = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
const LONG_MSG: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
const LONG: &str = "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1";
const A_1000: &str = "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3";
const A_MILLION: &str = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";

#[test]
fn fips_abc() {
    assert_eq!(sha256(b"abc"), unhex(ABC));
}

#[test]
fn fips_two_block_message() {
    assert_eq!(sha256(TWO_BLOCK_MSG), unhex(TWO_BLOCK));
}

#[test]
fn fips_896_bit_message() {
    assert_eq!(sha256(LONG_MSG), unhex(LONG));
}

#[test]
fn fips_one_million_a_in_pieces() {
    let piece = [b'a'; 1000];
    let mut h = Sha256::new();
    for _ in 0..1000 {
        h.update(&piece);
    }
    assert_eq!(h.finalize(), unhex(A_MILLION));
}

#[test]
fn thousand_a() {
    assert_eq!(sha256(&[b'a'; 1000]), unhex(A_1000));
}

#[test]
fn shared_vectors_every_padding_boundary() {
    let data = [b'a'; 192];
    for (n, want) in SHARED_A_VECTORS {
        assert_eq!(sha256(&data[..n]), unhex(want), "length {n}");
    }
}

#[test]
fn streaming_matches_one_shot_for_every_split_point() {
    let data = [b'a'; 129];
    for n in [0usize, 1, 55, 56, 63, 64, 65, 129] {
        let want = sha256(&data[..n]);
        for cut in 0..=n {
            let mut h = Sha256::new();
            h.update(&data[..cut]);
            h.update(&data[cut..n]);
            assert_eq!(h.finalize(), want, "length {n} cut {cut}");
        }
    }
}

#[test]
fn streaming_in_small_pieces_matches_one_shot() {
    let data = [b'a'; 192];
    for step in [1usize, 3, 7, 63, 64, 65] {
        let mut h = Sha256::new();
        for piece in data.chunks(step) {
            h.update(piece);
        }
        assert_eq!(h.finalize(), unhex(SHARED_A_VECTORS[16].1), "step {step}");
    }
}

#[test]
fn empty_updates_change_nothing() {
    let mut h = Sha256::new();
    h.update(b"");
    h.update(b"abc");
    h.update(b"");
    assert_eq!(h.finalize(), unhex(ABC));
}

#[test]
fn bytes_are_all_used_not_just_the_first_block() {
    let mut a = [0u8; 100];
    let b = a;
    a[99] = 1;
    assert_ne!(sha256(&a), sha256(&b));
    a[99] = 0;
    a[0] = 1;
    assert_ne!(sha256(&a), sha256(&b));
}

#[test]
fn digest_trait_matches_the_function() {
    let d = Sha256Digest;
    assert_eq!(d.digest(b"abc"), sha256(b"abc"));
    assert_eq!(d.digest(b""), unhex(SHARED_A_VECTORS[0].1));
}

#[test]
fn default_hasher_is_a_fresh_hasher() {
    let mut h = Sha256::default();
    h.update(b"abc");
    assert_eq!(h.finalize(), unhex(ABC));
}
