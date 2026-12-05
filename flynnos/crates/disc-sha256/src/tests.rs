extern crate std;

use super::*;
use std::vec::Vec;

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
fn digest_trait_hashes_the_concatenation_of_the_parts() {
    use disc::Digest as _;
    let d = Sha256Digest;
    assert_eq!(d.digest(&[b"abc"]), sha256(b"abc"));
    assert_eq!(d.digest(&[]), unhex(SHARED_A_VECTORS[0].1));
    assert_eq!(d.digest(&[b"a", b"", b"bc"]), unhex(ABC));
    assert_eq!(d.digest(&[TWO_BLOCK_MSG, b""]), unhex(TWO_BLOCK));
    let a = [b'a'; 64];
    assert_eq!(
        d.digest(&[&a[..30], &a[30..]]),
        unhex(SHARED_A_VECTORS[7].1)
    );
}

#[test]
fn default_hasher_is_a_fresh_hasher() {
    let mut h = Sha256::default();
    h.update(b"abc");
    assert_eq!(h.finalize(), unhex(ABC));
}

/// Pseudo-random vectors for the RT-16.b cross-check with `lora::sha256`:
/// input `i` has `(i*37) % 260` bytes, byte `j` is `(i*131 + j*31 + (j*j)%251) % 256`.
/// Digests were made with python hashlib; LORA's test can carry the same table.
const PSEUDO_RANDOM: [&str; 64] = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "2c6437da6422615c448cfa283ac679e5c650ac8e73e349504b31d187e3dbcdaa",
    "4e921526fe0292001ed9629ee9a86b79d2ab5446fdebacef62c4bc78d7721022",
    "85686b1d7bc89b88527060e0921292b4e1b3b4ff2fa144b88557d01d1744e335",
    "6bd40649b6f15bcc25f1547700201454ca43b2a1b6e3fb5428900f97f7d1882d",
    "9fa256461d060255e9d5b1ce4f061a6fede5ef53d9bf685bb2f7446429e7da88",
    "877d676c56ca5160c50fa220f92af4ea058c46ae03b6aefb33650bd8f749f5df",
    "7261e27b829dc3a98fa90638e27d3373f3459c77bf5a8689733eb07b8dcdebb3",
    "7e0746c3d124e3a0c6cc43a2c30a66cf056cc4fb286012d3d945fe2e195f1207",
    "6f5523e80c2908eadc8bea6b5efef524db7a1e804f4a10321655265248f0eaff",
    "8443d3abeb4d14c6b51aaad3c8fb2016d7547d8d8c171012e4456fb162d9eee8",
    "734141b0fe6ac707712c1d7515ebffb56b5a5f01ffae11c5f62a4bce0b1c383b",
    "1a592839a525389a4e8063ea76fe543868ef4a51c4f2ce3d609ca6bbb521192f",
    "a0c8339a390fe8aff7f27fc3cc167f3178086693210ce6947ad8ea1ca2c10a3a",
    "6a809a2109c1971a636be92f61fb261f44773b6457039f9931a60e56c1203175",
    "d8cda4d8c0d3ffb1abb20cc37fe45ba9495340ac0dc2cd98abfe1e26558d54dc",
    "77a4cfc06b3af74fd03ed62f57ca8c32e831d82c0fd4be0fcbe2b0c396aa9684",
    "f813236469d7037f530904c16ff2d29eef8b3c93a1e6ed2491a998e8afec999a",
    "7e550b67d72bad0852bd55be8a2394f7c34581afbcccfa7127627e5886989392",
    "bc00a9608dfae58bb118e1bc6eeae1b1aa4e156fc3a68f96d1e8e09ff6802166",
    "276e85cd3280795e2905f8c9897aeb019327ad7fc613fd0c70d26add192196ed",
    "739f0b454fb50e046f434d6c2e7eba5d219338d05341cd17244fea7f5f87a6dd",
    "0c70b21a2a99e9cdf3878af94162f0d07c76b662b786cc2934aba4cb557c1056",
    "26266f1dabba2ce5224fabddd05e2875030b87a0401ed0a259b2d050e3f14789",
    "065646e1d6f2efff4744f0c84d783c9d00df60a30246b265d4ff5019d2627834",
    "3887e60b4aee9a59c8bf2d2ac07e2b250d61f11425625f945773106c79cdae6b",
    "8b8ce7f97ad72ddab9519b4ef1998717427a4826105fac8b54874d23e55878a0",
    "8563c2cd2b4a9eacef561f082acd6e9087e4573e2ef1f30971a02d7eca1b6093",
    "87ef0fcfa7f837ee550d69f5f0a309895363433862fb8ed0f7fa682bc68ad58d",
    "10f484389b2c08199966cb27fbe2ff932170fbe38bd4749a16d137c19f7028a8",
    "73baa768039312a972fb54c500446f7273eb33b2277cb1c13fa89f03f7ebe074",
    "04ccd4b9eff0fcbc789bb84604508b74739cb1db8e7fe9a21ede71b3c866d4c7",
    "5cc4bfe9a39dc89b6ac4b6d474ba707bc0dc0af86ffcc355cfbce56c0a19dfc1",
    "8501dccf5e74b53264b991095feb8d607de8086cf40240ec2521bacc8d4b7c4b",
    "04bce04e0abf8b1a071fe5bee4c017322abd9b822ddde0df17b575116dfc0547",
    "001cc190b8c530ab2e63b8dc3da3861b83fa8780eea6f96e0ac97c1981370e91",
    "e4c3c49a062c743acd52f443e33575f749d623adcd114a38128c94a46230e31f",
    "aa431986c873daf5cac80ffa32da9634a38602dcbb3d85bf3b4b12e046b28d6f",
    "b986f08429ea63c8e04813e89c1fd297151bd03bd204625e8cfad8a17e549902",
    "3f187732ad15928c65711bc5c52ab075eef6f2b17cffea274ab9652cdbff458c",
    "709d276c14cf2e9bc16de28a53f6a9894cd63473244ad5a9e091698ac31afe47",
    "b1308e2e08f986fd59a9c3085568f1329727aa9ef840866301f3d3e342abe280",
    "1a1ffa9bf8a96d9752cd91adb2cd2b901b7588583268a972b702355af5cdb039",
    "1c7014972e5392c7485dfe796303350f44a276c08d39d293c2f77db190ace4ae",
    "009b5b2d3c3b02aa4c1d73fdf5710fe1dc805ca707cd849a37157fe46e1f2fb2",
    "bec48e6f75933416a9ae8cdc9fcd658d8875199c291c351b9828395cb9d673d6",
    "39bf2cf66eb50bc673a82a9df6b0bffd2a982e2bb290f323416d80f96f1ec4eb",
    "c8f8336ec627dd4e5428c75a3b1d27c99fad0ea92ff60815a125fe011b4dd397",
    "a9548aa013316652d2783b47682115066b4a04db0e9660ca8feeb6837e5d48a3",
    "32d68fb419e5187f1b346f42bc7a6df60fb8413708e9c720c985979ffeaf0b9f",
    "f79282fc70e025b36ea0dbc62aa73ca2f49e0d00baaed8e7c905cdcab54211bb",
    "a2abe752deb8c28d61c66c0fa788614d68490a19054a7fde84f4e8c0e599a6c9",
    "4e2fbfb9630e9a6ed77227da25a0fea52b63c947223919d6f3630a0f518f1b36",
    "210c1b7dbb1d0ed9293d0b046bdceecd61a948c26a89b1a189c5a17c4831f30f",
    "9720a82600623809978cc29bc7ea4e3842475d96333c3774df43647655e9679b",
    "2a4d27c045a107ad0aa440f0b4d1d1f1992758fbd06d17be21b318f8dafae00f",
    "0876d7376463f5fb41b407893e24b36cbc3dab7f00f32b436fd0fe87fed72d5a",
    "17890c679d9c1b52623ca381360d65167e1029e0ed6604ded87279380c6255db",
    "be308c7b2b500c8b75e1f8a30f76153633c824efb32218af5473f35d1a9f3ab8",
    "c25fe4991a19638c0b392654cbe189bb271d8269ca887c30c1f87dc1920ad183",
    "c78f242b53157e45503ec8e8450a68a74e2adc1390c72cb67ee8cff20a0f43d5",
    "67f429704ecde3309a51c71bb696e966968d7fde3d3f41f298aced4d7d3a3334",
    "936202233329600916c7490d0409237bef8c6551755d66d389e7086187527454",
    "9b44ee844ade0faa555e19b02e7bd3648cff9fe878dac8aad49f745d173249c9",
];

#[test]
fn pseudo_random_vectors_match_the_independent_implementations() {
    for (i, want) in PSEUDO_RANDOM.iter().enumerate() {
        let n = (i * 37) % 260;
        let data: Vec<u8> = (0..n)
            .map(|j| ((i * 131 + j * 31 + (j * j) % 251) % 256) as u8)
            .collect();
        assert_eq!(sha256(&data), unhex(want), "input {i} ({n} bytes)");
    }
}
