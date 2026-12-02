//! D-045 code phrase: the human check that the Mac card and the phone show
//! the same approval.
//!
//! Three words from the fixed public 2048-word list in guarded
//! `locks/approval-words.txt` (the BIP-39 English list, MIT licence, kept
//! byte-for-byte: sha256 [`WORDS_SHA256`]). The words are the first 33 bits
//! of `SHA-256("grid-approval/code" || canonical bytes)`, 11 bits each, most
//! significant first. The phrase is derived, never stored. The machine
//! binding is still the digest and the head SHA; the phrase is only what
//! Joshua compares by eye.
//!
//! Computed by trusted code on both sides: `flynn approve` draws it on the
//! card, `xtask guard-check` prints it into the judge's and the
//! `guard-approve` run's summary (both are the shared judge-guard action).

use sha2::{Digest, Sha256};

/// Domain prefix of the phrase hash.
pub const DOMAIN: &[u8] = b"grid-approval/code";
/// The word list (shared data under guarded `locks/`).
pub const WORDS: &str = include_str!("../../../../locks/approval-words.txt");
/// sha256 of the BIP-39 English list, as published.
pub const WORDS_SHA256: &str = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
pub const WORD_COUNT: usize = 2048;

/// The three 11-bit word indexes of `canonical`.
pub fn indexes(canonical: &[u8]) -> [usize; 3] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(canonical);
    let d = h.finalize();
    // The first 33 bits as one number, then three 11-bit groups.
    let top = (u64::from(d[0]) << 32)
        | (u64::from(d[1]) << 24)
        | (u64::from(d[2]) << 16)
        | (u64::from(d[3]) << 8)
        | u64::from(d[4]);
    let bits33 = top >> 7;
    [
        (bits33 >> 22) as usize & 0x7ff,
        (bits33 >> 11) as usize & 0x7ff,
        bits33 as usize & 0x7ff,
    ]
}

/// The word at `i` (`?` past the end; the list test pins 2048 words).
pub fn word(i: usize) -> &'static str {
    WORDS.lines().nth(i).unwrap_or("?")
}

/// The phrase: three words separated by single spaces.
pub fn code_phrase(canonical: &[u8]) -> String {
    let [a, b, c] = indexes(canonical);
    format!("{} {} {}", word(a), word(b), word(c))
}
