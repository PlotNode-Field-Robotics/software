//! Normalise, then decode, then scan (WP-3: PG-01, PG-05).
//!
//! - `fold`: the NFKC compatibility mappings that matter for ASCII-shaped
//!   identifiers (fullwidth forms, mathematical alphanumerics, circled and
//!   super/subscript digits, letterlike symbols, ligatures, small forms),
//!   with zero-width, format, bidi, variation-selector, tag, combining and NUL
//!   characters removed, odd spaces mapped to ' ' and dashes to '-'. Written
//!   by hand on purpose: no new dependency (and no new supply-chain
//!   exemption) for the gate.
//! - `decode_blob`: UTF-8 (BOM stripped), UTF-16 or UTF-32 (BOM or byte
//!   pattern); anything else is undecodable and the caller fails closed.
//! - `decode_views`: base64, hex, `\x`/`0x`/decimal byte arrays, HTML
//!   entities, percent and `\u` escapes inside one line. A decoding that reads
//!   as text is scanned again; one that starts with an image or archive magic
//!   is reported as embedded binary; anything else is noise and dropped.

use regex::Regex;
use std::sync::OnceLock;

/// Characters that render as nothing (or as a mark on the previous one).
pub fn invisible(c: char) -> bool {
    matches!(
        c as u32,
        0x0000
            | 0x00AD
            | 0x034F
            | 0x061C
            | 0x115F
            | 0x1160
            | 0x17B4
            | 0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE007F
            | 0xE0100..=0xE01EF
            | 0x0300..=0x036F
    )
}

fn space_like(c: char) -> bool {
    matches!(
        c as u32,
        0x00A0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
    )
}

fn dash_like(c: char) -> bool {
    matches!(
        c as u32,
        0x02D7 | 0x058A | 0x2010..=0x2015 | 0x2043 | 0x2212 | 0x2E3A | 0x2E3B | 0xFE58 | 0xFE63
    )
}

fn ascii(b: u32) -> char {
    char::from_u32(b).unwrap_or('?')
}

/// NFKC compatibility mapping for one character, restricted to targets in
/// ASCII. `None` means "keep the character".
fn compat(c: char) -> Option<&'static str> {
    const LETTERS: [&str; 52] = [
        "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O", "P", "Q", "R",
        "S", "T", "U", "V", "W", "X", "Y", "Z", "a", "b", "c", "d", "e", "f", "g", "h", "i", "j",
        "k", "l", "m", "n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
    ];
    const DIGITS: [&str; 10] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];
    let u = c as u32;
    Some(match u {
        // Mathematical alphanumeric letters: 13 alphabets of A-Z a-z (holes unassigned).
        0x1D400..=0x1D6A3 => LETTERS[((u - 0x1D400) % 52) as usize],
        // Mathematical digits (U+1D7CE..=U+1D7FF) are decimal digit runs: `ascii_digit` folds them.
        0x2070 => "0",
        0x00B9 => "1",
        0x00B2 => "2",
        0x00B3 => "3",
        0x2074..=0x2079 => DIGITS[(u - 0x2070) as usize],
        0x2080..=0x2089 => DIGITS[(u - 0x2080) as usize],
        0x2460..=0x2468 => DIGITS[(u - 0x245F) as usize],
        0x24EA => "0",
        0x24B6..=0x24CF => LETTERS[(u - 0x24B6) as usize],
        0x24D0..=0x24E9 => LETTERS[(u - 0x24D0 + 26) as usize],
        0x2102 | 0x212D => "C",
        0x210A => "g",
        0x210B..=0x210D => "H",
        0x210E | 0x210F => "h",
        0x2110 | 0x2111 => "I",
        0x2112 => "L",
        0x2113 => "l",
        0x2115 => "N",
        0x2119 => "P",
        0x211A => "Q",
        0x211B..=0x211D => "R",
        0x2124 | 0x2128 => "Z",
        0x212C => "B",
        0x212F => "e",
        0x2130 => "E",
        0x2131 => "F",
        0x2133 => "M",
        0x2134 => "o",
        0x2139 => "i",
        0xFB00 => "ff",
        0xFB01 => "fi",
        0xFB02 => "fl",
        0xFB03 => "ffi",
        0xFB04 => "ffl",
        0xFB05 | 0xFB06 => "st",
        0xFE50 => ",",
        0xFE52 => ".",
        0xFE55 => ":",
        0xFE59 => "(",
        0xFE5A => ")",
        0xFE5F => "#",
        0xFE60 => "&",
        0xFE62 => "+",
        0xFE64 => "<",
        0xFE65 => ">",
        0xFE66 => "=",
        0xFE6B => "@",
        0x2024 => ".",
        0x2025 => "..",
        0x2026 => "...",
        _ => return None,
    })
}

/// The zero of every Unicode decimal digit run (general category Nd, Unicode 15.1)
/// other than ASCII; each run is ten consecutive code points, zero to nine.
const ND_ZEROS: [u32; 67] = [
    0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6, 0x0D66,
    0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90,
    0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10,
    0x104A0, 0x10D30, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0, 0x11650,
    0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50, 0x11DA0, 0x11F50, 0x16A60, 0x16AC0,
    0x16B50, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E950,
    0x1FBF0,
];

/// A decimal digit of any script (Nd) as its ASCII digit.
pub fn ascii_digit(c: char) -> Option<char> {
    let u = c as u32;
    ND_ZEROS
        .iter()
        .find(|&&z| (z..z + 10).contains(&u))
        .and_then(|&z| char::from_digit(u - z, 10))
}

/// The normalised form every rule also sees.
pub fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let u = c as u32;
        if invisible(c) {
            continue;
        }
        if (0xFF01..=0xFF5E).contains(&u) {
            out.push(ascii(u - 0xFEE0));
        } else if space_like(c) {
            out.push(' ');
        } else if dash_like(c) || u == 0xFF0D {
            out.push('-');
        } else if let Some(d) = ascii_digit(c) {
            out.push(d);
        } else if let Some(m) = compat(c) {
            out.push_str(m);
        } else {
            out.push(c);
        }
    }
    out
}

/// Lowercase alphanumerics of `text` with the 1-based line each came from:
/// the joined-lines form (separators, wraps and comment markers vanish).
pub fn alnum_stream(text: &str) -> (String, Vec<usize>) {
    let mut s = String::new();
    let mut lines = Vec::new();
    let mut line = 1;
    for c in text.chars() {
        if c == '\n' {
            line += 1;
        } else if c.is_alphanumeric() {
            for l in c.to_lowercase() {
                s.push(l);
                for _ in 0..l.len_utf8() {
                    lines.push(line);
                }
            }
        }
    }
    (s, lines)
}

/// How a blob's bytes read as text.
pub enum Blob {
    /// UTF-8 (a BOM is dropped). May contain a few NUL bytes.
    Utf8(String),
    /// UTF-16 or UTF-32, decoded. `raw` is the same bytes read as (lossy) UTF-8,
    /// scanned too: ASCII appended after UTF-16 text hides in the wide view.
    Wide { text: String, raw: String },
    /// Neither, or text too full of control characters to be text: fail closed.
    Undecodable { why: &'static str },
}

/// Most control characters (C0 other than \t \n \r \f, DEL, plus U+FFFD) any window
/// of `JUNK_WINDOW` characters may hold: 10%. Measured per window, not per file, so
/// compressed bytes cannot be diluted with prose. C1 controls are refused outright.
pub const MAX_JUNK: f64 = 0.10;
pub const JUNK_WINDOW: usize = 256;

fn junk(c: char) -> bool {
    let u = c as u32;
    (u < 0x20 && !matches!(c, '\t' | '\n' | '\r' | '\x0c')) || u == 0x7F || c == '\u{FFFD}'
}

/// Share of characters in `s` that are junk (see `MAX_JUNK`).
pub fn junk_share(s: &str) -> f64 {
    let n = s.chars().count();
    if n == 0 {
        0.0
    } else {
        s.chars().filter(|&c| junk(c)).count() as f64 / n as f64
    }
}

/// Not text: any C1 control (U+0080..U+009F), or a window of `JUNK_WINDOW`
/// characters (the whole text when shorter) more than `MAX_JUNK` junk.
pub fn not_text(s: &str) -> bool {
    if s.chars().any(|c| (0x80..=0x9F).contains(&(c as u32))) {
        return true;
    }
    let flags: Vec<bool> = s.chars().map(junk).collect();
    let w = flags.len().min(JUNK_WINDOW);
    if w == 0 {
        return false;
    }
    let mut count = flags[..w].iter().filter(|&&x| x).count();
    let over = |count: usize| count as f64 > MAX_JUNK * w as f64;
    if over(count) {
        return true;
    }
    for i in w..flags.len() {
        count = count + usize::from(flags[i]) - usize::from(flags[i - w]);
        if over(count) {
            return true;
        }
    }
    false
}

fn utf16(b: &[u8], le: bool) -> String {
    let units = b.chunks_exact(2).map(|p| {
        if le {
            u16::from_le_bytes([p[0], p[1]])
        } else {
            u16::from_be_bytes([p[0], p[1]])
        }
    });
    char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

fn utf32(b: &[u8], le: bool) -> String {
    b.chunks_exact(4)
        .map(|p| {
            let v = if le {
                u32::from_le_bytes([p[0], p[1], p[2], p[3]])
            } else {
                u32::from_be_bytes([p[0], p[1], p[2], p[3]])
            };
            char::from_u32(v).unwrap_or('\u{FFFD}')
        })
        .collect()
}

/// Share of `n`-byte units whose byte at `i` is zero.
fn zero_share(b: &[u8], n: usize, i: usize) -> f64 {
    let units = b.len() / n;
    if units == 0 {
        return 0.0;
    }
    let z = b.chunks_exact(n).filter(|u| u[i] == 0).count();
    z as f64 / units as f64
}

fn wide(b: &[u8]) -> Option<String> {
    if let Some(r) = b.strip_prefix(&[0xFF, 0xFE, 0, 0]) {
        return Some(utf32(r, true));
    }
    if let Some(r) = b.strip_prefix(&[0, 0, 0xFE, 0xFF]) {
        return Some(utf32(r, false));
    }
    if let Some(r) = b.strip_prefix(&[0xFF, 0xFE]) {
        return Some(utf16(r, true));
    }
    if let Some(r) = b.strip_prefix(&[0xFE, 0xFF]) {
        return Some(utf16(r, false));
    }
    if b.len() < 8 || !b.contains(&0) {
        return None;
    }
    let hi = |n: usize, i: usize| zero_share(b, n, i) >= 0.7;
    let lo = |n: usize, i: usize| zero_share(b, n, i) <= 0.1;
    if b.len().is_multiple_of(4) && hi(4, 2) && hi(4, 3) && lo(4, 0) {
        return Some(utf32(b, true));
    }
    if b.len().is_multiple_of(4) && hi(4, 0) && hi(4, 1) && lo(4, 3) {
        return Some(utf32(b, false));
    }
    if hi(2, 1) && lo(2, 0) {
        return Some(utf16(b, true));
    }
    if hi(2, 0) && lo(2, 1) {
        return Some(utf16(b, false));
    }
    None
}

pub fn decode_blob(b: &[u8]) -> Blob {
    const BOMS: [&[u8]; 5] = [
        &[0xEF, 0xBB, 0xBF],
        &[0xFF, 0xFE, 0, 0],
        &[0, 0, 0xFE, 0xFF],
        &[0xFF, 0xFE],
        &[0xFE, 0xFF],
    ];
    let unbom = BOMS.iter().find_map(|m| b.strip_prefix(*m)).unwrap_or(b);
    if container_magic(b) || container_magic(unbom) {
        return Blob::Undecodable {
            why: "archive, compressed stream or media container",
        };
    }
    if let Some(text) = wide(b) {
        if not_text(&text) {
            return Blob::Undecodable {
                why: "decodes as UTF-16/32 but is mostly control characters",
            };
        }
        return Blob::Wide {
            text,
            raw: String::from_utf8_lossy(b).into_owned(),
        };
    }
    let utf8 = std::str::from_utf8(b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b));
    if utf8.is_ok_and(|t| !not_text(t)) {
        return Blob::Utf8(utf8.map(str::to_string).unwrap_or_default());
    }
    if zlib_magic(b) {
        return Blob::Undecodable { why: "zlib stream" };
    }
    match utf8 {
        Ok(_) => Blob::Undecodable {
            why: "UTF-8 with too many control characters to be text",
        },
        Err(_) => Blob::Undecodable {
            why: "not UTF-8/16/32 text",
        },
    }
}

/// Cyrillic and Greek letters that look like ASCII letters, mapped to them
/// (a small confusables table; applied before email and canary matching).
pub fn skeleton(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'а' | 'α' => 'a',
            'В' | 'Β' | 'в' => 'B',
            'с' | 'ϲ' => 'c',
            'ԁ' => 'd',
            'е' | 'ε' => 'e',
            'һ' => 'h',
            'і' | 'ι' | 'ı' => 'i',
            'ј' => 'j',
            'к' | 'κ' => 'k',
            'ӏ' => 'l',
            'о' | 'ο' | 'σ' => 'o',
            'р' | 'ρ' => 'p',
            'ԛ' => 'q',
            'ѕ' => 's',
            'т' | 'τ' => 't',
            'υ' => 'u',
            'ν' => 'v',
            'ԝ' | 'ω' => 'w',
            'х' | 'χ' => 'x',
            'у' | 'γ' => 'y',
            'А' | 'Α' => 'A',
            'С' | 'Ϲ' => 'C',
            'Е' | 'Ε' => 'E',
            'Н' | 'Η' => 'H',
            'І' | 'Ι' => 'I',
            'Ј' => 'J',
            'К' | 'Κ' => 'K',
            'М' | 'Μ' => 'M',
            'Ν' => 'N',
            'О' | 'Ο' => 'O',
            'Р' | 'Ρ' => 'P',
            'Ѕ' => 'S',
            'Т' | 'Τ' => 'T',
            'Х' | 'Χ' => 'X',
            'У' | 'Υ' => 'Y',
            'Ζ' => 'Z',
            other => other,
        })
        .collect()
}

/// Magic bytes of archives, compressed streams and media containers that
/// have no business inside a text file.
pub fn container_magic(b: &[u8]) -> bool {
    const MAGIC: [&[u8]; 9] = [
        &[0x1F, 0x8B],
        b"PK\x03\x04",
        b"7z\xBC\xAF\x27\x1C",
        b"\xFD7zXZ\x00",
        &[0x28, 0xB5, 0x2F, 0xFD],
        b"BZh",
        b"%PDF",
        b"Rar!",
        b"\x00\x00\x00\x0CJXL ",
    ];
    MAGIC.iter().any(|m| b.starts_with(m)) || (b.len() >= 12 && &b[4..8] == b"ftyp")
}

/// A zlib stream header: CMF 0x78 and one of the standard FLG bytes (levels 1, 2-5,
/// 6, 7-9). `x^2` is also such a header, so it is used only on bytes that are
/// already not text: decoded base64, or a blob that failed the text checks.
pub fn zlib_magic(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 0x78 && matches!(b[1], 0x01 | 0x5E | 0x9C | 0xDA)
}

/// Embedded-binary test for decoded bytes: any container magic, zlib included.
pub fn compressed_magic(b: &[u8]) -> bool {
    container_magic(b) || zlib_magic(b)
}

/// What one decoding produced.
pub enum View {
    Text(String),
    Binary(Vec<u8>),
}

/// Decoded bytes that read as text: valid UTF-8, at least 4 characters,
/// at least 90% printable.
pub fn texty(b: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(b).ok()?;
    let n = s.chars().count();
    if n < 4 {
        return None;
    }
    let printable = s
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    (printable * 10 >= n * 9).then(|| s.to_string())
}

/// Shortest decoded binary worth reporting: a bare magic number in a byte-array
/// constant is code, a real embedded file is longer.
pub const MIN_EMBEDDED: usize = 16;

/// Shortest printable run in decoded binary that is scanned as text (an
/// email can be this short).
pub const MIN_RUN: usize = 6;

/// The domain of SSH's vendor algorithm names (`<name>` at openssh.com, RFC 4251
/// 4.2). Kept apart from the names so this file holds no address shape.
pub const OPENSSH_DOMAIN: &str = "@openssh.com";
/// SSH algorithm names that keys and signatures carry in clear, before
/// [`OPENSSH_DOMAIN`]: protocol constants, never an address.
pub const OPENSSH_NAMES: [&str; 6] = [
    "sk-ecdsa-sha2-nistp256",
    "sk-ssh-ed25519",
    "webauthn-sk-ecdsa-sha2-nistp256",
    "ssh-ed25519-cert-v01",
    "ecdsa-sha2-nistp256-cert-v01",
    "sk-ecdsa-sha2-nistp256-cert-v01",
];

/// Runs of at least `min` printable ASCII characters in `bytes`, with the
/// SSH algorithm names of [`OPENSSH_NAMES`] cut back to the bare name (a
/// security key's public key blob holds one; it is not an address).
pub fn printable_runs(bytes: &[u8], min: usize) -> Vec<String> {
    bytes
        .split(|b| !(0x20..=0x7e).contains(b))
        .filter(|r| r.len() >= min)
        .map(|r| {
            let mut s = String::from_utf8_lossy(r).into_owned();
            for n in OPENSSH_NAMES {
                s = s.replace(&format!("{n}{OPENSSH_DOMAIN}"), n);
            }
            s
        })
        .collect()
}

fn classify(b: Vec<u8>) -> Option<View> {
    if let Some(t) = texty(&b) {
        Some(View::Text(t))
    } else if b.len() >= MIN_EMBEDDED
        && (crate::image::sniff(&b, "").is_some() || compressed_magic(&b))
    {
        Some(View::Binary(b))
    } else {
        // Review-final F7: text between binary bytes (`\xff\x00` before an
        // email) is still text. The runs are joined with a separator no
        // rule matches across.
        let runs = printable_runs(&b, MIN_RUN);
        (!runs.is_empty()).then(|| View::Text(runs.join(" | ")))
    }
}

fn b64_val(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => u32::from(c - b'A'),
        b'a'..=b'z' => u32::from(c - b'a') + 26,
        b'0'..=b'9' => u32::from(c - b'0') + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

/// Standard or URL-safe base64 without padding; trailing partial group dropped.
pub fn base64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for q in s.chunks(4) {
        if q.len() < 2 {
            break;
        }
        let mut acc = 0u32;
        for (i, &c) in q.iter().enumerate() {
            acc |= b64_val(c)? << (18 - 6 * i);
        }
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..q.len()]);
    }
    Some(out)
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

struct Res {
    b64: Regex,
    hex: Regex,
    xesc: Regex,
    hexarr: Regex,
    decarr: Regex,
    entity: Regex,
    pct: Regex,
    uesc: Regex,
    strjoin: Regex,
    atdot: Regex,
    octal: Regex,
    spaced_hex: Regex,
    base32: Regex,
    quoted_b64: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| {
        let c = |p: &str| Regex::new(p).expect("static regex");
        Res {
            b64: c(r"[A-Za-z0-9+/_-]{16,}"),
            hex: c(r"(?i)\b(?:0x)?([0-9a-f]{16,})\b"),
            xesc: c(r"(?i)(?:\\x[0-9a-f]{2}){4,}"),
            hexarr: c(r"(?i)(?:0x[0-9a-f]{1,2}\s*,\s*){3,}0x[0-9a-f]{1,2}"),
            decarr: c(r"(?:\b\d{1,3}\s*,\s*){3,}\d{1,3}\b"),
            entity: c(r"(?i)&(#\d{1,7}|#x[0-9a-f]{1,6}|[a-z]{2,8});"),
            pct: c(r"(?i)%[0-9a-f]{2}"),
            uesc: c(r"(?i)\\u\{([0-9a-f]{1,6})\}|\\u([0-9a-f]{4})"),
            // Two quoted pieces joined by an operator: `+`, `.`, `..` or `&`. Bare adjacency
            // (shell, C, Python implicit concatenation) is left alone: it is common in
            // legitimate scripts and the repo's own fixtures.
            strjoin: c(r#"["'`]\s*(?:\+|\.\.?|&)\s*["'`]"#),
            octal: c(r"(?:\\[0-7]{3}){3,}"),
            spaced_hex: c(r"(?i)\b(?:[0-9a-f]{2}[ :,-]){7,}[0-9a-f]{2}\b"),
            base32: c(r"(?i)\b[a-z2-7]{16,}={0,6}"),
            quoted_b64: c(r#"["'`]([A-Za-z0-9+/_-]{4,}={0,2})["'`]"#),
            // `[at]`, `(dot)`, `{AT}`: bracketed words standing for `@` and `.`.
            atdot: c(r"(?i)\s*[\[({]\s*(at|dot)\s*[\])}]\s*"),
        }
    })
}

fn named_entity(n: &str) -> Option<&'static str> {
    Some(match n.to_ascii_lowercase().as_str() {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => " ",
        "commat" => "@",
        "period" => ".",
        "colon" => ":",
        "sol" => "/",
        "hyphen" | "dash" => "-",
        "lowbar" => "_",
        "plus" => "+",
        "num" => "#",
        "lpar" => "(",
        "rpar" => ")",
        "comma" => ",",
        _ => return None,
    })
}

/// Base64 run: try the four alignments, keep the first that reads as text,
/// else report an embedded binary that starts at the run's start.
fn b64_view(run: &str) -> Option<View> {
    let b = run.as_bytes();
    for off in 0..4.min(b.len()) {
        if let Some(t) = base64_decode(&b[off..]).as_deref().and_then(texty) {
            return Some(View::Text(t));
        }
    }
    base64_decode(b).and_then(classify)
}

/// Every decoding of `line` worth scanning again.
pub fn decode_views(line: &str) -> Vec<View> {
    let r = res();
    let mut out = Vec::new();
    for m in r.b64.find_iter(line) {
        out.extend(b64_view(m.as_str()));
    }
    for c in r.hex.captures_iter(line) {
        out.extend(hex_decode(&c[1]).and_then(classify));
    }
    for m in r.xesc.find_iter(line) {
        let hex: String = m.as_str().split("\\x").collect::<Vec<_>>().concat();
        out.extend(hex_decode(&hex).and_then(classify));
    }
    for m in r.hexarr.find_iter(line) {
        let b: Option<Vec<u8>> = m
            .as_str()
            .split(',')
            .map(|p| {
                let p = p.trim();
                let p = p.strip_prefix("0x").or(p.strip_prefix("0X")).unwrap_or(p);
                u8::from_str_radix(p, 16).ok()
            })
            .collect();
        out.extend(b.and_then(classify));
    }
    for m in r.decarr.find_iter(line) {
        let b: Option<Vec<u8>> = m
            .as_str()
            .split(',')
            .map(|p| p.trim().parse::<u8>().ok())
            .collect();
        out.extend(b.and_then(classify));
    }
    if r.entity.is_match(line) {
        let t = r.entity.replace_all(line, |c: &regex::Captures| {
            let n = &c[1];
            let code = if let Some(h) = n.strip_prefix("#x").or(n.strip_prefix("#X")) {
                u32::from_str_radix(h, 16).ok()
            } else if let Some(d) = n.strip_prefix('#') {
                d.parse::<u32>().ok()
            } else {
                None
            };
            match code.and_then(char::from_u32) {
                Some(ch) => ch.to_string(),
                None => named_entity(n).unwrap_or(&c[0]).to_string(),
            }
        });
        out.push(View::Text(t.into_owned()));
    }
    if r.pct.is_match(line) {
        let b = line.as_bytes();
        let mut v = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let byte = (b[i] == b'%')
                .then(|| line.get(i + 1..i + 3).and_then(hex_decode))
                .flatten();
            match byte {
                Some(x) => {
                    v.extend(x);
                    i += 3;
                }
                None => {
                    v.push(b[i]);
                    i += 1;
                }
            }
        }
        out.extend(String::from_utf8(v).ok().map(View::Text));
    }
    if r.uesc.is_match(line) {
        let t = r.uesc.replace_all(line, |c: &regex::Captures| {
            let h = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
            u32::from_str_radix(h, 16)
                .ok()
                .and_then(char::from_u32)
                .map_or_else(|| c[0].to_string(), |ch| ch.to_string())
        });
        out.push(View::Text(t.into_owned()));
    }
    // Quoted pieces joined in code, and bracketed at/dot words (cheap disguises).
    if r.strjoin.is_match(line) {
        out.push(View::Text(r.strjoin.replace_all(line, "").into_owned()));
    }
    if r.atdot.is_match(line) {
        let t = r.atdot.replace_all(line, |c: &regex::Captures| {
            if c[1].eq_ignore_ascii_case("at") {
                "@"
            } else {
                "."
            }
        });
        out.push(View::Text(t.into_owned()));
    }
    out
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in s.trim_end_matches('=').bytes() {
        let v = match c.to_ascii_uppercase() {
            u @ b'A'..=b'Z' => u - b'A',
            d @ b'2'..=b'7' => d - b'2' + 26,
            _ => return None,
        };
        // `+`, not `|`: the low five bits are free, so both are the same,
        // and `+` cannot be mutated into an equivalent (`^`).
        acc = (acc << 5) + u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Bounds for `list_views`: nesting depth, views kept, and the longest line decoded.
pub const LIST_DEPTH: usize = 5;
pub const LIST_MAX_VIEWS: usize = 256;
pub const LIST_MAX_LINE: usize = 256 * 1024;

/// The heavier decodings, for list-based matching only (private ids and canaries): the
/// ones `decode_views` also makes, plus octal escapes, separator-tolerant hex, base32 and
/// adjacent base64 literals joined after decoding, each nested up to `LIST_DEPTH` deep.
/// Text results only. Bounded in depth, count and line length.
pub fn list_views(line: &str) -> Vec<String> {
    let mut unlimited = usize::MAX;
    list_views_within(line, &mut unlimited).unwrap_or_default()
}

/// [`list_views`] within a work budget (review-final F8): every line decoded
/// and every view made costs its length in bytes, taken from `budget`.
/// `None` when the budget runs out (the caller fails closed).
pub fn list_views_within(line: &str, budget: &mut usize) -> Option<Vec<String>> {
    let spend = |n: usize, b: &mut usize| -> Option<()> {
        *b = b.checked_sub(n)?;
        Some(())
    };
    let mut out: Vec<String> = Vec::new();
    if line.len() > LIST_MAX_LINE {
        return Some(out);
    }
    let mut frontier = vec![line.to_string()];
    for _ in 0..LIST_DEPTH {
        let mut next = Vec::new();
        for l in &frontier {
            spend(l.len(), budget)?;
            for t in heavy_decodes(l) {
                spend(t.len(), budget)?;
                if out.len() + next.len() >= LIST_MAX_VIEWS {
                    out.extend(next);
                    return Some(out);
                }
                if t != *l && !out.contains(&t) && !next.contains(&t) {
                    next.push(t);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        out.extend(next.iter().cloned());
        frontier = next;
    }
    Some(out)
}

fn heavy_decodes(line: &str) -> Vec<String> {
    let r = res();
    let mut out: Vec<String> = decode_views(line)
        .into_iter()
        .filter_map(|v| match v {
            View::Text(t) => Some(t),
            View::Binary(_) => None,
        })
        .collect();
    for m in r.octal.find_iter(line) {
        let b: Option<Vec<u8>> = m
            .as_str()
            .split('\\')
            .filter(|p| !p.is_empty())
            .map(|p| u8::from_str_radix(p, 8).ok())
            .collect();
        out.extend(b.as_deref().and_then(texty));
    }
    for m in r.spaced_hex.find_iter(line) {
        let hex: String = m.as_str().chars().filter(char::is_ascii_hexdigit).collect();
        out.extend(hex_decode(&hex).as_deref().and_then(texty));
    }
    for m in r.base32.find_iter(line) {
        out.extend(base32_decode(m.as_str()).as_deref().and_then(texty));
    }
    // Quoted base64 literals: each half decoded alone and the halves joined, in order.
    let parts: Vec<&str> = r
        .quoted_b64
        .captures_iter(line)
        .map(|c| c.get(1).map_or("", |m| m.as_str()))
        .take(16)
        .collect();
    if parts.len() >= 2 {
        let mut joined = Vec::new();
        for p in &parts {
            if let Some(b) = base64_decode(p.trim_end_matches('=').as_bytes()) {
                joined.extend(b);
            }
        }
        out.extend(texty(&joined));
        let raw: String = parts.iter().map(|p| p.trim_end_matches('=')).collect();
        out.extend(base64_decode(raw.as_bytes()).as_deref().and_then(texty));
    }
    out
}

/// The text reversed, character by character.
pub fn reversed(s: &str) -> String {
    s.chars().rev().collect()
}

/// ROT13 of the ASCII letters.
pub fn rot13(s: &str) -> String {
    s.chars()
        // Two halves, no modulo: `(c - 'A' + 13) % 26` had an equivalent
        // mutant (`-` to `+` adds 130 = 5 * 26).
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => char::from(c as u8 + 13),
            'n'..='z' | 'N'..='Z' => char::from(c as u8 - 13),
            other => other,
        })
        .collect()
}

/// The end of a line and the start of the next, trimmed of what a wrap leaves around a
/// value: trailing continuation marks and quotes, leading comment markers and quotes.
pub fn wrap_edges<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    let a = a.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '\\' | '"' | '\'' | '`' | '+')
    });
    let b = b.trim_start_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '/' | '#' | '*' | ';' | '>' | '|' | '%' | '"' | '\'' | '`' | '+'
            )
    });
    (a, b)
}

/// A line that is nothing but a base64 run (wrapped base64 blocks): at least 16
/// characters to start a block, any length to continue one (the short last line).
pub fn base64_line(line: &str, first: bool) -> Option<&str> {
    let t = line.trim().trim_end_matches('=');
    let min = if first { 16 } else { 2 };
    (t.len() >= min && t.bytes().all(|b| b64_val(b).is_some())).then_some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Judge round 1 (mutants): exact decodings and bounds of the heavy
    /// views.
    #[test]
    fn base32_rot13_and_list_view_bounds_are_exact() {
        // "ABCDEFGHIJ" in base32: every bit of the accumulator matters.
        assert_eq!(
            base32_decode("IFBEGRCFIZDUQSKK").as_deref(),
            Some(&b"ABCDEFGHIJ"[..])
        );
        assert_eq!(base32_decode("MZXW6===").as_deref(), Some(&b"foo"[..]));
        assert_eq!(rot13("ABCxyzNOPmno"), "NOPklmABCzab");
        assert_eq!(rot13("MNmn@[`{"), "ZAza@[`{");
        assert_eq!(rot13(&rot13("Hello, World")), "Hello, World");
        // A line exactly at the limit is still decoded; one byte more is not.
        let b64 = "QUJDREVGR0hJSktM"; // "ABCDEFGHIJKL"
        let at = format!("{b64} {}", "x".repeat(LIST_MAX_LINE - b64.len() - 1));
        assert_eq!(at.len(), LIST_MAX_LINE);
        assert!(list_views(&at).iter().any(|v| v.contains("ABCDEFGHIJKL")));
        assert!(list_views(&format!("{at}x")).is_empty());
        // The same decoding twice in one line is one view.
        let twice = list_views("QUJDREVGR0hJSktM QUJDREVGR0hJSktM");
        assert_eq!(
            twice.iter().filter(|v| v.contains("ABCDEFGHIJKL")).count(),
            1,
            "{twice:?}"
        );
    }

    #[test]
    fn fold_strips_invisible_and_maps_compat_forms() {
        let zw = "GR\u{200B}ID-\u{2060}X\u{FEFF}Y\u{0}Z";
        assert_eq!(fold(zw), "GRID-XYZ");
        assert_eq!(fold("\u{FF21}\u{FF42}\u{FF13}"), "Ab3");
        assert_eq!(fold("a\u{00A0}b\u{2003}c"), "a b c");
        assert_eq!(fold("1\u{2013}2\u{2212}3\u{FF0D}4"), "1-2-3-4");
        assert_eq!(fold("\u{1D400}\u{1D41A}\u{1D7CF}"), "Aa1");
        assert_eq!(fold("\u{2460}\u{00B2}\u{2083}\u{24B6}\u{24D0}"), "123Aa");
        assert_eq!(fold("x\u{FE6B}y\u{FE52}z \u{FB01}"), "x@y.z fi");
        assert_eq!(fold("e\u{0301}"), "e");
        assert_eq!(fold("plain"), "plain");
    }

    #[test]
    fn alnum_stream_tracks_lines() {
        let (s, l) = alnum_stream("ab-\n c_d\n\nE");
        assert_eq!(s, "abcde");
        assert_eq!(l, vec![1, 1, 2, 2, 4]);
    }

    #[test]
    fn blob_decoding() {
        assert!(matches!(decode_blob(b"\xEF\xBB\xBFhi"), Blob::Utf8(t) if t == "hi"));
        let one_nul = format!("{}\0{}", "a".repeat(60), "b".repeat(60));
        assert!(matches!(decode_blob(one_nul.as_bytes()), Blob::Utf8(_)));
        assert!(matches!(decode_blob(b"a\0b"), Blob::Undecodable { .. }));
        let le: Vec<u8> = "hello world"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(matches!(decode_blob(&le), Blob::Wide { text, .. } if text == "hello world"));
        let mut bom = vec![0xFE, 0xFF];
        bom.extend("hé".encode_utf16().flat_map(u16::to_be_bytes));
        assert!(matches!(decode_blob(&bom), Blob::Wide { text, .. } if text == "hé"));
        // ASCII after UTF-16 text: garbled in the wide view, plain in the raw one.
        let mut mixed = vec![0xFF, 0xFE];
        mixed.extend(
            "caf\u{e9} notes\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        mixed.extend(b"tail ascii\n");
        assert!(
            matches!(decode_blob(&mixed), Blob::Wide { raw, .. } if raw.contains("tail ascii"))
        );
        let u32le: Vec<u8> = "wide text"
            .chars()
            .flat_map(|c| (c as u32).to_le_bytes())
            .collect();
        assert!(matches!(decode_blob(&u32le), Blob::Wide { text, .. } if text == "wide text"));
        assert!(matches!(
            decode_blob(&[0x1F, 0x8B, 0xFF, 0x00]),
            Blob::Undecodable { .. }
        ));
        // Compressed data behind a UTF-16 BOM, and control-heavy "text".
        let mut gz16 = vec![0xFF, 0xFE, 0x1F, 0x8B, 8, 0];
        gz16.extend([0x41u8, 0x00].repeat(20));
        assert!(matches!(decode_blob(&gz16), Blob::Undecodable { .. }));
        let mut noisy = vec![0xFF, 0xFE];
        noisy.extend([0x41u8, 0x00, 0x01, 0x00].repeat(20));
        assert!(matches!(decode_blob(&noisy), Blob::Undecodable { .. }));
        assert!(matches!(
            decode_blob(b"x\x01y\x02z"),
            Blob::Undecodable { .. }
        ));
        assert!(matches!(decode_blob(b"\xC3"), Blob::Undecodable { .. }));
        assert!(matches!(
            decode_blob(b"page\x0cbreak\ttab\r\n"),
            Blob::Utf8(_)
        ));
    }

    #[test]
    fn junk_is_measured_per_window_and_c1_is_refused() {
        // Compressed-looking bytes diluted by prose: 2% of the file, 100% of a window.
        let prose = "plain words and more plain words. ".repeat(60);
        let diluted = format!("{prose}{}{prose}", "\u{3}".repeat(40));
        assert!(junk_share(&diluted) < 0.02);
        assert!(not_text(&diluted));
        assert!(matches!(
            decode_blob(diluted.as_bytes()),
            Blob::Undecodable { .. }
        ));
        // Sparse controls (one per 300 characters) are still text.
        let sparse = format!("{}\u{1}", "x".repeat(299)).repeat(5);
        assert!(!not_text(&sparse));
        // A single C1 control is enough.
        assert!(not_text(&format!("{}\u{85}", "x".repeat(1000))));
        assert!(!not_text(""));
        assert!(not_text("ab\u{7F}"));
    }

    #[test]
    fn digits_of_every_script_fold_to_ascii() {
        assert_eq!(fold("\u{0661}\u{0662}\u{0663}"), "123");
        assert_eq!(fold("\u{06F4}\u{0969}\u{FF15}\u{1D7D9}"), "4351");
        assert_eq!(ascii_digit('\u{0E59}'), Some('9'));
        assert_eq!(ascii_digit('7'), None);
        assert_eq!(
            ascii_digit('\u{2160}'),
            None,
            "roman numerals are Nl, not Nd"
        );
    }

    #[test]
    fn zlib_header_is_container_magic() {
        for ok in [[0x78u8, 0x01], [0x78, 0x5E], [0x78, 0x9C], [0x78, 0xDA]] {
            assert!(zlib_magic(&ok) && compressed_magic(&ok), "{ok:?}");
        }
        assert!(!zlib_magic(&[0x78, 0x9D]) && !zlib_magic(&[0x78]) && !zlib_magic(b"x "));
        assert!(
            !container_magic(&[0x78, 0x9C]),
            "zlib is only for non-text bytes"
        );
        // Text files that start like a zlib header are text.
        for t in ["x = 1\n", "x^2 + y^2\n", "x} closing\n"] {
            assert!(matches!(decode_blob(t.as_bytes()), Blob::Utf8(_)), "{t}");
        }
        // A real zlib stream (not text) is labelled as one.
        let mut z = vec![0x78, 0x9C];
        z.extend((0u8..30).map(|i| i.wrapping_mul(53) | 0x80));
        assert!(matches!(decode_blob(&z), Blob::Undecodable { why } if why == "zlib stream"));
        // And base64 of it is an embedded binary.
        let b64 = b64(&z);
        assert!(
            decode_views(&b64)
                .iter()
                .any(|v| matches!(v, View::Binary(b) if zlib_magic(b)))
        );
    }

    pub(crate) fn b64(b: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |a, (i, &x)| a | (u32::from(x) << (16 - 8 * i)));
            for i in 0..4 {
                s.push(if i <= c.len() {
                    char::from(A[((n >> (18 - 6 * i)) & 63) as usize])
                } else {
                    '='
                });
            }
        }
        s
    }

    #[test]
    fn junk_share_and_skeleton() {
        assert_eq!(junk_share(""), 0.0);
        assert_eq!(junk_share("ab\u{FFFD}\u{1}"), 0.5);
        assert_eq!(junk_share("a\tb\nc\x0c"), 0.0);
        assert_eq!(skeleton("\u{0441}\u{0430}n\u{0430}r\u{0443}"), "canary");
        assert_eq!(skeleton("\u{0391}\u{0392}\u{039F}"), "ABO");
        assert_eq!(skeleton("plain"), "plain");
    }

    fn texts(line: &str) -> Vec<String> {
        decode_views(line)
            .into_iter()
            .filter_map(|v| match v {
                View::Text(t) => Some(t),
                View::Binary(_) => None,
            })
            .collect()
    }

    /// Mutation timeouts (D-058): the percent decoder steps over an escape (3 bytes) and
    /// over a plain byte (1), from the first byte on; a step that stands still or goes
    /// back never ends, so the run is bounded.
    #[test]
    fn percent_decoding_steps_over_escapes_and_plain_bytes() {
        crate::bounded::run(|| {
            // An escape at byte 0, then another right after it (byte 3).
            assert_eq!(texts("%41%42"), ["AB"]);
            // A plain byte after an escape, and before one.
            assert_eq!(texts("%41x"), ["Ax"]);
            assert_eq!(texts("x%41"), ["xA"]);
            // A `%` without two hex digits after it is a plain byte; the escape after it is not.
            assert_eq!(texts("%4G%41"), ["%4GA"]);
            assert_eq!(texts("%41%4"), ["A%4"]);
        });
    }

    #[test]
    fn decodes_base64_hex_entities_percent_escapes() {
        // "secret message here" in base64, built from pieces.
        let b64 = ["c2VjcmV0IG1l", "c3NhZ2UgaGVyZQ=="].concat();
        assert!(
            texts(&format!("x = \"{b64}\""))
                .iter()
                .any(|t| t.contains("secret message"))
        );
        let hex: String = "secret message"
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(texts(&hex).iter().any(|t| t == "secret message"));
        let xesc: String = "abcd".bytes().map(|b| format!("\\x{b:02x}")).collect();
        assert!(texts(&xesc).iter().any(|t| t == "abcd"));
        assert!(
            texts("[0x61, 0x62, 0x63, 0x64]")
                .iter()
                .any(|t| t == "abcd")
        );
        assert!(texts("[97, 98, 99, 100]").iter().any(|t| t == "abcd"));
        assert!(
            texts("a&#64;b&period;c &#x41;")
                .iter()
                .any(|t| t == "a@b.c A")
        );
        assert!(texts("a%40b%2Ec").iter().any(|t| t == "a@b.c"));
        assert!(texts("a\\u0040b").iter().any(|t| t == "a@b"));
        assert!(texts("a\\u{40}b").iter().any(|t| t == "a@b"));
        assert!(texts("nothing to decode here").is_empty());
    }

    #[test]
    fn base64_alignment_and_embedded_binary() {
        // Offset by one character: still decoded.
        let b64 = ["Xc2VjcmV0IG1l", "c3NhZ2UgaGVyZQ"].concat();
        assert!(texts(&b64).iter().any(|t| t.contains("secret message")));
        // A PNG signature in base64 is an embedded binary.
        let png = ["iVBORw0KGgo", "AAAANSUhEUgAAAAEAAAAB"].concat();
        assert!(
            decode_views(&png)
                .iter()
                .any(|v| matches!(v, View::Binary(b) if b.starts_with(b"\x89PNG")))
        );
        // A bare magic number (short byte array) is not an embedded file.
        assert!(decode_views("[0xFF, 0xD8, 0xFF, 0xE1]").is_empty());
        // Key material is no embedded file; its printable runs (here the
        // algorithm name) are text to scan (review-final F7).
        let v = decode_views("AAAAC3NzaC1lZDI1NTE5AAAAIOf3kQ9");
        assert!(
            !v.is_empty()
                && v.iter()
                    .all(|x| matches!(x, View::Text(t) if t == "ssh-ed25519")),
            "{}",
            v.len()
        );
        // Binary bytes around text: the runs, joined so no rule spans two.
        let wrapped = [
            &b"\xff\x00"[..],
            b"hello world",
            b"\x01",
            b"second run",
            b"\xfe",
        ]
        .concat();
        assert!(
            matches!(classify(wrapped), Some(View::Text(t)) if t == "hello world | second run")
        );
        assert!(classify(vec![0xff, 0, b'a', b'b', 1]).is_none());
        assert_eq!(base64_decode(b"YWJj").as_deref(), Some(&b"abc"[..]));
        assert_eq!(base64_decode(b"YW_-").map(|v| v.len()), Some(3));
        assert!(base64_decode(b"YW!j").is_none());
        assert!(hex_decode("abc").is_none());
        assert_eq!(
            base64_line("  QUJDREVGR0hJSktMTU5P==  ", true),
            Some("QUJDREVGR0hJSktMTU5P")
        );
        assert_eq!(base64_line("short", true), None);
        assert_eq!(base64_line("short==", false), Some("short"));
        assert_eq!(base64_line("not base64!", false), None);
    }

    #[test]
    fn container_magic_and_texty() {
        assert!(container_magic(&[0x1F, 0x8B, 8]));
        assert!(container_magic(b"PK\x03\x04rest"));
        assert!(container_magic(b"\0\0\0\x18ftypisom"));
        assert!(!container_magic(b"plain"));
        assert!(texty(b"abcd").is_some());
        assert!(texty(b"abc").is_none());
        assert!(texty(b"\x01\x02\x03\x04a").is_none());
    }

    // ---- wave-2 mutation-hardening tests ----

    fn folded(c: u32) -> String {
        fold(&char::from_u32(c).expect("scalar").to_string())
    }

    #[test]
    fn mathematical_letters_cycle_through_all_thirteen_alphabets() {
        // 0x1D400..=0x1D6A3: thirteen alphabets of A-Z then a-z.
        for i in 0..676u32 {
            let k = i % 52;
            let want = if k < 26 {
                b'A' + k as u8
            } else {
                b'a' + (k - 26) as u8
            };
            assert_eq!(
                folded(0x1D400 + i),
                char::from(want).to_string(),
                "offset {i}"
            );
        }
        // Just outside the block nothing is mapped.
        assert_eq!(folded(0x1D3FF), "\u{1D3FF}");
        assert_eq!(folded(0x1D6A4), "\u{1D6A4}");
    }

    #[test]
    fn digit_like_forms_fold_to_digits() {
        assert_eq!(folded(0x2070), "0");
        assert_eq!(folded(0x00B9), "1");
        assert_eq!(folded(0x00B2), "2");
        assert_eq!(folded(0x00B3), "3");
        for (i, d) in ("456789").chars().enumerate() {
            assert_eq!(folded(0x2074 + i as u32), d.to_string(), "superscript {d}");
        }
        for (i, d) in ("0123456789").chars().enumerate() {
            assert_eq!(folded(0x2080 + i as u32), d.to_string(), "subscript {d}");
        }
        for (i, d) in ("123456789").chars().enumerate() {
            assert_eq!(folded(0x2460 + i as u32), d.to_string(), "circled {d}");
        }
        assert_eq!(folded(0x24EA), "0");
        // Mathematical digits are decimal digits (Nd): every one of the five runs.
        for run in 0..5u32 {
            for d in 0..10u32 {
                assert_eq!(folded(0x1D7CE + run * 10 + d), d.to_string());
            }
        }
    }

    #[test]
    fn circled_letters_fold_to_letters() {
        for i in 0..26u32 {
            assert_eq!(folded(0x24B6 + i), char::from(b'A' + i as u8).to_string());
            assert_eq!(folded(0x24D0 + i), char::from(b'a' + i as u8).to_string());
        }
    }

    #[test]
    fn letterlike_symbols_fold_to_letters() {
        let table: [(&[u32], &str); 21] = [
            (&[0x2102, 0x212D], "C"),
            (&[0x210A], "g"),
            (&[0x210B, 0x210C, 0x210D], "H"),
            (&[0x210E, 0x210F], "h"),
            (&[0x2110, 0x2111], "I"),
            (&[0x2112], "L"),
            (&[0x2113], "l"),
            (&[0x2115], "N"),
            (&[0x2119], "P"),
            (&[0x211A], "Q"),
            (&[0x211B, 0x211C, 0x211D], "R"),
            (&[0x2124, 0x2128], "Z"),
            (&[0x212C], "B"),
            (&[0x212F], "e"),
            (&[0x2130], "E"),
            (&[0x2131], "F"),
            (&[0x2133], "M"),
            (&[0x2134], "o"),
            (&[0x2139], "i"),
            (&[0xFB00], "ff"),
            (&[0xFB01], "fi"),
        ];
        for (cs, want) in table {
            for &c in cs {
                assert_eq!(folded(c), want, "U+{c:04X}");
            }
        }
        assert_eq!(folded(0xFB02), "fl");
        assert_eq!(folded(0xFB03), "ffi");
        assert_eq!(folded(0xFB04), "ffl");
        assert_eq!(folded(0xFB05), "st");
        assert_eq!(folded(0xFB06), "st");
    }

    #[test]
    fn small_forms_and_leaders_fold_to_ascii_punctuation() {
        let table = [
            (0xFE50, ","),
            (0xFE52, "."),
            (0xFE55, ":"),
            (0xFE59, "("),
            (0xFE5A, ")"),
            (0xFE5F, "#"),
            (0xFE60, "&"),
            (0xFE62, "+"),
            (0xFE64, "<"),
            (0xFE65, ">"),
            (0xFE66, "="),
            (0xFE6B, "@"),
            (0x2024, "."),
            (0x2025, ".."),
            (0x2026, "..."),
        ];
        for (c, want) in table {
            assert_eq!(folded(c), want, "U+{c:04X}");
        }
    }

    #[test]
    fn named_html_entities_decode_to_their_character() {
        let table = [
            ("amp", "&"),
            ("lt", "<"),
            ("gt", ">"),
            ("quot", "\""),
            ("apos", "'"),
            ("nbsp", " "),
            ("commat", "@"),
            ("period", "."),
            ("colon", ":"),
            ("sol", "/"),
            ("hyphen", "-"),
            ("dash", "-"),
            ("lowbar", "_"),
            ("plus", "+"),
            ("num", "#"),
            ("lpar", "("),
            ("rpar", ")"),
            ("comma", ","),
            ("AMP", "&"),
        ];
        for (name, ch) in table {
            let got = texts(&format!("p&{name};q"));
            assert!(
                got.iter().any(|t| *t == format!("p{ch}q")),
                "&{name}; -> {got:?}"
            );
        }
        // Unknown names stay as written.
        assert!(texts("p&bogus;q").iter().any(|t| t == "p&bogus;q"));
    }

    #[test]
    fn junk_windows_slide_one_character_at_a_time() {
        // 25 junk characters (under 10% of a 256 window) at the very start, then clean text:
        // as the window slides past them the count must fall, never accumulate.
        let early = format!("{}{}", "\u{1}".repeat(25), "x".repeat(400));
        assert!(!not_text(&early));
        // The same junk in the middle and at the end.
        let mid = format!(
            "{}{}{}",
            "x".repeat(200),
            "\u{1}".repeat(25),
            "x".repeat(200)
        );
        assert!(!not_text(&mid));
        let end = format!("{}{}", "x".repeat(400), "\u{1}".repeat(25));
        assert!(!not_text(&end));
        // 26 in one window is over the limit (25.6), wherever the window falls.
        let over = format!(
            "{}{}{}",
            "x".repeat(100),
            "\u{1}".repeat(26),
            "x".repeat(300)
        );
        assert!(not_text(&over));
        let over_late = format!("{}{}", "x".repeat(300), "\u{1}".repeat(26));
        assert!(not_text(&over_late));
        // Two separate bursts, each under the limit, never share a window.
        let two = format!(
            "{}{}{}{}",
            "\u{1}".repeat(20),
            "x".repeat(400),
            "\u{1}".repeat(20),
            "x".repeat(10)
        );
        assert!(!not_text(&two));
        // Exactly 10% is allowed; one more is not (short text: the window is the whole text).
        assert!(!not_text("abcdefghi\u{1}"));
        assert!(not_text("abcdefgh\u{1}\u{1}"));
        assert!(!not_text(&format!(
            "{}{}",
            "x".repeat(90),
            "\u{1}".repeat(10)
        )));
        assert!(not_text(&format!(
            "{}{}",
            "x".repeat(89),
            "\u{1}".repeat(11)
        )));
    }

    fn utf16_bytes(s: &str, le: bool) -> Vec<u8> {
        s.encode_utf16()
            .flat_map(|u| if le { u.to_le_bytes() } else { u.to_be_bytes() })
            .collect()
    }

    fn utf32_bytes(s: &str, le: bool) -> Vec<u8> {
        s.chars()
            .flat_map(|c| {
                if le {
                    (c as u32).to_le_bytes()
                } else {
                    (c as u32).to_be_bytes()
                }
            })
            .collect()
    }

    fn wide_text(b: &[u8]) -> Option<String> {
        match decode_blob(b) {
            Blob::Wide { text, .. } => Some(text),
            _ => None,
        }
    }

    #[test]
    fn bomless_wide_text_is_detected_by_byte_pattern() {
        // An even character count keeps every length a multiple of four, so a UTF-16 text
        // must not be mistaken for UTF-32 and the other way round.
        for text in ["abcd", "abcdefgh", "hello wide world, ok"] {
            assert_eq!(
                wide_text(&utf16_bytes(text, true)).as_deref(),
                Some(text),
                "u16le {text}"
            );
            assert_eq!(
                wide_text(&utf16_bytes(text, false)).as_deref(),
                Some(text),
                "u16be {text}"
            );
            assert_eq!(
                wide_text(&utf32_bytes(text, true)).as_deref(),
                Some(text),
                "u32le {text}"
            );
            assert_eq!(
                wide_text(&utf32_bytes(text, false)).as_deref(),
                Some(text),
                "u32be {text}"
            );
        }
        // Eight bytes is the shortest blob that is looked at (UTF-16 of four characters,
        // UTF-32 of two).
        assert_eq!(utf16_bytes("abcd", true).len(), 8);
        assert_eq!(wide_text(&utf32_bytes("ab", true)).as_deref(), Some("ab"));
        assert_eq!(wide_text(&utf32_bytes("ab", false)).as_deref(), Some("ab"));
        // Seven bytes is not.
        assert!(wide_text(&utf16_bytes("abcd", true)[..7]).is_none());
    }

    #[test]
    fn near_misses_are_not_wide_text() {
        // Plain text with a single NUL whose length is a multiple of four is still UTF-8.
        let mut one_nul = "plain ascii text with a single nul byte in it"
            .repeat(2)
            .into_bytes();
        one_nul.truncate(64);
        one_nul[30] = 0;
        assert_eq!(one_nul.len() % 4, 0);
        assert!(matches!(decode_blob(&one_nul), Blob::Utf8(_)));
        // UTF-32 text with one stray byte appended no longer lines up: not wide.
        for le in [true, false] {
            let mut b = utf32_bytes("abcdefgh", le);
            b.push(b'x');
            assert!(wide_text(&b).is_none(), "u32 le={le}");
            assert!(matches!(decode_blob(&b), Blob::Undecodable { .. }));
        }
        // High bytes zero but the low byte of each unit is zero too: not text in either width.
        assert!(wide_text(&[0u8; 16]).is_none());
    }

    #[test]
    fn base64_groups_of_two_and_three_characters_decode() {
        assert_eq!(base64_decode(b"YQ").as_deref(), Some(&b"a"[..]));
        assert_eq!(base64_decode(b"YWI").as_deref(), Some(&b"ab"[..]));
        assert_eq!(base64_decode(b"YWJjZA").as_deref(), Some(&b"abcd"[..]));
        // A lone trailing character carries no whole byte and is dropped.
        assert_eq!(base64_decode(b"YWJjZ").as_deref(), Some(&b"abc"[..]));
        assert_eq!(base64_decode(b"").as_deref(), Some(&b""[..]));
        assert_eq!(base64_decode(b"Y").as_deref(), Some(&b""[..]));
    }
}
