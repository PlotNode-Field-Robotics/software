//! Small helpers: hashing, hex, UTC timestamps, randomness.

use sha2::{Digest, Sha256};

pub fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

/// `sha256:<64 hex>` of `data`.
pub fn sha256_tag(data: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(data)))
}

/// Plain 64-hex sha256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_sha256_tag(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| is_hex(h, 64))
}

/// A full lowercase 40-hex git commit id.
pub fn is_commit(s: &str) -> bool {
    is_hex(s, 40)
}

/// Parse exactly `YYYY-MM-DDTHH:MM:SSZ` into Unix seconds (fail closed).
pub fn parse_utc(s: &str) -> Result<i64, String> {
    let b = s.as_bytes();
    let bad = || format!("bad timestamp (want YYYY-MM-DDTHH:MM:SSZ): {s:?}");
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(bad());
    }
    let num = |r: std::ops::Range<usize>| -> Result<i64, String> {
        let part = &s[r];
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse::<i64>().map_err(|_| bad())
        } else {
            Err(bad())
        }
    };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let dim = match mo {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=12).contains(&mo) || d < 1 || d > dim || h > 23 || mi > 59 || se > 59 {
        return Err(bad());
    }
    Ok(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// Unix seconds -> `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_utc(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

// Howard Hinnant's civil-date algorithms (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Current Unix time in seconds.
pub fn now_unix() -> Result<i64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| "system clock is before 1970".to_string())
}

/// 16 random bytes from the OS (`/dev/urandom` exists on macOS and Linux),
/// as 32 hex characters.
pub fn random_nonce() -> Result<String, String> {
    use std::io::Read;
    let mut buf = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    if buf.iter().all(|&b| b == 0) {
        return Err("random source returned all zeros".into());
    }
    Ok(hex(&buf))
}

/// 32 random bytes from the OS as 64 hex: a secret salt.
pub fn random_salt() -> Result<String, String> {
    use std::io::Read;
    let mut buf = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    if buf.iter().all(|&b| b == 0) {
        return Err("random source returned all zeros".into());
    }
    Ok(hex(&buf))
}

/// Characters that must never reach a terminal or a log raw: C0 and C1
/// controls and DEL (`char::is_control`), bidirectional controls
/// (U+061C, U+200E/F, U+202A–202E, U+2066–2069), zero-width and other
/// invisible or format characters (U+00AD, U+034F, U+0600–0605, U+06DD,
/// U+070F, U+115F/1160, U+17B4/17B5, U+180B–180F, U+200B–200D, U+2028/2029,
/// U+2060–206F, U+3164, U+FE00–FE0F, U+FEFF, U+FFA0, U+FFF0–FFFB,
/// U+13430–1343F, U+1D173–1D17A, U+E0000–E0FFF).
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// Combining marks (the combining-diacritics blocks U+0300–036F,
/// U+0483–0489, U+1AB0–1AFF, U+1DC0–1DFF, U+20D0–20FF, U+FE20–FE2F). A run
/// of them can stack over neighbouring lines, so [`escape`] keeps at most
/// [`MAX_COMBINING`] in a row.
pub fn is_combining(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}'
            | '\u{0483}'..='\u{0489}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

/// Longest run of combining marks [`escape`] leaves as is.
pub const MAX_COMBINING: usize = 2;

/// Make untrusted text visible and inert: every [`is_unsafe_char`], and
/// every combining mark past the [`MAX_COMBINING`]th in a row, becomes
/// `\xNN` (below U+0100) or `\u{NNNN}`. Everything else (printable ASCII,
/// ordinary Unicode, backslashes) is kept, so escaping twice changes nothing
/// (an error that already carries an escaped path is not mangled). Literal
/// text `\x1b` therefore looks like an escaped ESC: both are inert, and the
/// card's `!!! CONTROL CHARS IN` line tells real ones apart.
pub fn escape(s: &str) -> String {
    use std::fmt::Write;
    let mut o = String::with_capacity(s.len());
    let mut run = 0;
    for c in s.chars() {
        run = if is_combining(c) { run + 1 } else { 0 };
        if is_unsafe_char(c) || run > MAX_COMBINING {
            // U+0000..=U+00FF fit a byte: `\xNN`; the rest `\u{NNNN}`.
            if let Ok(b) = u8::try_from(c) {
                let _ = write!(o, "\\x{b:02x}");
            } else {
                let _ = write!(o, "\\u{{{:04x}}}", u32::from(c));
            }
        } else {
            o.push(c);
        }
    }
    o
}

/// True when [`escape`] would change `s`.
pub fn needs_escape(s: &str) -> bool {
    let mut run = 0;
    s.chars().any(|c| {
        run = if is_combining(c) { run + 1 } else { 0 };
        is_unsafe_char(c) || run > MAX_COMBINING
    })
}

/// [`escape`], cut to at most `max` input characters (`…` marks a cut).
pub fn escape_max(s: &str, max: usize) -> String {
    let mut t = escape(&s.chars().take(max).collect::<String>());
    if s.chars().count() > max {
        t.push('…');
    }
    t
}

/// Make untrusted text safe for one log line: control, bidirectional and
/// invisible characters ([`is_unsafe_char`]) become `?`.
pub fn clean(s: &str, max: usize) -> String {
    let mut t: String = s
        .chars()
        .take(max)
        .map(|c| if is_unsafe_char(c) { '?' } else { c })
        .collect();
    if s.chars().count() > max {
        t.push('…');
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_round_trip() {
        for t in [0, 951_868_800, 1_796_119_205, 1_709_251_199, 4_102_444_800] {
            assert_eq!(parse_utc(&format_utc(t)).unwrap(), t);
        }
        assert_eq!(format_utc(1_796_119_205), "2026-12-01T10:00:05Z");
        assert!(parse_utc("2026-12-01T10:00:05+00:00").is_err());
        assert!(parse_utc("2025-02-29T00:00:00Z").is_err());
    }

    #[test]
    fn hashing_and_hex() {
        assert_eq!(hex(&[0, 15, 255]), "000fff");
        assert_eq!(
            sha256_tag(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(is_sha256_tag(&sha256_tag(b"x")));
        assert!(!is_sha256_tag("sha256:XYZ"));
        assert!(is_commit("0123456789abcdef0123456789abcdef01234567"));
        assert!(!is_commit("0123456789ABCDEF0123456789abcdef01234567"));
    }

    #[test]
    fn nonce_is_random_hex() {
        let a = random_nonce().unwrap();
        let b = random_nonce().unwrap();
        assert!(is_hex(&a, 32) && is_hex(&b, 32));
        assert_ne!(a, b);
    }

    #[test]
    fn salt_is_32_random_bytes_as_hex() {
        let a = random_salt().unwrap();
        let b = random_salt().unwrap();
        assert!(is_hex(&a, 64) && is_hex(&b, 64));
        assert_ne!(a, b);
    }

    #[test]
    fn clean_strips_controls() {
        assert_eq!(clean("a\n::error::b", 50), "a?::error::b");
        assert_eq!(clean("abcdef", 3), "abc…");
        assert_eq!(clean("a\u{202e}b\u{200b}c", 50), "a?b?c");
    }

    #[test]
    fn escape_spells_byte_chars_as_x_and_wider_ones_as_u() {
        // Up to U+00FF: two hex digits; from U+0100 on: braces, at least four.
        assert_eq!(escape("\u{0}"), "\\x00");
        assert_eq!(escape("\u{9f}"), "\\x9f");
        assert_eq!(escape("\u{ad}"), "\\xad");
        assert_eq!(escape("\u{34f}"), "\\u{034f}");
        assert_eq!(escape("\u{e0001}"), "\\u{e0001}");
        // U+0100 and U+00FF themselves are ordinary letters: kept as they are.
        assert_eq!(escape("\u{ff}\u{100}"), "\u{ff}\u{100}");
    }

    #[test]
    fn escape_makes_every_unsafe_char_visible() {
        assert_eq!(
            escape("\u{1b}[2J\r\t\u{7f}\u{85}\u{9b}"),
            "\\x1b[2J\\x0d\\x09\\x7f\\x85\\x9b"
        );
        assert_eq!(
            escape("a\u{202e}b\u{2066}c\u{2069}d\u{200b}e\u{feff}f\u{e0041}"),
            "a\\u{202e}b\\u{2066}c\\u{2069}d\\u{200b}e\\u{feff}f\\u{e0041}"
        );
        // Idempotent: escaping an escaped text changes nothing.
        let once = escape("\u{1b}[2J\u{202e}");
        assert_eq!(escape(&once), once);
        // Ordinary text, including non-ASCII letters, is unchanged.
        assert_eq!(escape("café — ok"), "café — ok");
        for c in [
            '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{2067}', '\u{2068}', '\u{200c}',
            '\u{200d}', '\u{2060}', '\u{0}', '\u{1f}', '\u{80}', '\u{9f}',
        ] {
            let e = escape(&c.to_string());
            assert!(
                e.starts_with('\\') && e.chars().all(|x| x.is_ascii_graphic()),
                "{e}"
            );
        }
        assert_eq!(escape_max("ab\u{1b}cd", 3), "ab\\x1b…");
        // More format characters (review 2, P4 item 7).
        for c in [
            '\u{0600}',
            '\u{0605}',
            '\u{06dd}',
            '\u{070f}',
            '\u{13430}',
            '\u{1343f}',
            '\u{1d173}',
            '\u{1d17a}',
        ] {
            let e = escape(&c.to_string());
            assert_eq!(e, format!("\\u{{{:04x}}}", c as u32));
            assert!(needs_escape(&c.to_string()));
        }
        // Combining marks: two in a row are kept, the rest are escaped.
        assert_eq!(escape("e\u{301}\u{302}"), "e\u{301}\u{302}");
        assert_eq!(
            escape("e\u{301}\u{302}\u{303}\u{304}x\u{301}"),
            "e\u{301}\u{302}\\u{0303}\\u{0304}x\u{301}"
        );
        let zalgo = format!("a{}", "\u{0336}".repeat(40));
        assert_eq!(escape(&escape(&zalgo)), escape(&zalgo));
        assert!(
            needs_escape(&zalgo) && !needs_escape("e\u{301}\u{302}") && !needs_escape("a\\x1b")
        );
    }

    #[test]
    fn known_dates_both_directions() {
        for (t, text) in [
            (-62_167_219_200, "0000-01-01T00:00:00Z"),
            (-62_162_035_200, "0000-03-01T00:00:00Z"),
            (-2_203_891_200, "1900-03-01T00:00:00Z"),
            (-86_400, "1969-12-31T00:00:00Z"),
            (-1, "1969-12-31T23:59:59Z"),
            (0, "1970-01-01T00:00:00Z"),
            (86_399, "1970-01-01T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_709_164_800, "2024-02-29T00:00:00Z"),
            (1_796_119_205, "2026-12-01T10:00:05Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (253_402_300_799, "9999-12-31T23:59:59Z"),
        ] {
            assert_eq!(format_utc(t), text);
            assert_eq!(parse_utc(text), Ok(t), "{text}");
        }
        // 1900 and 2100 are not leap years
        assert_eq!(
            parse_utc("1900-03-01T00:00:00Z").unwrap() - parse_utc("1900-02-28T00:00:00Z").unwrap(),
            86_400
        );
        assert_eq!(
            parse_utc("2100-03-01T00:00:00Z").unwrap() - parse_utc("2100-02-28T00:00:00Z").unwrap(),
            86_400
        );
        assert_eq!(
            parse_utc("2000-03-01T00:00:00Z").unwrap() - parse_utc("2000-02-28T00:00:00Z").unwrap(),
            2 * 86_400
        );
        // every day round-trips across a few years around the epoch and a leap day
        for day in (-800..800).chain(11_000..11_800) {
            let t = day * 86_400 + 12_345;
            assert_eq!(parse_utc(&format_utc(t)), Ok(t));
        }
    }

    #[test]
    fn month_lengths_and_leap_years() {
        for (y, m, last) in [
            (2023, 1, 31),
            (2023, 2, 28),
            (2024, 2, 29),
            (1900, 2, 28),
            (2000, 2, 29),
            (2100, 2, 28),
            (2023, 3, 31),
            (2023, 4, 30),
            (2023, 5, 31),
            (2023, 6, 30),
            (2023, 7, 31),
            (2023, 8, 31),
            (2023, 9, 30),
            (2023, 10, 31),
            (2023, 11, 30),
            (2023, 12, 31),
        ] {
            let ok = format!("{y:04}-{m:02}-{last:02}T00:00:00Z");
            let over = format!("{y:04}-{m:02}-{:02}T00:00:00Z", last + 1);
            assert!(parse_utc(&ok).is_ok(), "{ok}");
            assert!(parse_utc(&over).is_err(), "{over}");
        }
        // 2024 leap (div by 4), 1900 not (div by 100), 2000 leap (div by 400)
        assert!(parse_utc("2024-02-29T00:00:00Z").is_ok());
        assert!(parse_utc("2023-02-29T00:00:00Z").is_err());
        assert!(parse_utc("1900-02-29T00:00:00Z").is_err());
        assert!(parse_utc("2000-02-29T00:00:00Z").is_ok());
        assert!(parse_utc("2100-02-29T00:00:00Z").is_err());
        assert!(parse_utc("2400-02-29T00:00:00Z").is_ok());
        assert!(parse_utc("2026-02-29T00:00:00Z").is_err());
    }

    #[test]
    fn field_ranges() {
        for ok in [
            "2026-01-01T00:00:00Z",
            "2026-12-31T23:59:59Z",
            "2026-06-15T12:30:30Z",
        ] {
            assert!(parse_utc(ok).is_ok(), "{ok}");
        }
        for bad in [
            "2026-00-10T00:00:00Z",
            "2026-13-10T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T99:00:00Z",
        ] {
            assert!(parse_utc(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn shape_is_checked_at_every_separator_and_length() {
        let ok = "2026-12-01T10:00:05Z";
        assert!(parse_utc(ok).is_ok());
        // each fixed character, replaced on its own
        for (i, ch) in [
            (4, '/'),
            (7, '/'),
            (10, ' '),
            (13, '.'),
            (16, '.'),
            (19, 'z'),
        ] {
            let mut s = ok.to_string();
            s.replace_range(i..i + 1, &ch.to_string());
            assert!(parse_utc(&s).is_err(), "{s}");
        }
        // length
        assert!(parse_utc("").is_err());
        assert!(parse_utc("2026-12-01T10:00:05").is_err());
        assert!(parse_utc("2026-12-01T10:00:05ZZ").is_err());
        assert!(parse_utc(" 2026-12-01T10:00:0Z").is_err());
        // digits only: a sign or a letter in any field is refused
        for bad in [
            "+026-12-01T10:00:05Z",
            "2026-+2-01T10:00:05Z",
            "2026-12-0aT10:00:05Z",
            "2026-12-01T1x:00:05Z",
            "2026-12-01T10:-0:05Z",
            "2026-12-01T10:00:0 Z",
        ] {
            assert!(parse_utc(bad).is_err(), "{bad}");
        }
        // the error names the input
        assert!(parse_utc("nope").unwrap_err().contains("\"nope\""));
    }

    #[test]
    fn clean_length_boundary() {
        assert_eq!(clean("abc", 3), "abc");
        assert_eq!(clean("abcd", 3), "abc\u{2026}");
        assert_eq!(clean("", 0), "");
        assert_eq!(clean("a", 0), "\u{2026}");
        // counts characters, not bytes
        assert_eq!(clean("\u{e9}\u{e9}\u{e9}", 3), "\u{e9}\u{e9}\u{e9}");
        assert_eq!(
            clean("\u{e9}\u{e9}\u{e9}\u{e9}", 3),
            "\u{e9}\u{e9}\u{e9}\u{2026}"
        );
        assert_eq!(clean("a\tb\r\n\u{7f}", 10), "a?b???");
    }

    #[test]
    fn now_is_the_system_clock() {
        let sys = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let n = now_unix().unwrap();
        assert!((n - sys).abs() <= 5, "{n} vs {sys}");
        assert!(n > 1_796_000_000);
    }
}
