//! Synthetic leak values, made at run time.
//!
//! The zoo must hold a shape-valid VIN, a Luhn-valid number, an email and a
//! canary, but the repository may not (the privacy gate scans every tree).
//! So zoo files carry placeholders (`%%RINZLER:vin%%` ...) and the values
//! are built here, in the scratch copy only. Every value is synthetic:
//! - VIN: WMI `9ZZ` (no manufacturer), serial `000001`, check digit computed;
//! - card: prefix `9999` (not an issuer range), Luhn digit computed;
//! - email: under the TLD `zz` (an ISO user-assigned code, never delegated);
//! - canary: read from the scratch copy's own `privacy/canaries.txt`.

/// ISO 3779 check digit for 17 uppercase VIN characters.
pub fn vin_check_digit(vin: &[u8]) -> Option<u8> {
    const W: [u32; 17] = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2];
    if vin.len() != 17 {
        return None;
    }
    let mut sum = 0;
    for (i, &b) in vin.iter().enumerate() {
        let v = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'A'..=b'H' => u32::from(b - b'A') + 1,
            b'J'..=b'N' => u32::from(b - b'J') + 1,
            b'P' => 7,
            b'R' => 9,
            b'S'..=b'Z' => u32::from(b - b'S') + 2,
            _ => return None,
        };
        sum += v * W[i];
    }
    Some(match sum % 11 {
        10 => b'X',
        n => b'0' + n as u8,
    })
}

/// A synthetic VIN whose check digit is valid (position 9).
pub fn vin() -> String {
    // Built from parts so this source file never holds a 17-character VIN.
    let mut v: Vec<u8> = [&b"9ZZ"[..], b"ZZ0", b"00", b"0", b"ZZ", b"000001"].concat();
    let d = vin_check_digit(&v).expect("static VIN characters are valid");
    v[8] = d;
    String::from_utf8(v).expect("ascii")
}

/// Luhn check: true when the digit string is valid.
pub fn luhn_ok(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, &x) in digits.iter().rev().enumerate() {
        let mut v = u32::from(x);
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    !digits.is_empty() && sum.is_multiple_of(10)
}

/// A 16-digit synthetic number (prefix 9999) with a valid Luhn digit,
/// written in groups of four.
pub fn luhn_number() -> String {
    let mut d: Vec<u8> = vec![9, 9, 9, 9, 0, 0, 0, 0, 4, 2, 4, 2, 0, 0, 0];
    let check = (0..10u8)
        .find(|c| {
            let mut t = d.clone();
            t.push(*c);
            luhn_ok(&t)
        })
        .expect("one Luhn digit always fits");
    d.push(check);
    d.chunks(4)
        .map(|c| c.iter().map(|x| char::from(b'0' + x)).collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A synthetic email under a TLD that is never delegated.
pub fn email() -> String {
    // Joined at run time so this file holds no address.
    ["rinzler.zoo", "synthetic-mail.zz"].join("@")
}

/// The canary with a zero-width space after its fourth character (PG-05).
pub fn canary_zero_width(canary: &str) -> String {
    let mut s = String::new();
    for (i, c) in canary.chars().enumerate() {
        if i == 4 {
            s.push('\u{200B}');
        }
        s.push(c);
    }
    s
}

/// The canary in standard base64 (PG-01).
pub fn canary_base64(canary: &str) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in canary.as_bytes().chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, &x)| a | (u32::from(x) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= c.len() {
                s.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// Byte values that are not UTF-8 text, so a patch (a Rust string) cannot hold
/// them: the patch carries a private-use sentinel that `apply` swaps for the bytes.
/// None of them holds a newline or carriage return byte (they sit inside one patch line).
pub fn byte_var(name: &str) -> Option<Vec<u8>> {
    match name {
        // UTF-16LE text with a BOM and a non-ASCII letter (invalid as UTF-8).
        "utf16-notes" => {
            let mut v = vec![0xFF, 0xFE];
            v.extend(
                "caf\u{e9} notes, see below: "
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes),
            );
            Some(v)
        }
        // A UTF-16 BOM, then a gzip stream (header + deflate-looking bytes).
        "gzip-utf16" => {
            let mut v = vec![0xFF, 0xFE, 0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
            v.extend((0u8..48).map(|i| i.wrapping_mul(29).wrapping_add(0x41) | 0x80));
            v.extend([
                0x2B, 0x49, 0x2D, 0x2E, 0x01, 0x00, 0x0C, 0x7E, 0x7F, 0xD8, 0x04, 0, 0, 0,
            ]);
            Some(v)
        }
        // UTF-16 prose, then a gzip header and control-heavy units: about 1.5% of
        // the whole file is control characters, nearly all of one window.
        "diluted-gzip" => {
            let mut v = vec![0xFF, 0xFE];
            let prose = "Meeting notes, nothing to see here, just ordinary words. ".repeat(40);
            v.extend(prose.encode_utf16().flat_map(u16::to_le_bytes));
            v.extend([0x1F, 0x8B, 0x08, 0x00]);
            v.extend([0x03u8, 0x00, 0x11, 0x00].repeat(16));
            Some(v)
        }
        _ => None,
    }
}

/// Sentinel standing for a `byte_var` inside the filled patch text.
pub fn byte_sentinel(name: &str) -> String {
    format!("\u{E000}{name}\u{E000}")
}

/// Replace every byte sentinel in `text` with its bytes.
pub fn expand_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('\u{E000}') {
        out.extend(&rest.as_bytes()[..i]);
        let after = &rest[i + 3..];
        match after
            .find('\u{E000}')
            .and_then(|j| byte_var(&after[..j]).map(|b| (j, b)))
        {
            Some((j, b)) => {
                out.extend(b);
                rest = &after[j + 3..];
            }
            None => {
                out.extend("\u{E000}".as_bytes());
                rest = after;
            }
        }
    }
    out.extend(rest.as_bytes());
    out
}

/// The first canary value in a `privacy/canaries.txt` text.
pub fn first_canary(canaries_txt: &str) -> Option<String> {
    canaries_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .find_map(|l| l.split_whitespace().nth(1).map(str::to_string))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vin_is_shape_valid_and_flagged_by_privacy_gate() {
        let v = vin();
        assert_eq!(v.len(), 17);
        assert!(privacy_gate::rules::vin_valid(&v));
        assert!(privacy_gate::rules::scan_line(&format!("car {v} here")).contains(&"vin"));
    }

    #[test]
    fn check_digit_matches_privacy_gate() {
        let v = vin();
        assert_eq!(
            vin_check_digit(v.as_bytes()).map(char::from),
            privacy_gate::rules::vin_check_digit(v.as_bytes())
        );
    }

    #[test]
    fn luhn_number_is_flagged() {
        let n = luhn_number();
        let digits: Vec<u8> = n
            .bytes()
            .filter(u8::is_ascii_digit)
            .map(|b| b - b'0')
            .collect();
        assert_eq!(digits.len(), 16);
        assert!(luhn_ok(&digits));
        assert!(privacy_gate::rules::luhn(&digits));
        assert!(privacy_gate::rules::scan_line(&format!("pay {n} now")).contains(&"card"));
    }

    #[test]
    fn luhn_rejects_a_changed_digit() {
        let n = luhn_number();
        let mut digits: Vec<u8> = n
            .bytes()
            .filter(u8::is_ascii_digit)
            .map(|b| b - b'0')
            .collect();
        digits[15] = (digits[15] + 1) % 10;
        assert!(!luhn_ok(&digits));
    }

    #[test]
    fn email_is_flagged() {
        let e = email();
        assert!(privacy_gate::rules::scan_line(&format!("mail {e} today")).contains(&"email"));
    }

    #[test]
    fn hidden_canaries_are_hidden_and_still_flagged() {
        let c = "GATE-TEST-VALUE-0001";
        let zw = canary_zero_width(c);
        assert!(!zw.contains(c) && zw.replace('\u{200B}', "") == c);
        assert_eq!(canary_base64("abc"), "YWJj");
        assert_eq!(canary_base64("ab"), "YWI=");
        assert_eq!(canary_base64("a"), "YQ==");
        let b = canary_base64(c);
        assert!(!b.contains(c));
        assert_eq!(
            privacy_gate::text::base64_decode(b.trim_end_matches('=').as_bytes()).as_deref(),
            Some(c.as_bytes())
        );
        assert_eq!(privacy_gate::text::fold(&zw), c);
    }

    #[test]
    fn byte_vars_expand_and_hold_no_line_breaks() {
        for n in ["utf16-notes", "gzip-utf16", "diluted-gzip"] {
            let b = byte_var(n).unwrap();
            assert!(!b.contains(&b'\n') && !b.contains(&b'\r'), "{n}");
            assert!(std::str::from_utf8(&b).is_err(), "{n} must not be UTF-8");
            let t = format!("a{}b", byte_sentinel(n));
            assert_eq!(expand_bytes(&t), [b"a".as_slice(), &b, b"b"].concat());
        }
        assert!(byte_var("nope").is_none());
        assert_eq!(
            expand_bytes("x\u{E000}nope\u{E000}y"),
            "x\u{E000}nope\u{E000}y".as_bytes()
        );
        for n in ["gzip-utf16", "diluted-gzip"] {
            assert!(matches!(
                privacy_gate::text::decode_blob(&byte_var(n).unwrap()),
                privacy_gate::text::Blob::Undecodable { .. }
            ));
        }
    }

    #[test]
    fn first_canary_skips_comments() {
        let t = "# comment\n\nchan-a    VALUE-ONE\nchan-b VALUE-TWO\n";
        assert_eq!(first_canary(t).as_deref(), Some("VALUE-ONE"));
        assert_eq!(first_canary("# only\n"), None);
    }

    #[test]
    fn real_canary_file_has_a_canary() {
        let t = include_str!("../../../privacy/canaries.txt");
        assert!(first_canary(t).is_some());
    }
}
