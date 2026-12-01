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
