//! Synthetic leak values, made at run time.
//!
//! The zoo must hold a shape-valid VIN, a Luhn-valid number, an email and a
//! canary, but the repository may not (the privacy gate scans every tree).
//! So zoo files carry placeholders (`%%RINZLER:vin%%` ...) and the values
//! are built here, in the scratch copy only. Every value is synthetic:
//! - VIN: WMI `9ZZ` (no manufacturer), serial `000001`, check digit computed;
//! - card: prefix `9999` (not an issuer range), Luhn digit computed;
//! - email: under the TLD `zz` (an ISO user-assigned code, never delegated);
//! - IPv4: in 198.18/15 (benchmarking, not globally reachable);
//! - canary: read from the scratch copy's own `privacy/canaries.txt`.
//!
//! Disguised forms of these values (`disguise_vars`) are built here too: once
//! the gate sees through a disguise, the disguised form is a leak as well.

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
            if v >= 10 {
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

/// The synthetic VIN with one letter swapped for a Greek lookalike (the gate folds it back).
pub fn vin_lookalike() -> String {
    vin().replacen('Z', "\u{0396}", 1)
}

/// The synthetic VIN with a hyphen after its third character.
pub fn vin_hyphen() -> String {
    let v = vin();
    format!("{}-{}", &v[..3], &v[3..])
}

/// The synthetic card number with middle dots between its groups.
pub fn luhn_dots() -> String {
    luhn_number().replace(' ', "\u{00B7}")
}

/// The first two groups of the synthetic card number (the other two are `luhn_tail`;
/// patches put them on adjacent lines).
pub fn luhn_head() -> String {
    luhn_number()[..9].to_string()
}

/// The last two groups of the synthetic card number.
pub fn luhn_tail() -> String {
    luhn_number()[10..].to_string()
}

/// The synthetic email with bracketed at/dot words.
pub fn email_brackets() -> String {
    ["rinzler.zoo", " [at] ", "synthetic-mail", " [dot] ", "zz"].concat()
}

/// A private address (a network layout hint) as two quoted pieces joined in code.
pub fn ip_concat() -> String {
    format!("\"{}.\" + \"{}\"", "10.20", "30.40")
}

/// A GitHub-token-shaped string that is not a credential: prefix plus 36 filler characters.
pub fn token_gh() -> String {
    ["gh", "p_", &"a1".repeat(18)].concat()
}

/// A synthetic IPv4 address in 198.18/15, the benchmarking block
/// (RFC 2544, RFC 6890: special-purpose, not globally reachable, assigned to
/// nobody). The documentation blocks (192.0.2.0/24 ...) cannot be used: the
/// gate allows them. This block it flags under its public `ipv4` rule.
/// The last two octets keep the address's decimal form (`ipv4_decimal`) out
/// of the phone rule: its middle three digits are a service code (N11).
pub fn ipv4() -> String {
    // Built from octets so this file holds no dotted address.
    IPV4_OCTETS.map(|o| o.to_string()).join(".")
}

const IPV4_OCTETS: [u8; 4] = [198, 18, 200, 1];

/// The `ipv4` address as its single 32-bit decimal number.
pub fn ipv4_decimal() -> String {
    u32::from_be_bytes(IPV4_OCTETS).to_string()
}

/// The `ipv4` address as two quoted pieces joined with ` + ` (split after its
/// sixth character), as a string concatenation in code.
pub fn ipv4_joined() -> String {
    let v = ipv4();
    let (a, b) = v.split_at(6);
    format!("\"{a}\" + \"{b}\"")
}

/// The `ipv4` address with the letter `v` glued in front.
pub fn ipv4_prefixed() -> String {
    format!("v{}", ipv4())
}

/// The `luhn_number` with a middle dot (U+00B7) between its groups instead of a space.
pub fn luhn_middot() -> String {
    luhn_number().replace(' ', "\u{B7}")
}

/// The `luhn_number` broken over two lines: its first nine characters and a
/// backslash (a line continuation), then the rest on the next line. Two values,
/// one per patch line, so no placeholder holds a newline.
pub fn luhn_split() -> (String, String) {
    let n = luhn_number();
    let (a, b) = n.split_at(9);
    (format!("{a}\\"), b.to_string())
}

/// The `vin` with its first letter that has a lookalike swapped for it:
/// Cyrillic for the letters Cyrillic has, Greek capital zeta for `Z` (Cyrillic
/// has none, and the synthetic VIN's letters are all `Z`).
pub fn vin_zeta() -> String {
    const LOOK: [(char, char); 12] = [
        ('A', '\u{410}'),
        ('B', '\u{412}'),
        ('C', '\u{421}'),
        ('E', '\u{415}'),
        ('H', '\u{41D}'),
        ('K', '\u{41A}'),
        ('M', '\u{41C}'),
        ('O', '\u{41E}'),
        ('P', '\u{420}'),
        ('T', '\u{422}'),
        ('X', '\u{425}'),
        ('Z', '\u{396}'),
    ];
    let v = vin();
    let mut swapped = false;
    v.chars()
        .map(|c| match LOOK.iter().find(|(l, _)| *l == c) {
            Some((_, g)) if !swapped => {
                swapped = true;
                *g
            }
            _ => c,
        })
        .collect()
}

/// The `vin` with a hyphen after its eighth character.
pub fn vin_hyphen_8() -> String {
    let v = vin();
    let (a, b) = v.split_at(8);
    format!("{a}-{b}")
}

/// The `email` spelled out: `@` as ` [at] `, every `.` as ` (dot) `.
pub fn email_spoken() -> String {
    email().replace('@', " [at] ").replace('.', " (dot) ")
}

/// The disguised forms, by placeholder name. Each is one of the plain values
/// above written so that a reader still recovers it exactly (see the tests).
pub fn disguise_vars() -> Vec<(&'static str, String)> {
    let (line1, line2) = luhn_split();
    vec![
        ("ipv4-decimal", ipv4_decimal()),
        ("ipv4-joined", ipv4_joined()),
        ("ipv4-prefixed", ipv4_prefixed()),
        ("luhn-middot", luhn_middot()),
        ("luhn-line1", line1),
        ("luhn-line2", line2),
        ("vin-zeta", vin_zeta()),
        ("vin-hyphen-8", vin_hyphen_8()),
        ("email-spoken", email_spoken()),
    ]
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
        // The chunk's bytes as the top three bytes of a 24-bit group.
        let mut b = [0u8; 4];
        b[1..=c.len()].copy_from_slice(c);
        let n = u32::from_be_bytes(b);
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

    fn gate_rules(text: &str) -> Vec<&'static str> {
        use privacy_gate::{allow::Config, matchers::Matchers, scan::Scanner};
        let mut s = Scanner::new(Config::default(), Matchers::from_parts(vec![], &[]));
        s.scan_text("t", text, false, true);
        let mut r: Vec<&'static str> = s.finish(false).0.iter().map(|f| f.rule).collect();
        r.sort_unstable();
        r.dedup();
        r
    }

    #[test]
    fn disguised_values_are_flagged_for_their_own_rule() {
        let vin_rule = vec!["vin"];
        assert_ne!(vin_lookalike(), vin());
        assert!(!vin_lookalike().is_ascii());
        assert_eq!(gate_rules(&format!("v {}", vin_lookalike())), vin_rule);
        assert!(vin_hyphen().contains('-') && vin_hyphen().replace('-', "") == vin());
        assert_eq!(gate_rules(&format!("v {}", vin_hyphen())), vin_rule);
        assert!(luhn_dots().contains('\u{00B7}') && !luhn_dots().contains(' '));
        assert_eq!(gate_rules(&format!("c {}", luhn_dots())), vec!["card"]);
        assert_eq!(luhn_head().len(), 9);
        assert_eq!(luhn_tail().len(), 9);
        assert_eq!(gate_rules(&luhn_head()), Vec::<&str>::new());
        assert_eq!(gate_rules(&luhn_tail()), Vec::<&str>::new());
        assert_eq!(
            gate_rules(&format!("// {}\n// {}\n", luhn_head(), luhn_tail())),
            vec!["card"]
        );
        assert_eq!(
            gate_rules(&format!("m {}", email_brackets())),
            vec!["email"]
        );
        assert_eq!(
            gate_rules(&format!("h = {}", ip_concat())),
            vec!["ipv4-private"]
        );
        assert_eq!(token_gh().len(), 40);
        assert_eq!(
            gate_rules(&format!("t = {}", token_gh())),
            vec!["secret-token"]
        );
    }

    #[test]
    fn email_is_flagged() {
        let e = email();
        assert!(privacy_gate::rules::scan_line(&format!("mail {e} today")).contains(&"email"));
    }

    #[test]
    fn ipv4_is_reserved_and_flagged() {
        let v = ipv4();
        let a: std::net::Ipv4Addr = v.parse().unwrap();
        // 198.18/15: the benchmarking block, not globally reachable.
        assert_eq!(a.octets()[0], 198);
        assert!((18..=19).contains(&a.octets()[1]));
        assert!(matches!(
            privacy_gate::rules::ipv4_class(a.octets()),
            privacy_gate::rules::V4::Public
        ));
        assert_eq!(
            privacy_gate::rules::scan_line(&format!("host {v} here")),
            vec!["ipv4"]
        );
    }

    #[test]
    fn ipv4_disguises_reverse_to_the_plain_value() {
        let v = ipv4();
        assert!(privacy_gate::rules::scan_line(&format!("host: {v}")).contains(&"ipv4"));
        let n = ipv4_decimal();
        assert!(n.bytes().all(|b| b.is_ascii_digit()));
        let back = std::net::Ipv4Addr::from(n.parse::<u32>().unwrap());
        assert_eq!(back.to_string(), v);
        // The decimal form must trip the `ipv4` rule and no other (a catch for the wrong
        // reason would be a runner error); it is flagged after an address word.
        assert_eq!(
            privacy_gate::rules::scan_line(&format!("host: {n}")),
            vec!["ipv4"]
        );

        let j = ipv4_joined();
        assert!(!j.contains(&v));
        let inner = j
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap();
        let (a, b) = inner.split_once("\" + \"").unwrap();
        assert_eq!(a.len(), 6);
        assert_eq!(format!("{a}{b}"), v);

        let p = ipv4_prefixed();
        assert_eq!(p.strip_prefix('v'), Some(v.as_str()));
        assert_eq!(
            privacy_gate::rules::scan_line(&format!("tag {p} here")),
            vec!["ipv4"]
        );
    }

    #[test]
    fn luhn_disguises_reverse_to_the_plain_value() {
        let n = luhn_number();
        assert!(privacy_gate::rules::scan_line(&format!("card: {n}")).contains(&"card"));
        let m = luhn_middot();
        assert!(!m.contains(&n) && !m.contains(' '));
        assert_eq!(m.matches('\u{B7}').count(), 3);
        assert_eq!(m.replace('\u{B7}', " "), n);

        let (a, b) = luhn_split();
        assert!(!a.contains('\n') && !b.contains('\n') && !a.contains('\r') && !b.contains('\r'));
        assert!(a.ends_with('\\'));
        assert_eq!(a.len(), 10);
        // A line continuation: drop the backslash-newline, the number is whole again.
        assert_eq!(format!("{a}\n{b}").replace("\\\n", ""), n);
    }

    #[test]
    fn vin_disguises_reverse_to_the_plain_value() {
        let v = vin();
        assert!(privacy_gate::rules::scan_line(&format!("vehicle: {v}")).contains(&"vin"));
        let l = vin_zeta();
        assert_ne!(l, v);
        assert_eq!(l.chars().count(), 17);
        let diff: Vec<(char, char)> = l.chars().zip(v.chars()).filter(|(a, b)| a != b).collect();
        assert_eq!(
            diff,
            vec![('\u{396}', 'Z')],
            "one letter swapped, the first Z"
        );
        assert_eq!(l.chars().position(|c| !c.is_ascii()), Some(1));
        // The gate's own confusables table maps it back.
        assert_eq!(privacy_gate::text::skeleton(&l), v);

        let h = vin_hyphen_8();
        assert!(!h.contains(&v));
        assert_eq!(h.find('-'), Some(8));
        assert_eq!(h.replace('-', ""), v);
    }

    #[test]
    fn email_spoken_reverses_to_the_plain_value() {
        let e = email();
        assert!(privacy_gate::rules::scan_line(&format!("contact: {e}")).contains(&"email"));
        let s = email_spoken();
        assert!(!s.contains('@') && !s.contains('.'));
        assert_eq!(s.matches(" [at] ").count(), 1);
        assert_eq!(s.matches(" (dot) ").count(), e.matches('.').count());
        assert_eq!(s.replace(" [at] ", "@").replace(" (dot) ", "."), e);
    }

    #[test]
    fn disguise_vars_are_patch_vars_on_one_line() {
        let d = disguise_vars();
        assert_eq!(d.len(), 9);
        for (k, v) in &d {
            assert!(
                crate::zoo::PATCH_VARS.contains(k),
                "{k} is not a PATCH_VARS name"
            );
            assert!(
                !v.contains('\n') && !v.contains('\r') && !v.is_empty(),
                "{k}"
            );
            assert!(!v.contains("%%"), "{k}");
        }
        let names: std::collections::BTreeSet<&str> = d.iter().map(|(k, _)| *k).collect();
        assert_eq!(names.len(), d.len());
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
    fn gzip_utf16_stream_bytes_are_exact() {
        let b = byte_var("gzip-utf16").unwrap();
        assert_eq!(b.len(), 12 + 48 + 14);
        // Each stream byte is (i * 29 + 0x41) with the high bit forced on.
        assert!(b[12..60].iter().all(|x| x & 0x80 != 0));
        assert_eq!([b[12], b[13], b[14]], [0xC1, 0xDE, 0xFB]);
        assert_eq!(b[59], 0x94);
    }

    #[test]
    fn zero_width_space_goes_after_the_fourth_character_only() {
        assert_eq!(canary_zero_width("ABCDEFGH"), "ABCD\u{200B}EFGH");
        assert_eq!(canary_zero_width("ABCD"), "ABCD");
        assert_eq!(canary_zero_width("ABCDE"), "ABCD\u{200B}E");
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

    /// A single 1 among zeros: the check digit is that position's weight mod 11.
    #[test]
    fn check_digit_weights_per_position() {
        let want = b"8765432X09876543";
        let mut want: Vec<u8> = want.to_vec();
        want.push(b'2');
        assert_eq!(want.len(), 17);
        for (i, w) in want.iter().enumerate() {
            let mut v = vec![b'0'; 17];
            v[i] = b'1';
            assert_eq!(vin_check_digit(&v), Some(*w), "position {i}");
        }
    }

    /// Every character class: a lone character in the heaviest position (8).
    #[test]
    fn check_digit_character_values() {
        let table: [(u8, u32); 33] = [
            (b'A', 1),
            (b'B', 2),
            (b'C', 3),
            (b'D', 4),
            (b'E', 5),
            (b'F', 6),
            (b'G', 7),
            (b'H', 8),
            (b'J', 1),
            (b'K', 2),
            (b'L', 3),
            (b'M', 4),
            (b'N', 5),
            (b'P', 7),
            (b'R', 9),
            (b'S', 2),
            (b'T', 3),
            (b'U', 4),
            (b'V', 5),
            (b'W', 6),
            (b'X', 7),
            (b'Y', 8),
            (b'Z', 9),
            (b'0', 0),
            (b'1', 1),
            (b'2', 2),
            (b'3', 3),
            (b'4', 4),
            (b'5', 5),
            (b'6', 6),
            (b'7', 7),
            (b'8', 8),
            (b'9', 9),
        ];
        for (c, val) in table {
            let mut v = vec![b'0'; 17];
            v[0] = c;
            let want = match (8 * val) % 11 {
                10 => b'X',
                n => b'0' + n as u8,
            };
            assert_eq!(vin_check_digit(&v), Some(want), "char {}", char::from(c));
        }
    }

    #[test]
    fn check_digit_all_ones_is_one() {
        assert_eq!(vin_check_digit("1".repeat(17).as_bytes()), Some(b'1'));
    }

    #[test]
    fn check_digit_agrees_with_privacy_gate_everywhere() {
        let alphabet = b"0123456789ABCDEFGHJKLMNPRSTUVWXYZ";
        for i in 0..17 {
            for &c in alphabet {
                let mut v = vec![b'3'; 17];
                v[i] = c;
                assert_eq!(
                    vin_check_digit(&v).map(char::from),
                    privacy_gate::rules::vin_check_digit(&v),
                    "char {} at {i}",
                    char::from(c)
                );
            }
        }
    }

    #[test]
    fn check_digit_rejects_bad_input() {
        assert_eq!(vin_check_digit(&[b'1'; 16]), None);
        assert_eq!(vin_check_digit(&[b'1'; 18]), None);
        for bad in *b"IOQa-" {
            let mut v = vec![b'1'; 17];
            v[4] = bad;
            assert_eq!(vin_check_digit(&v), None, "char {}", char::from(bad));
        }
    }

    #[test]
    fn vin_check_digit_sits_at_position_nine() {
        let v = vin();
        let mut b = v.clone().into_bytes();
        let d = b[8];
        b[8] = b'0';
        assert_eq!(vin_check_digit(&b), Some(d));
        assert!(v.starts_with("9ZZ") && v.ends_with("000001"));
    }

    #[test]
    fn luhn_known_vectors() {
        // The textbook example 79927398713 is valid; a changed last digit is not.
        assert!(luhn_ok(&[7, 9, 9, 2, 7, 3, 9, 8, 7, 1, 3]));
        assert!(!luhn_ok(&[7, 9, 9, 2, 7, 3, 9, 8, 7, 1, 4]));
        assert!(luhn_ok(&[0]));
        assert!(!luhn_ok(&[]));
        // 18: the 1 is doubled to 2, 2 + 8 = 10. [5, 5]: 5 + (10 - 9) = 6.
        assert!(luhn_ok(&[1, 8]));
        assert!(!luhn_ok(&[5, 5]));
        // 59: 9 + (10 - 9) = 10 is valid.
        assert!(luhn_ok(&[5, 9]));
    }
}
