//! Structural rules. Each function answers only "does this line contain one?"; values are
//! examined inside and dropped, never returned.

use crate::ids;
use regex::Regex;
use std::sync::OnceLock;

struct Res {
    vin: Regex,
    card: Regex,
    coords: Regex,
    nanp: Regex,
    e164: Regex,
    email: Regex,
    ipv4: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| {
        let c = |p: &str| Regex::new(p).expect("static regex");
        Res {
            vin: c(r"(?i)\b[A-HJ-NPR-Z0-9]{17}\b"),
            card: c(r"\b\d(?:[ -]?\d){12,18}\b"),
            coords: c(r"(-?\d{1,3}\.\d{4,})(?:\s*[,;/]\s*|\s+)(-?\d{1,3}\.\d{4,})"),
            nanp: c(
                r"(?:\+?1[ .-]?)?(?:\([2-9]\d{2}\)[ .-]?|[2-9]\d{2}[ .-]?)[2-9]\d{2}[ .-]?\d{4}",
            ),
            e164: c(r"\+[1-9](?:[ .-]?\d){7,14}"),
            email: c(r"(?i)\b[a-z0-9._%+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})\b"),
            ipv4: c(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
        }
    })
}

/// Distinct structural rule ids that fire on one line.
pub fn scan_line(line: &str) -> Vec<&'static str> {
    let r = res();
    let mut out = Vec::new();
    if r.vin.find_iter(line).any(|m| vin_valid(m.as_str())) {
        out.push(ids::VIN);
    }
    if r.card.find_iter(line).any(|m| {
        let d = digits(m.as_str());
        (13..=19).contains(&d.len()) && luhn(&d)
    }) {
        out.push(ids::CARD);
    }
    if coords_hit(line) {
        out.push(ids::COORDS);
    }
    if phone_hit(line) {
        out.push(ids::PHONE);
    }
    if r.email
        .captures_iter(line)
        .any(|c| !email_allowed(&c[0], &c[1]))
    {
        out.push(ids::EMAIL);
    }
    if ipv4_hit(line) {
        out.push(ids::IPV4);
    }
    out
}

fn digits(s: &str) -> Vec<u8> {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect()
}

fn prev_char(s: &str, start: usize) -> Option<char> {
    s[..start].chars().next_back()
}

fn next_char(s: &str, end: usize) -> Option<char> {
    s[end..].chars().next()
}

fn is_word(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

/// ISO 3779 check digit for a 17-character VIN (uppercase). None if a character is invalid.
pub fn vin_check_digit(vin: &[u8]) -> Option<char> {
    const WEIGHTS: [u32; 17] = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2];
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
        sum += v * WEIGHTS[i];
    }
    match sum % 11 {
        10 => Some('X'),
        n => char::from_digit(n, 10),
    }
}

pub fn vin_valid(s: &str) -> bool {
    let up = s.to_ascii_uppercase();
    let b = up.as_bytes();
    vin_check_digit(b).is_some_and(|c| c as u8 == b[8])
}

pub fn luhn(d: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, &x) in d.iter().rev().enumerate() {
        let mut v = u32::from(x);
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    !d.is_empty() && sum.is_multiple_of(10)
}

fn coords_hit(line: &str) -> bool {
    res().coords.captures_iter(line).any(|c| {
        let m = c.get(0).expect("group 0");
        let before = prev_char(line, m.start());
        if is_word(before) || before == Some('.') {
            return false;
        }
        let lat: f64 = c[1].parse().unwrap_or(f64::NAN);
        let lon: f64 = c[2].parse().unwrap_or(f64::NAN);
        lat.abs() <= 90.0 && lon.abs() <= 180.0
    })
}

fn phone_hit(line: &str) -> bool {
    let r = res();
    let nanp = r.nanp.find_iter(line).any(|m| {
        if is_word(prev_char(line, m.start())) || is_word(next_char(line, m.end())) {
            return false;
        }
        let d = digits(m.as_str());
        let d = match d.len() {
            10 => &d[..],
            11 if d[0] == 1 => &d[1..],
            _ => return false,
        };
        let n11 = |a: u8, b: u8| a == 1 && b == 1;
        if n11(d[1], d[2]) || n11(d[4], d[5]) {
            return false;
        }
        // 555-0100..0199 is the reserved fictional range; safe for fixtures.
        !(d[3] == 5 && d[4] == 5 && d[5] == 5 && d[6] == 0 && d[7] == 1)
    });
    nanp || r.e164.find_iter(line).any(|m| {
        !is_word(prev_char(line, m.start()))
            && !is_word(next_char(line, m.end()))
            && (8..=15).contains(&digits(m.as_str()).len())
    })
}

fn email_allowed(full: &str, domain: &str) -> bool {
    let full = full.to_ascii_lowercase();
    let domain = domain.to_ascii_lowercase();
    let local = full.split('@').next().unwrap_or("");
    domain == "users.noreply.github.com"
        || (local == "noreply" && (domain == "anthropic.com" || domain == "github.com"))
        || matches!(
            domain.as_str(),
            "example.com" | "example.org" | "example.net"
        )
        || domain.ends_with(".test")
        || domain.ends_with(".invalid")
}

fn ipv4_hit(line: &str) -> bool {
    res().ipv4.find_iter(line).any(|m| {
        let before = prev_char(line, m.start());
        if is_word(before) || before == Some('.') {
            return false;
        }
        let rest = &line[m.end()..];
        let mut it = rest.chars();
        if is_word(it.next()) {
            return false;
        }
        if rest.starts_with('.') && rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
            return false;
        }
        let mut o = [0u8; 4];
        for (i, p) in m.as_str().split('.').enumerate() {
            if (p.len() > 1 && p.starts_with('0')) || p.len() > 3 {
                return false;
            }
            match p.parse::<u8>() {
                Ok(v) => o[i] = v,
                Err(_) => return false,
            }
        }
        !ipv4_allowed(o)
    })
}

fn ipv4_allowed(o: [u8; 4]) -> bool {
    let [a, b, c, _] = o;
    a == 0
        || a == 10
        || a == 127
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224 // multicast and reserved (includes masks and broadcast)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(line: &str) -> Vec<&'static str> {
        scan_line(line)
    }

    // The well-known example VIN with check digit X, assembled so this file never holds it whole.
    fn known_vin(check: &str) -> String {
        ["1M8GDM9A", check, "KP042788"].concat()
    }

    #[test]
    fn vin_known_answer_passes_check_digit() {
        assert!(vin_valid(&known_vin("X")));
        assert_eq!(vin_check_digit(known_vin("X").as_bytes()), Some('X'));
    }

    #[test]
    fn vin_flagged_only_when_check_digit_passes() {
        assert_eq!(hits(&format!("vin: {}", known_vin("X"))), vec![ids::VIN]);
        assert_eq!(
            hits(&format!("vin: {}", known_vin("X").to_lowercase())),
            vec![ids::VIN]
        );
        assert!(hits(&format!("vin: {}", known_vin("1"))).is_empty());
        assert!(hits("short ABC123").is_empty());
    }

    #[test]
    fn vin_computed_check_digits_always_flag() {
        for tail in ["000001", "123456", "ZZ9999"] {
            let mut v = format!("1HGCM826{}3A{tail}", "0");
            v.truncate(17);
            let c = vin_check_digit(v.as_bytes()).expect("valid chars");
            v.replace_range(8..9, &c.to_string());
            assert!(vin_valid(&v));
        }
    }

    #[test]
    fn luhn_card_positive_and_negative() {
        let good = ["4111", "1111", "1111", "1111"].join(" ");
        let bad = ["4111", "1111", "1111", "1112"].join(" ");
        assert_eq!(hits(&format!("card {good}")), vec![ids::CARD]);
        assert_eq!(
            hits(&format!("card {}", good.replace(' ', "-"))),
            vec![ids::CARD]
        );
        assert!(hits(&format!("card {bad}")).is_empty());
        assert!(hits("order 12345").is_empty());
    }

    #[test]
    fn coords_need_four_decimals_and_range() {
        let pos = format!("{}.{}, -{}.{}", 37, 77491, 122, 41942);
        assert_eq!(hits(&pos), vec![ids::COORDS]);
        assert!(hits(&format!("{}.{}, {}.{}", 37, 77, 122, 41)).is_empty());
        assert!(hits(&format!("{}.{} {}.{}", 95, 12345, 10, 12345)).is_empty());
        assert!(hits("version 1.2.3").is_empty());
    }

    #[test]
    fn phone_nanp_and_e164() {
        let a = format!("({}) {}-{}", 303, 222, 4567);
        let b = format!("{}-{}-{}", 303, 222, 4567);
        let c = format!("+1 {} {} {}", 303, 222, 4567);
        let d = format!("{}{}{}", 303, 222, 4567);
        let e = format!("+{}{}", 4420, 79460123);
        for p in [a, b, c, d, e] {
            assert_eq!(hits(&format!("call {p} now")), vec![ids::PHONE], "{p}");
        }
        assert!(hits("call 555-0123 or (202) 555-0142").is_empty());
        assert!(hits("ts 1700000000 and 2025-12-01").is_empty());
        assert!(
            hits("hash 79a3ab579b53f71efd634f3aaf7e04a0fa0cf206b7ed434638d1547a2470a66e")
                .is_empty()
        );
    }

    #[test]
    fn email_allowlist() {
        assert_eq!(
            hits(&format!("{}@{}", "someone", "corp.io")),
            vec![ids::EMAIL]
        );
        for ok in [
            "user@example.com",
            "u@example.org",
            "u@example.net",
            "12+name@users.noreply.github.com",
            "noreply@anthropic.com",
            "a@host.test",
            "a@b.invalid",
            "NoReply@Anthropic.com",
        ] {
            assert!(hits(ok).is_empty(), "{ok}");
        }
        assert!(hits("uses tool@v1.2.3 here").is_empty());
    }

    #[test]
    fn ipv4_ranges() {
        let public = format!("{}.{}.{}.{}", 93, 184, 216, 34);
        assert_eq!(hits(&format!("host {public}")), vec![ids::IPV4]);
        for ok in [
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.9",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.1",
            "192.168.1.1",
            "127.0.0.1",
            "255.255.255.0",
        ] {
            assert!(hits(ok).is_empty(), "{ok}");
        }
        let edge = format!("{}.{}.{}.{}", 172, 32, 0, 1);
        assert_eq!(hits(&edge), vec![ids::IPV4]);
        assert!(hits("1.2.3.4.5").is_empty());
        assert!(hits("999.1.1.1").is_empty());
    }

    // ---- mutation-hardening tests ----

    fn ip(a: u8, b: u8, c: u8, d: u8) -> String {
        format!("{a}.{b}.{c}.{d}")
    }

    #[test]
    fn vin_letter_values_follow_iso_3779() {
        const W: [u32; 17] = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2];
        let table = [
            ('A', 1),
            ('B', 2),
            ('C', 3),
            ('D', 4),
            ('E', 5),
            ('F', 6),
            ('G', 7),
            ('H', 8),
            ('J', 1),
            ('K', 2),
            ('L', 3),
            ('M', 4),
            ('N', 5),
            ('P', 7),
            ('R', 9),
            ('S', 2),
            ('T', 3),
            ('U', 4),
            ('V', 5),
            ('W', 6),
            ('X', 7),
            ('Y', 8),
            ('Z', 9),
        ];
        for (ch, val) in table {
            // Letter at the first position (weight 8), digit 1 everywhere else.
            let mut v = [b'1'; 17];
            v[0] = ch as u8;
            let sum = W[0] * val + W[1..].iter().sum::<u32>();
            let want = match sum % 11 {
                10 => 'X',
                n => char::from_digit(n, 10).expect("digit"),
            };
            assert_eq!(vin_check_digit(&v), Some(want), "letter {ch}");
        }
        for bad in ['I', 'O', 'Q', 'i', '-'] {
            let mut v = [b'1'; 17];
            v[3] = bad as u8;
            assert_eq!(vin_check_digit(&v), None, "char {bad}");
        }
        assert_eq!(vin_check_digit(&[b'1'; 16]), None);
        assert_eq!(vin_check_digit(&[b'1'; 18]), None);
    }

    #[test]
    fn luhn_known_answers() {
        let digits = |s: &str| -> Vec<u8> { s.bytes().map(|b| b - b'0').collect() };
        // Doubled digits above 4 exercise the subtract-nine step.
        let good = ["3788", "7623", "2860", "1296"].concat();
        assert!(luhn(&digits(&good)));
        let bad = ["3788", "7623", "2860", "1297"].concat();
        assert!(!luhn(&digits(&bad)));
        assert!(!luhn(&[]));
        assert!(luhn(&[0]));
        assert_eq!(
            hits(&format!("card {good}")),
            vec![ids::CARD],
            "scanner flags the doubled-digit case"
        );
    }

    #[test]
    fn coords_rejected_after_word_or_dot() {
        let tail = format!("{}.{}, -{}.{}", 37, 77491, 122, 41942);
        assert_eq!(hits(&tail), vec![ids::COORDS]);
        assert!(hits(&format!("a{tail}")).is_empty(), "word char before");
        assert!(hits(&format!("1.{tail}")).is_empty(), "dot before");
    }

    #[test]
    fn email_special_cases_need_both_local_and_domain() {
        for (local, domain) in [
            ("bob", "anthropic.com"),
            ("bob", "github.com"),
            ("noreply", "corp.io"),
            ("noreply", "anthropic.org"),
        ] {
            let bad = [local, "@", domain].concat();
            assert_eq!(hits(&bad), vec![ids::EMAIL], "{bad}");
        }
        assert!(hits("noreply@github.com").is_empty());
        assert!(hits("noreply@anthropic.com").is_empty());
        assert!(hits("bob@users.noreply.github.com").is_empty());
    }

    #[test]
    fn ipv4_private_ranges_need_every_octet() {
        let public: Vec<String> = vec![
            // 172.16.0.0/12: first octet and second octet each matter.
            ip(172, 15, 0, 1),
            ip(172, 32, 0, 1),
            ip(8, 20, 0, 1),
            // 192.168.0.0/16.
            ip(192, 7, 1, 1),
            ip(192, 169, 1, 1),
            ip(8, 168, 1, 1),
            // 169.254.0.0/16.
            ip(169, 7, 1, 1),
            ip(8, 254, 1, 1),
            // 192.0.2.0/24.
            ip(192, 0, 9, 1),
            ip(192, 7, 2, 1),
            ip(8, 0, 2, 1),
            ip(192, 7, 9, 1),
            ip(8, 0, 9, 1),
            ip(8, 7, 2, 1),
            // 198.51.100.0/24.
            ip(198, 51, 9, 1),
            ip(198, 7, 100, 1),
            ip(8, 51, 100, 1),
            ip(198, 7, 9, 1),
            ip(8, 51, 9, 1),
            ip(8, 7, 100, 1),
            // 203.0.113.0/24.
            ip(203, 0, 9, 1),
            ip(203, 7, 113, 1),
            ip(8, 0, 113, 1),
            ip(203, 7, 9, 1),
            ip(8, 7, 113, 1),
        ];
        for p in &public {
            assert_eq!(hits(&format!("host {p}")), vec![ids::IPV4], "{p}");
        }
        // Boundaries that are allowed.
        for ok in [
            ip(172, 16, 9, 9),
            ip(172, 31, 9, 9),
            ip(192, 168, 9, 9),
            ip(169, 254, 9, 9),
            ip(192, 0, 2, 9),
            ip(198, 51, 100, 9),
            ip(203, 0, 113, 9),
            ip(0, 7, 9, 1),
            ip(10, 7, 9, 1),
            ip(127, 7, 9, 1),
            ip(224, 7, 9, 1),
            ip(223, 255, 255, 255),
        ] {
            let want = if ok.starts_with("223.") {
                vec![ids::IPV4]
            } else {
                vec![]
            };
            assert_eq!(hits(&ok), want, "{ok}");
        }
    }

    #[test]
    fn ipv4_context_checks() {
        let p = ip(93, 184, 216, 34);
        assert_eq!(hits(&format!("({p})")), vec![ids::IPV4]);
        assert!(hits(&format!("x{p}")).is_empty(), "word char before");
        assert!(hits(&format!("x.{p}")).is_empty(), "dot before");
        assert!(hits(&format!("{p}x")).is_empty(), "word char after");
        assert!(hits(&format!("{p}.5")).is_empty(), "fifth octet");
        assert_eq!(
            hits(&format!("{p}.")),
            vec![ids::IPV4],
            "sentence-final dot"
        );
        assert!(hits(&ip(93, 184, 216, 34).replace("93", "093")).is_empty());
        assert!(hits(&ip(93, 184, 216, 34).replace("216", "0216")).is_empty());
        assert!(hits("93.184.216.256").is_empty(), "octet above 255");
    }

    fn phone(area: &str, exch: &str, line: &str) -> String {
        format!("call {area}-{exch}-{line} now")
    }

    #[test]
    fn phone_nanp_structure() {
        // Service codes (N11) in the area or the exchange are not phone numbers.
        assert!(hits(&phone("211", "222", "4567")).is_empty());
        assert!(hits(&phone("303", "411", "4567")).is_empty());
        assert!(hits(&phone("911", "911", "4567")).is_empty());
        // A single 1 in either position is fine.
        assert_eq!(hits(&phone("213", "222", "4567")), vec![ids::PHONE]);
        assert_eq!(hits(&phone("321", "222", "4567")), vec![ids::PHONE]);
        assert_eq!(hits(&phone("303", "213", "4567")), vec![ids::PHONE]);
        assert_eq!(hits(&phone("303", "321", "4567")), vec![ids::PHONE]);
        // Only the exact 555-01xx range is the reserved fictional one.
        assert!(hits(&phone("303", "555", "0123")).is_empty());
        assert_eq!(hits(&phone("303", "222", "4167")), vec![ids::PHONE]);
        assert_eq!(hits(&phone("303", "222", "0123")), vec![ids::PHONE]);
        assert_eq!(hits(&phone("303", "225", "0123")), vec![ids::PHONE]);
        assert_eq!(hits(&phone("303", "255", "0123")), vec![ids::PHONE]);
        assert_eq!(hits(&phone("303", "555", "1234")), vec![ids::PHONE]);
        assert_eq!(hits(&phone("303", "555", "0234")), vec![ids::PHONE]);
        // Country-code prefix: 11 digits starting with 1.
        assert_eq!(
            hits(&format!("call 1-{}-{}-{} now", 303, 222, 4567)),
            vec![ids::PHONE]
        );
        // Embedded in a longer word or number: not a phone.
        let n = ["303", "222", "4567"].concat();
        assert!(hits(&format!("a{n} b")).is_empty(), "word char before");
        assert!(hits(&format!("{n}z b")).is_empty(), "word char after");
        assert_eq!(hits(&format!("({n})")), vec![ids::PHONE]);
    }

    #[test]
    fn phone_e164_boundaries() {
        let n = ["+44", "2079", "460123"].concat();
        assert_eq!(hits(&format!("call {n} now")), vec![ids::PHONE]);
        assert!(hits(&format!("x{n} now")).is_empty(), "word char before");
        assert!(hits(&format!("call {n}x")).is_empty(), "word char after");
        // 8 to 15 digits only.
        let with_digits =
            |k: usize| format!("call +{} now", "442079460123456789".get(..k).unwrap());
        assert!(hits(&with_digits(7)).is_empty(), "7 digits");
        assert_eq!(hits(&with_digits(8)), vec![ids::PHONE], "8 digits");
        assert_eq!(hits(&with_digits(15)), vec![ids::PHONE], "15 digits");
        assert!(hits(&with_digits(16)).is_empty(), "16 digits");
    }
}
