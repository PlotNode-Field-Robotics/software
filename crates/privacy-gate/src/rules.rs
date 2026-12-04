//! Structural rules. Each function answers only "does this line contain one?"; values are
//! examined inside and dropped, never returned.

use crate::ids;
use regex::Regex;
use std::sync::OnceLock;

struct Res {
    vin: Regex,
    vin_chain: Regex,
    card: Regex,
    coords: Regex,
    nanp: Regex,
    e164: Regex,
    email: Regex,
    ipv4: Regex,
    ipv4_lettered: Regex,
    ipv4_decimal: Regex,
    lat_key: Regex,
    lon_key: Regex,
    mac_colon: Regex,
    mac_dash: Regex,
    mac_dot: Regex,
    ipv6: Regex,
    local_host: Regex,
    user_path: Regex,
    secret: Vec<Regex>,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| {
        let c = |p: &str| Regex::new(p).expect("static regex");
        Res {
            vin: c(r"(?i)\b[A-HJ-NPR-Z0-9]{17}\b"),
            // Groups may be split by a space, a hyphen or a middle-dot lookalike, with a space
            // on either side. ASCII dots are decimals and versions, never separators.
            card: c(r"\b\d(?: ?[-\u{00B7}\u{2027}\u{30FB}\u{2219}\u{22C5}\u{0387}]? ?\d){12,18}\b"),
            vin_chain: c(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+){1,3}"),
            coords: c(r"(-?\d{1,3}\.\d{4,})(?:\s*[,;/]\s*|\s+)(-?\d{1,3}\.\d{4,})"),
            // `/` after the area code too (`NPA/NXX-XXXX`, PG-06).
            nanp: c(
                r"(?:\+?1[ .-]?)?(?:\([2-9]\d{2}\)[ .-]?|[2-9]\d{2}[ ./-]?)[2-9]\d{2}[ .-]?\d{4}",
            ),
            e164: c(r"\+[1-9](?:[ .-]?\d){7,14}"),
            email: c(r"(?i)\b[a-z0-9._%+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})\b"),
            ipv4: c(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
            // One letter glued to the front of a dotted quad (`x198.x.y.z`); see `ipv4_lettered_hits`.
            ipv4_lettered: c(r"\b[A-Za-z]((?:\d{1,3}\.){3}\d{1,3})\b"),
            // An address keyword (or `://`), then a 8 to 10 digit decimal integer: the address as
            // one number (`host <number>`). Only these contexts; see `ipv4_decimal_hits`.
            ipv4_decimal: c(
                r#"(?i)(?:(?:^|[^a-z])(?:ip|ipv4|addr|address|host|hostname|server|gateway|endpoint)[\s:=\"'(]{1,4}|://)([1-9]\d{7,9})\b"#,
            ),
            lat_key: c(r#"(?i)(?:^|[^a-z])(?:lat|latitude)["']?\s*[:=]\s*["']?(-?\d{1,2}\.\d{3,})"#),
            lon_key: c(
                r#"(?i)(?:^|[^a-z])(?:lon|lng|long|longitude)["']?\s*[:=]\s*["']?(-?\d{1,3}\.\d{3,})"#,
            ),
            mac_colon: c(r"(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b"),
            mac_dash: c(r"(?i)\b[0-9a-f]{2}(?:-[0-9a-f]{2}){5}\b"),
            mac_dot: c(r"(?i)\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b"),
            ipv6: c(r"(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}"),
            local_host: c(r"(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.local\b"),
            // High-precision credential shapes only: provider prefixes with their length, and
            // the PEM private-key header. Generic "looks random" detection is out of scope.
            secret: [
                // GitHub tokens: ghp_, gho_, ghs_, ghu_ (and ghr_) + 36 characters.
                r"(?:^|[^A-Za-z0-9_])gh[posur]_[A-Za-z0-9]{36,}",
                r"(?:^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}",
                // AWS access key ids.
                r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
                // Slack tokens.
                r"(?:^|[^A-Za-z0-9_])xox[abposr]-[A-Za-z0-9-]{10,}",
                // OpenAI/Anthropic-style keys: `sk-` (optionally `sk-ant-`, `sk-proj-`) + 32+.
                r"(?:^|[^A-Za-z0-9_-])sk-(?:ant-|proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}",
                // PEM private key headers (built in pieces: this file must not hold one):
                // PKCS#8, RSA, EC, DSA, OPENSSH, ENCRYPTED, and the OpenPGP secret
                // key block (`PRIVATE KEY BLOCK`, review-final F9).
                &["-----BEGIN ", "(?:[A-Z0-9]+ )*", "PRIVATE KEY", "(?: BLOCK)?", "-----"].concat(),
                // The SSH.com (SSH2) private key header and PuTTY's .ppk header.
                &["---- BEGIN SSH2 ", "(?:ENCRYPTED )?", "PRIVATE KEY", " ----"].concat(),
                &["PuTTY", "-User-Key-File-", "[0-9]+:"].concat(),
            ]
            .iter()
            .map(|p| c(p))
            .collect(),
            user_path: c(r#"(?i)(?:^|[^a-z0-9_])(?:/Users/|[a-z]:\\Users\\)([^/\\\s"'`<>:;,)\]}|]+)"#),
        }
    })
}

/// Distinct structural rule ids that fire on one line.
pub fn scan_line(line: &str) -> Vec<&'static str> {
    let r = res();
    let mut out = Vec::new();
    if r.vin.find_iter(line).any(|m| vin_hit(m.as_str())) || vin_hyphenated_hit(line) {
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
    let (mut public, mut private) = ipv4_hits(line);
    for h in [ipv4_lettered_hits(line), ipv4_decimal_hits(line)] {
        public |= h.0;
        private |= h.1;
    }
    if public {
        out.push(ids::IPV4);
    }
    if private {
        out.push(ids::IPV4_PRIVATE);
    }
    if ipv6_hit(line) {
        out.push(ids::IPV6);
    }
    if secret_hit(line) {
        out.push(ids::SECRET_TOKEN);
    }
    if mac_hit(line) {
        out.push(ids::MAC);
    }
    if local_host_hit(line) {
        out.push(ids::HOST_LOCAL);
    }
    if user_path_hit(line) {
        out.push(ids::USER_PATH);
    }
    out
}

/// The disallowed email addresses on a line, lowercased. Only for hashing into
/// allow-entry value bindings; callers never print them.
pub fn email_values(line: &str) -> Vec<String> {
    res()
        .email
        .captures_iter(line)
        .filter(|c| !email_allowed(&c[0], &c[1]))
        .map(|c| c[0].to_ascii_lowercase())
        .collect()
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

const VIN_CHARS: &[u8] = b"0123456789ABCDEFGHJKLMNPRSTUVWXYZ";

/// Model-year code (position 10): no 0, U, Z (and never I, O, Q).
fn vin_year_code(b: u8) -> bool {
    matches!(b, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P' | b'R'..=b'T' | b'V'..=b'Y')
}

/// Shaped like a real VIN, not just 17 VIN characters: a letter in the
/// manufacturer/descriptor part, a valid model-year code, a numeric serial
/// tail, and at least 5 digits overall.
pub fn vin_realistic(s: &str) -> bool {
    let up = s.to_ascii_uppercase();
    let b = up.as_bytes();
    b.len() == 17
        && b.iter().all(|c| VIN_CHARS.contains(c))
        && b[..8].iter().any(u8::is_ascii_alphabetic)
        && vin_year_code(b[9])
        && b[13..].iter().all(u8::is_ascii_digit)
        && b.iter().filter(|c| c.is_ascii_digit()).count() >= 5
}

/// One substitution (outside the check digit) away from a VIN whose check
/// digit is valid: a real VIN with a typo (PG-08).
pub fn vin_within_one(s: &str) -> bool {
    let up = s.to_ascii_uppercase();
    let mut b = up.into_bytes();
    if b.len() != 17 {
        return false;
    }
    for i in (0..17).filter(|&i| i != 8) {
        let orig = b[i];
        for &c in VIN_CHARS.iter().filter(|&&c| c != orig) {
            b[i] = c;
            if vin_check_digit(&b).is_some_and(|d| d as u8 == b[8]) {
                return true;
            }
        }
        b[i] = orig;
    }
    false
}

/// VIN rule: a valid check digit, or a realistic VIN one substitution from valid.
pub fn vin_hit(s: &str) -> bool {
    vin_valid(s) || (vin_realistic(s) && vin_within_one(s))
}

/// A VIN with hyphens inside (`ABC-DEF...`, up to three), possibly glued by a hyphen to
/// other words: some run of whole hyphen-separated pieces of 2+ characters that adds up
/// to 17 characters, has a valid check digit and reads as a VIN (5+ digits, 2+ letters).
/// Only the exact check digit counts here, not the near-miss the plain rule allows.
fn vin_hyphenated_hit(line: &str) -> bool {
    res().vin_chain.find_iter(line).any(|m| {
        let parts: Vec<&str> = m.as_str().split('-').collect();
        (0..parts.len()).any(|i| {
            let mut joined = String::new();
            for (n, p) in parts[i..].iter().enumerate().take(4) {
                if p.len() < 2 {
                    break;
                }
                joined.push_str(p);
                if n >= 1 && joined.len() == 17 && vin_valid(&joined) {
                    let digits = joined.bytes().filter(u8::is_ascii_digit).count();
                    if digits >= 5 && joined.len() - digits >= 2 {
                        return true;
                    }
                }
                if joined.len() >= 17 {
                    break;
                }
            }
            false
        })
    })
}

pub fn luhn(d: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, &x) in d.iter().rev().enumerate() {
        let mut v = u32::from(x);
        if i % 2 == 1 {
            v *= 2;
            // A doubled digit is 0..=18: the two-digit ones (10..=18) lose 9.
            if v >= 10 {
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
        let a: f64 = c[1].parse().unwrap_or(f64::NAN);
        let b: f64 = c[2].parse().unwrap_or(f64::NAN);
        // lat,lon or GeoJSON's lon,lat (PG-07).
        (a.abs() <= 90.0 && b.abs() <= 180.0) || (a.abs() <= 180.0 && b.abs() <= 90.0)
    }) || keyed_coords_hit(line)
}

/// `lat`/`lon` keys with 3+ decimals on one line, in either order (PG-07).
fn keyed_coords_hit(line: &str) -> bool {
    let r = res();
    let val = |re: &Regex, max: f64| {
        re.captures_iter(line)
            .any(|c| c[1].parse::<f64>().is_ok_and(|v| v.abs() <= max))
    };
    val(&r.lat_key, 90.0) && val(&r.lon_key, 180.0)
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
            // Eleven ASCII digits only with the regex's literal `1` prefix (the area code
            // and exchange hold at most three each, the line four): drop it.
            11 => &d[1..],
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V4 {
    /// Documentation, loopback, unspecified, multicast/reserved, masks.
    Allowed,
    /// RFC 1918, link-local, CGNAT: reveals a home or office network (PG-09).
    Private,
    Public,
}

/// Parse a dotted quad (no leading zeros, octets 0 to 255).
fn parse_quad(s: &str) -> Option<[u8; 4]> {
    let mut o = [0u8; 4];
    for (i, p) in s.split('.').enumerate() {
        if (p.len() > 1 && p.starts_with('0')) || p.len() > 3 {
            return None;
        }
        *o.get_mut(i)? = p.parse::<u8>().ok()?;
    }
    Some(o)
}

/// (any public address, any private-range address) on the line.
fn ipv4_hits(line: &str) -> (bool, bool) {
    let (mut public, mut private) = (false, false);
    for m in res().ipv4.find_iter(line) {
        let before = prev_char(line, m.start());
        if is_word(before) || before == Some('.') {
            continue;
        }
        let rest = &line[m.end()..];
        if is_word(rest.chars().next()) {
            continue;
        }
        if rest.starts_with('.') && rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        match parse_quad(m.as_str()).map(ipv4_class) {
            Some(V4::Public) => public = true,
            Some(V4::Private) => private = true,
            _ => {}
        }
    }
    (public, private)
}

/// A dotted quad with one ASCII letter glued in front (`x198.x.y.z`). Four-part version
/// strings look the same (`v1.2.3.4`), and a major version is almost never three digits, so
/// only a quad whose first octet is 100 or more counts. Measured on this repository's tree:
/// no new finding. The letter must itself start a token (not follow a word character or a dot).
fn ipv4_lettered_hits(line: &str) -> (bool, bool) {
    let (mut public, mut private) = (false, false);
    for c in res().ipv4_lettered.captures_iter(line) {
        let (Some(all), Some(q)) = (c.get(0), c.get(1)) else {
            continue;
        };
        let before = prev_char(line, all.start());
        if is_word(before) || before == Some('.') {
            continue;
        }
        let rest = &line[all.end()..];
        if rest.starts_with('.') && rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        let Some(o) = parse_quad(q.as_str()) else {
            continue;
        };
        if o[0] < 100 {
            continue;
        }
        match ipv4_class(o) {
            V4::Public => public = true,
            V4::Private => private = true,
            V4::Allowed => {}
        }
    }
    (public, private)
}

/// An IPv4 address written as one 32-bit decimal integer, only right after an address word
/// (`ip`, `addr`, `host`, `server`, `gateway`, `endpoint`, ...) or `://`: far too many numbers
/// in code and data have 8 to 10 digits to flag them anywhere else.
fn ipv4_decimal_hits(line: &str) -> (bool, bool) {
    let (mut public, mut private) = (false, false);
    for c in res().ipv4_decimal.captures_iter(line) {
        let Some(n) = c.get(1) else { continue };
        let rest = &line[n.end()..];
        if rest.starts_with('.') && rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        let Ok(v) = n.as_str().parse::<u32>() else {
            continue;
        };
        match ipv4_class(v.to_be_bytes()) {
            V4::Public => public = true,
            V4::Private => private = true,
            V4::Allowed => {}
        }
    }
    (public, private)
}

pub fn ipv4_class(o: [u8; 4]) -> V4 {
    let [a, b, c, _] = o;
    // Well-known infrastructure constants, the same on every machine: the cloud
    // metadata service and Docker's default bridge gateway.
    if o == [169, 254, 169, 254] || o == [172, 17, 0, 1] {
        return V4::Allowed;
    }
    if a == 0
        || a == 127
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
    // multicast and reserved (includes masks and broadcast)
    {
        V4::Allowed
    } else if a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
        || (a == 100 && (64..=127).contains(&b))
    {
        V4::Private
    } else {
        V4::Public
    }
}

fn hexish(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_hexdigit() || c == ':' || c == '.' || c == '_')
}

/// Global unicast (outside the documentation ranges), unique-local and
/// link-local IPv6 addresses (PG-09).
fn ipv6_hit(line: &str) -> bool {
    res().ipv6.find_iter(line).any(|m| {
        let s = m.as_str();
        if s.matches(':').count() < 3 || hexish(prev_char(line, m.start())) {
            return false;
        }
        let next = next_char(line, m.end());
        if is_word(next) || next == Some('.') {
            return false;
        }
        let Ok(a) = s.parse::<std::net::Ipv6Addr>() else {
            return false;
        };
        let g = a.segments();
        let doc = (g[0] == 0x2001 && g[1] == 0x0db8) || (g[0] & 0xfff0) == 0x3ff0;
        let global = (g[0] & 0xe000) == 0x2000;
        let ula = (g[0] & 0xfe00) == 0xfc00;
        let link = (g[0] & 0xffc0) == 0xfe80 && g[4..].iter().any(|&x| x != 0);
        !doc && (global || ula || link)
    })
}

/// MAC addresses (colon, dash or Cisco dot form), except all-zero,
/// broadcast and the RFC 7042 documentation blocks.
fn mac_hit(line: &str) -> bool {
    let r = res();
    [&r.mac_colon, &r.mac_dash, &r.mac_dot].iter().any(|re| {
        re.find_iter(line).any(|m| {
            let sep_around = |c: Option<char>| matches!(c, Some(':' | '-' | '.'));
            if sep_around(prev_char(line, m.start())) || sep_around(next_char(line, m.end())) {
                return false;
            }
            let hex: String = m
                .as_str()
                .chars()
                .filter(char::is_ascii_hexdigit)
                .collect::<String>()
                .to_ascii_lowercase();
            !(hex == "000000000000"
                || hex == "ffffffffffff"
                || hex.starts_with("00005e0053")
                || hex.starts_with("01005e9010"))
        })
    })
}

/// Provider token and private-key shapes. The documented AWS example id (it ends in
/// `EXAMPLE`; real ids never do) and an `sk-` run with no digit (a kebab-case word run)
/// are not credentials.
fn secret_hit(line: &str) -> bool {
    let s = &res().secret;
    s.iter().enumerate().any(|(i, re)| {
        re.find_iter(line).any(|m| {
            let t = m.as_str();
            match i {
                2 => !t.ends_with("EXAMPLE"),
                4 => t.bytes().any(|b| b.is_ascii_digit()),
                _ => true,
            }
        })
    })
}

/// mDNS host names (`<host>.local`), except words that are code (`self.local`).
fn local_host_hit(line: &str) -> bool {
    const CODE: [&str; 24] = [
        "self", "this", "ctx", "cx", "cfg", "config", "env", "std", "core", "crate", "super",
        "thread", "args", "opts", "state", "data", "item", "node", "entry", "scope", "frame",
        "vars", "time", "other",
    ];
    res().local_host.captures_iter(line).any(|c| {
        let m = c.get(0).expect("group 0");
        let name = c[1].to_ascii_lowercase();
        let next = next_char(line, m.end());
        name.len() >= 2 && !CODE.contains(&name.as_str()) && next != Some('(') && !is_word(next)
    })
}

/// A real account name in a macOS or Windows home path (`/Users/<name>`).
fn user_path_hit(line: &str) -> bool {
    const GENERIC: [&str; 12] = [
        "shared", "runner", "user", "username", "name", "you", "me", "example", "someone", "test",
        "default", "public",
    ];
    res().user_path.captures_iter(line).any(|c| {
        let n = &c[1];
        !(n.starts_with(['$', '{', '<', '%', '*', '~', '.'])
            || GENERIC.contains(&n.to_ascii_lowercase().as_str()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 16 VIN characters with `_` at position 9, completed with their check
    /// digit.
    fn with_check(sixteen: &str) -> String {
        let probe = sixteen.replacen('_', "0", 1);
        let d = vin_check_digit(probe.as_bytes()).unwrap();
        sixteen.replacen('_', &d.to_string(), 1)
    }

    /// Judge round 1 (mutants): the hyphenated VIN rule's piece length and
    /// "reads as a VIN" bounds, and the lettered IPv4 first-octet bound.
    #[test]
    fn hyphenated_vin_and_lettered_ipv4_bounds_are_exact() {
        let vin = with_check("1M8GDM9A_KP042788");
        let has_vin = |l: &str| scan_line(l).contains(&ids::VIN);
        // A piece of exactly two characters counts; a one-character piece
        // does not (it would turn any word into a VIN prefix).
        assert!(has_vin(&format!("{}-{}", &vin[..2], &vin[2..])));
        assert!(!has_vin(&format!("{}-{}", &vin[..1], &vin[1..])));
        // A valid check digit but too few digits, or too few letters.
        let letters = with_check("ABCDEFGH_JKLMNPRS");
        assert!(vin_valid(&letters));
        assert!(!has_vin(&format!("{}-{}", &letters[..8], &letters[8..])));
        let digits = with_check("12345678_12345678");
        assert!(vin_valid(&digits));
        assert!(!has_vin(&format!("{}-{}", &digits[..8], &digits[8..])));
        // A letter glued to a dotted quad: first octet 100 is checked, 99
        // reads as a version.
        let quad = |a: u8| format!("x{a}.{}.{}.{}", 20, 30, 40);
        assert!(scan_line(&quad(100)).contains(&ids::IPV4));
        assert!(!scan_line(&quad(99)).contains(&ids::IPV4));
    }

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
    fn vin_flagged_when_valid_or_one_substitution_away() {
        assert_eq!(hits(&format!("vin: {}", known_vin("X"))), vec![ids::VIN]);
        assert_eq!(
            hits(&format!("vin: {}", known_vin("X").to_lowercase())),
            vec![ids::VIN]
        );
        // PG-08: a realistic VIN with one character changed is still a VIN.
        assert!(!vin_valid(&known_vin("1")));
        assert!(vin_realistic(&known_vin("1")) && vin_within_one(&known_vin("1")));
        assert_eq!(hits(&format!("vin: {}", known_vin("1"))), vec![ids::VIN]);
        // Safe fixtures: an I, O or Q makes it not VIN-shaped at all.
        assert!(hits(&format!("vin: {}", known_vin("1").replace('M', "O"))).is_empty());
        // 17 VIN characters without a VIN's structure (no serial digits, year code 0).
        let shapeless = ["ABCDEFGHJ", "0", "KLMNPRS"].concat();
        assert!(!vin_realistic(&shapeless));
        assert_eq!(vin_hit(&shapeless), vin_valid(&shapeless));
        assert!(!vin_within_one("SHORT"));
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
        // Out of range in both orders.
        assert!(hits(&format!("{}.{} {}.{}", 95, 12345, 100, 12345)).is_empty());
        // PG-07: lon,lat (GeoJSON order) is a coordinate too.
        assert_eq!(
            hits(&format!("{}.{} {}.{}", 95, 12345, 10, 12345)),
            vec![ids::COORDS]
        );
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
            "127.0.0.1",
            "0.0.0.0",
            "255.255.255.0",
        ] {
            assert!(hits(ok).is_empty(), "{ok}");
        }
        // PG-09: private ranges reveal a network layout; their own rule id.
        for private in [
            [10, 1, 2, 3],
            [172, 16, 0, 1],
            [172, 31, 255, 1],
            [192, 168, 1, 1],
            [169, 254, 7, 7],
            [100, 64, 0, 9],
        ] {
            let a = private.map(|o: u8| o.to_string()).join(".");
            assert_eq!(hits(&format!("host {a}")), vec![ids::IPV4_PRIVATE], "{a}");
        }
        let edge = format!("{}.{}.{}.{}", 172, 32, 0, 1);
        assert_eq!(hits(&edge), vec![ids::IPV4]);
        assert_eq!(ipv4_class([100, 128, 0, 1]), V4::Public);
        assert_eq!(ipv4_class([169, 254, 169, 254]), V4::Allowed);
        assert_eq!(ipv4_class([172, 17, 0, 1]), V4::Allowed);
        assert_eq!(ipv4_class([172, 17, 0, 2]), V4::Private);
        assert!(hits("1.2.3.4.5").is_empty());
        assert!(hits("999.1.1.1").is_empty());
    }

    #[test]
    fn email_values_are_the_disallowed_addresses() {
        let a = format!("{}@{}", "Some.One", "corp.io");
        let v = email_values(&format!("to {a} cc user@example.com"));
        assert_eq!(v, vec![a.to_ascii_lowercase()]);
        assert!(email_values("nobody here").is_empty());
    }

    #[test]
    fn slash_phone() {
        let slash = format!("{}/{}-{}", 480, 234, 5678);
        assert_eq!(hits(&format!("call {slash}")), vec![ids::PHONE]);
        assert!(hits("call 480/555-0123").is_empty());
    }

    #[test]
    fn keyed_and_reordered_coordinates() {
        let keyed = format!("{{\"lat\": {}.{}, \"lon\": -{}.{}}}", 37, 774, 122, 419);
        assert_eq!(hits(&keyed), vec![ids::COORDS]);
        let rev = format!("lng={}.{}&lat={}.{}", 151, 209, -33, 868);
        assert_eq!(hits(&rev), vec![ids::COORDS]);
        let geojson = format!("[-{}.{}, {}.{}]", 122, 41942, 37, 77491);
        assert_eq!(hits(&geojson), vec![ids::COORDS]);
        assert!(hits("\"lat\": 95.123, \"lon\": 10.123").is_empty());
        assert!(hits("\"lat\": 37.774").is_empty());
    }

    #[test]
    fn mac_ipv6_local_hosts_and_user_paths() {
        let mac = ["a4", "83", "e7", "1c", "22", "9f"].join(":");
        assert_eq!(hits(&format!("hw {mac}")), vec![ids::MAC]);
        assert_eq!(
            hits(&format!("hw {}", mac.replace(':', "-"))),
            vec![ids::MAC]
        );
        let dotted = ["a483", "e71c", "229f"].join(".");
        assert_eq!(hits(&format!("hw {dotted}")), vec![ids::MAC]);
        for ok in [
            "00:00:5e:00:53:01",
            "ff:ff:ff:ff:ff:ff",
            "00:00:00:00:00:00",
            "aa:bb:cc:dd:ee:ff:00:11",
            "at 12:34:56",
        ] {
            assert!(hits(ok).is_empty(), "{ok}");
        }
        let v6 = ["2a02", "8071", "1a2", "", "5"].join(":");
        assert_eq!(hits(&format!("addr {v6}")), vec![ids::IPV6]);
        let ula = ["fd12", "3456", "789a", "", "1"].join(":");
        assert_eq!(hits(&format!("addr {ula}")), vec![ids::IPV6]);
        let link = ["fe80", "", "a1b2", "c3ff", "fed4", "e5f6"].join(":");
        assert_eq!(hits(&format!("addr {link}")), vec![ids::IPV6]);
        for ok in [
            "2001:db8::1",
            "3fff:1::2",
            "::1",
            "fe80::",
            "std::net::Ipv6Addr",
            "a::b",
        ] {
            assert!(hits(ok).is_empty(), "{ok}");
        }
        let host = ["octopi-2", "local"].join(".");
        assert_eq!(hits(&format!("ssh {host}")), vec![ids::HOST_LOCAL]);
        let url = format!("http://{}.{}:8123", "homeassistant", "local");
        assert_eq!(hits(&url), vec![ids::HOST_LOCAL]);
        for ok in ["self.local", "x.local()", "foo.localhost", "ctx.local"] {
            assert!(hits(ok).is_empty(), "{ok}");
        }
        let home = ["", "Users", "jdoe", "src"].join("/");
        assert_eq!(hits(&format!("cd {home}")), vec![ids::USER_PATH]);
        assert_eq!(hits("C:\\Users\\jdoe\\x"), vec![ids::USER_PATH]);
        for ok in [
            "/Users/Shared/x",
            "/Users/runner/work",
            "/Users/$USER/x",
            "/Users/<name>/x",
        ] {
            assert!(hits(ok).is_empty(), "{ok}");
        }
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
    fn luhn_doubled_digit_boundary_is_ten() {
        // In the doubled place 5 makes 10, the smallest two-digit value: it loses 9 (to 1).
        assert!(luhn(&[5, 9]), "1 + 9");
        assert!(!luhn(&[5, 0]), "1 + 0, not 10 + 0");
        // 4 makes 8, the largest one-digit value: it is kept.
        assert!(luhn(&[4, 2]), "8 + 2");
        assert!(!luhn(&[4, 1]), "8 + 1");
        // The same boundary through the card rule: eight doubled fives, then eight fours.
        let fives = ["5350", "5250", "5450", "5152"].concat();
        assert_eq!(hits(&format!("card {fives}")), vec![ids::CARD]);
        let off = ["5350", "5250", "5450", "5153"].concat();
        assert!(hits(&format!("card {off}")).is_empty());
        let fours = ["4340", "4240", "4440", "4146"].concat();
        assert_eq!(hits(&format!("card {fours}")), vec![ids::CARD]);
        let off = ["4340", "4240", "4440", "4147"].concat();
        assert!(hits(&format!("card {off}")).is_empty());
    }

    #[test]
    fn phone_eleven_digits_only_with_the_one_prefix() {
        // Built at run time: no literal phone number in this file.
        let ten = ["303", "222", "4567"].join("-");
        let at = |front: &str| hits(&format!("call {front}{ten} now"));
        // The country code 1 in front: eleven digits, the one dropped.
        assert_eq!(at("1-"), vec![ids::PHONE]);
        assert_eq!(at("1"), vec![ids::PHONE]);
        // Another digit in front is not a prefix: the ten digits after it still count.
        assert_eq!(at("2-"), vec![ids::PHONE]);
        // Glued to the ten digits it is a longer number, not a phone.
        assert!(at("2").is_empty());
        // Ten digits are the shortest form; nine are not a phone.
        assert_eq!(at(""), vec![ids::PHONE]);
        let nine = &ten[..ten.len() - 1];
        assert!(hits(&format!("call {nine} now")).is_empty());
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
            // The 172.16/12 block: first octet and second octet each matter.
            ip(172, 15, 0, 1),
            ip(172, 32, 0, 1),
            ip(8, 20, 0, 1),
            // The 192.168/16 block.
            ip(192, 7, 1, 1),
            ip(192, 169, 1, 1),
            ip(8, 168, 1, 1),
            // The 169.254/16 block.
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
        // Boundaries that are allowed (or private, below).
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
            // 223.x is public; the RFC 1918 and link-local boundaries are
            // private ranges (their own rule, PG-09); the rest is allowed.
            let want = if ok.starts_with("223.") {
                vec![ids::IPV4]
            } else if ["172.16.", "172.31.", "192.168.", "169.254.", "10."]
                .iter()
                .any(|p| ok.starts_with(p))
            {
                vec![ids::IPV4_PRIVATE]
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

    #[test]
    fn ipv4_with_a_letter_in_front() {
        let a = ip(198, 18, 200, 1);
        for pre in ["v", "V", "x", "r"] {
            assert_eq!(
                hits(&format!("tag {pre}{a} here")),
                vec![ids::IPV4],
                "{pre}"
            );
        }
        assert_eq!(hits(&format!("(v{a})")), vec![ids::IPV4]);
        assert_eq!(
            hits(&format!("v{}", ip(192, 168, 30, 40))),
            vec![ids::IPV4_PRIVATE]
        );
        // The documentation, loopback and multicast ranges stay allowed.
        for ok in [
            ip(198, 51, 100, 7),
            ip(203, 0, 113, 7),
            ip(127, 0, 0, 9),
            ip(224, 0, 0, 9),
        ] {
            assert!(hits(&format!("v{ok}")).is_empty(), "{ok}");
        }
        // Not a lone letter at the start of a token.
        assert!(hits(&format!("ab{a}")).is_empty());
        assert!(hits(&format!("1v{a}")).is_empty());
        assert!(hits(&format!("_v{a}")).is_empty());
        assert!(hits(&format!("name.v{a}")).is_empty());
        assert!(hits(&format!("v{a}x")).is_empty());
        assert!(hits(&format!("v{a}.5")).is_empty(), "fifth octet");
        assert!(hits(&format!("v{}", ip(198, 18, 200, 1).replace("200", "256"))).is_empty());
        assert!(hits(&format!("v{}", ip(198, 18, 200, 1).replace("18", "018"))).is_empty());
    }

    #[test]
    fn four_part_versions_and_ids_with_a_letter_are_not_addresses() {
        // Versions: a leading `v` and a first part below 100.
        for (a, b, c, d) in [
            (1, 2, 3, 4),
            (2, 10, 0, 1),
            (8, 8, 4, 4),
            (93, 184, 216, 34),
            (99, 255, 255, 255),
        ] {
            let q = ip(a, b, c, d);
            for s in [
                format!("v{q}"),
                format!("V{q}"),
                format!("release v{q}."),
                format!("x{q}"),
            ] {
                assert!(hits(&s).is_empty(), "{s}");
            }
        }
        // Four parts that cannot be an address (a part above 255), as many versions are.
        for q in [
            "v120.0.6099.109",
            "v10.0.19041.1",
            "v1.8.0.292",
            "r4.14.2.1000",
        ] {
            assert!(hits(q).is_empty(), "{q}");
        }
        // Hash-like tokens, ids and three-part versions.
        for s in [
            "sha 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "abcdef198.18.200",
            "v198.18.200",
            "x198.18",
            "id a1b2c3d4e5f6a7b8",
        ] {
            assert!(hits(s).is_empty(), "{s}");
        }
    }

    /// Known limit, pinned (see the README): a letter in front of an address whose first part is
    /// below 100 looks exactly like a four-part version (`v8.8.4.4`), so it is not flagged.
    #[test]
    fn known_limit_a_letter_before_a_low_first_octet_is_a_version() {
        assert!(hits(&format!("v{}", ip(8, 8, 4, 4))).is_empty());
        assert!(hits(&format!("x{}", ip(93, 184, 216, 34))).is_empty());
        // A longer prefix is not handled either.
        assert!(hits(&format!("ip{}", ip(198, 18, 200, 1))).is_empty());
    }

    fn dec(a: u8, b: u8, c: u8, d: u8) -> String {
        u32::from_be_bytes([a, b, c, d]).to_string()
    }

    #[test]
    fn ipv4_as_a_decimal_integer_after_an_address_word() {
        let n = dec(198, 18, 200, 1);
        for s in [
            format!("host {n}"),
            format!("The cache lives on host {n}."),
            format!("HOST: {n}"),
            format!("ip = {n}"),
            format!("ip_addr=\"{n}\""),
            format!("server_ip: {n}"),
            format!("address ({n})"),
            format!("gateway {n}"),
            format!("endpoint: {n}"),
            format!("curl http://{n}/"),
            format!("curl http://{n}:8080/x"),
            format!("ipv4 {n}"),
        ] {
            assert_eq!(hits(&s), vec![ids::IPV4], "{s}");
        }
        assert_eq!(
            hits(&format!("host {}", dec(10, 20, 30, 40))),
            vec![ids::IPV4_PRIVATE]
        );
        // Allowed ranges stay allowed: documentation, loopback, broadcast (checked on the
        // decimal rule alone: a ten digit number can also look like a phone number).
        for ok in [
            dec(198, 51, 100, 7),
            dec(127, 0, 0, 1),
            dec(255, 255, 255, 255),
        ] {
            assert_eq!(
                ipv4_decimal_hits(&format!("host {ok}")),
                (false, false),
                "{ok}"
            );
        }
    }

    #[test]
    fn big_numbers_outside_an_address_context_are_not_addresses() {
        let n = dec(198, 18, 200, 1);
        for s in [
            format!("timestamp {n}"),
            format!("size {n} bytes"),
            format!("const MAX: u32 = {n};"),
            format!("seed={n}"),
            format!("id: {n}"),
            n.clone(),
            format!("mhost {n}"),
            format!("host {n}0"),
            format!("host 1{n}"),
            format!("host {n}.5"),
            format!("host {n}x"),
            format!("host 0{n}"),
            "host 1234567".to_string(),
            format!("host {}", "9".repeat(11)),
            format!("host {}", u64::from(u32::MAX) * 1000),
            format!("u32::MAX is {}", u32::MAX),
            format!("hash {} (golden ratio)", 0x9E37_79B1_u32),
            "port 8080 host 22".to_string(),
        ] {
            // The decimal rule alone: a ten digit number can also look like a phone number.
            assert_eq!(ipv4_decimal_hits(&s), (false, false), "{s}");
        }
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

    // ---- wave-2 mutation-hardening tests ----

    #[test]
    fn vin_within_one_is_a_substitution_outside_the_check_digit() {
        // Built so every non-check position needs the one value (10) a digit cannot take:
        // no substitution outside the check digit can fix it, so it is not within one.
        let stuck = ["9154", "8067", "0", "3915", "4806"].concat();
        assert!(!vin_valid(&stuck));
        assert!(!vin_within_one(&stuck));
        assert!(!vin_hit(&stuck));
        // A wrong check digit on a real VIN is still one substitution (elsewhere) away.
        assert!(vin_within_one(&known_vin("1")));
    }

    #[test]
    fn vin_year_code_gates_realistic_shape() {
        // Position 10 (index 9) must be a model-year code: never 0, U or Z.
        for bad in ["0", "U", "Z"] {
            let mut v = known_vin("1");
            v.replace_range(9..10, bad);
            assert!(!vin_realistic(&v), "year code {bad}");
        }
        for ok in ["1", "9", "A", "H", "J", "N", "P", "R", "S", "T", "V", "Y"] {
            let mut v = known_vin("1");
            v.replace_range(9..10, ok);
            assert!(vin_realistic(&v), "year code {ok}");
        }
    }

    fn v6(parts: &[&str]) -> String {
        parts.join(":")
    }

    #[test]
    fn ipv6_prefix_and_suffix_context() {
        let a = v6(&["2a02", "8071", "1a2", "", "5"]);
        assert_eq!(hits(&format!("x {a}")), vec![ids::IPV6]);
        // A hex digit, '.' or '_' glued in front makes it part of a longer token.
        for glue in ["f", "9", ".", "_"] {
            assert!(hits(&format!("{glue}{a}")).is_empty(), "prefix {glue}");
        }
        // A word character or '.' right after: not an address.
        for tail in ["g", "_", "."] {
            assert!(hits(&format!("{a}{tail}")).is_empty(), "suffix {tail}");
        }
        assert_eq!(hits(&format!("({a})")), vec![ids::IPV6]);
    }

    #[test]
    fn ipv6_needs_three_colons() {
        // Exactly three colons is enough; two is not (even for a global address).
        assert_eq!(hits(&v6(&["2a02", "8071", "", "5"])), vec![ids::IPV6]);
        assert!(hits(&v6(&["2a02", "", "5"])).is_empty());
        assert!(hits(&v6(&["2a02", "8071", "5"])).is_empty());
    }

    #[test]
    fn ipv6_documentation_and_link_local_boundaries() {
        // 2001:db8::/32 needs both groups; either alone is a real global address.
        assert!(hits(&v6(&["2001", "db8", "", "1", "2"])).is_empty());
        assert_eq!(hits(&v6(&["2001", "aaa", "", "1", "2"])), vec![ids::IPV6]);
        assert_eq!(hits(&v6(&["2a02", "db8", "", "1", "2"])), vec![ids::IPV6]);
        // fe80::/10 link-local counts only with a non-zero interface identifier;
        // a non-link-local, non-global prefix with one is not an address we flag.
        assert!(hits(&v6(&["", "", "1", "2", "3", "4"])).is_empty());
        assert_eq!(
            hits(&v6(&["fe80", "", "1", "2", "3", "4"])),
            vec![ids::IPV6]
        );
    }
}
