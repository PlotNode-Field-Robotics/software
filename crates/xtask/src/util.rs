//! Small validated value types shared by the gate checks.

use std::fmt;

/// A full 40-character lowercase hex git commit SHA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sha(String);

impl Sha {
    pub fn parse(s: &str) -> Result<Sha, String> {
        if s.len() == 40
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Sha(s.to_string()))
        } else {
            Err(format!(
                "not a full lowercase 40-hex commit sha: {:?}",
                truncate(s, 64)
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sha {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parse a GitHub API UTC timestamp of the exact form `YYYY-MM-DDTHH:MM:SSZ`
/// into seconds since the Unix epoch. Anything else is rejected (fail closed).
pub fn parse_utc(s: &str) -> Result<i64, String> {
    let b = s.as_bytes();
    let bad = || {
        format!(
            "bad timestamp (want YYYY-MM-DDTHH:MM:SSZ): {:?}",
            truncate(s, 40)
        )
    };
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
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || se > 59
    {
        return Err(bad());
    }
    Ok(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Howard Hinnant's days-from-civil algorithm (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Make untrusted text safe to echo into logs: control characters (newlines
/// included, so it can never start a `::workflow-command::` line) become `?`,
/// and the result is cut to `max` characters.
pub fn truncate(s: &str, max: usize) -> String {
    let mut t: String = s
        .chars()
        .take(max)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if s.chars().count() > max {
        t.push('…');
    }
    t
}

/// Parse one or more concatenated JSON values (as printed by `gh api --paginate`)
/// and flatten top-level arrays into a single list.
pub fn json_stream_flatten(text: &str) -> Result<Vec<serde_json::Value>, String> {
    let mut out = Vec::new();
    for v in serde_json::Deserializer::from_str(text).into_iter::<serde_json::Value>() {
        match v.map_err(|e| format!("bad JSON: {e}"))? {
            serde_json::Value::Array(items) => {
                for item in items {
                    match item {
                        // `gh api --paginate --slurp` wraps pages in an outer array.
                        serde_json::Value::Array(inner) => out.extend(inner),
                        other => out.push(other),
                    }
                }
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha_accepts_full_lowercase_hex() {
        let s = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(Sha::parse(s).unwrap().as_str(), s);
    }

    #[test]
    fn sha_rejects_short_upper_and_junk() {
        assert!(Sha::parse("0123456").is_err());
        assert!(Sha::parse("0123456789ABCDEF0123456789abcdef01234567").is_err());
        assert!(Sha::parse("0123456789abcdef0123456789abcdef0123456g").is_err());
        assert!(Sha::parse("0123456789abcdef0123456789abcdef012345678").is_err());
        assert!(Sha::parse("").is_err());
    }

    #[test]
    fn utc_known_values() {
        assert_eq!(parse_utc("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(parse_utc("2000-03-01T00:00:00Z").unwrap(), 951_868_800);
        assert_eq!(parse_utc("2026-12-01T10:00:05Z").unwrap(), 1_796_119_205);
        assert_eq!(parse_utc("2024-02-29T23:59:59Z").unwrap(), 1_709_251_199);
    }

    #[test]
    fn utc_rejects_other_forms() {
        for s in [
            "2026-12-01T10:00:05+00:00",
            "2026-12-01 10:00:05Z",
            "2026-12-01T10:00:05.123Z",
            "2026-13-01T10:00:05Z",
            "2025-02-29T10:00:05Z",
            "2026-12-01T24:00:00Z",
            "2026-12-0aT10:00:05Z",
            "",
        ] {
            assert!(parse_utc(s).is_err(), "{s} should be rejected");
        }
    }

    #[test]
    fn utc_orders_like_time() {
        assert!(
            parse_utc("2026-01-31T23:59:59Z").unwrap() < parse_utc("2026-02-01T00:00:00Z").unwrap()
        );
    }

    #[test]
    fn truncate_limits_length() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abcdef", 3), "abc…");
        assert_eq!(truncate("a\n::error::x\r", 20), "a?::error::x?");
    }

    #[test]
    fn json_stream_flattens_pages() {
        let v = json_stream_flatten("[1,2][3]").unwrap();
        assert_eq!(v.len(), 3);
        let v = json_stream_flatten("[[1],[2,3]]").unwrap();
        assert_eq!(v.len(), 3);
        let v = json_stream_flatten("{\"a\":1}").unwrap();
        assert_eq!(v.len(), 1);
        assert!(json_stream_flatten("[1,").is_err());
    }
}
