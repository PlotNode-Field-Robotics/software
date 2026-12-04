//! Small shared helpers: hashing, inert error text, UTC time stamps.

use sha2::{Digest, Sha256};

/// sha256 of bytes, lowercase hex.
pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// 64 lowercase hex characters.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A git object id (sha1 or sha256), lowercase hex.
pub fn is_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// ASCII letters, digits, `.`, `_`, `-` only (GitHub owner/repo names).
pub fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Make external text (git or gh stderr) inert for a terminal: control and
/// invisible characters become `?`, and it is cut to `max` characters.
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (n, c) in s.chars().enumerate() {
        if n == max {
            out.push_str("...");
            break;
        }
        let bad = c.is_control() || privacy_gate::text::invisible(c);
        out.push(if bad { '?' } else { c });
    }
    out
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian
/// (H. Hinnant's `civil_from_days`).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

fn parts(secs: u64) -> (i64, u32, u32, u64, u64, u64) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    (y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

/// RFC 3339 UTC, e.g. `2026-12-02T13:20:00Z`.
pub fn utc_rfc3339(secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = parts(secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Compact UTC for directory names, e.g. `20261202T132000Z`.
pub fn utc_compact(secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = parts(secs);
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Hinnant's
/// `days_from_civil`).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` (what GitHub returns; UTC only) into seconds
/// since the epoch. Anything else, or a time before 1970, is None.
pub fn parse_utc(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[19] != b'Z' {
        return None;
    }
    let shape_ok = [4, 7].iter().all(|&i| b[i] == b'-')
        && b[10] == b'T'
        && [13, 16].iter().all(|&i| b[i] == b':');
    if !shape_ok {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let t = &s[r];
        if t.bytes().all(|c| c.is_ascii_digit()) {
            t.parse().ok()
        } else {
            None
        }
    };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let days = days_from_civil(i64::from(y), mo, d);
    // The date must round-trip. That alone refuses 2026-02-30, any month
    // outside 1..=12 and day 0 (`civil_from_days` never yields them; both
    // are at most 99 here, so the arithmetic cannot overflow).
    if civil_from_days(days) != (i64::from(y), mo, d) {
        return None;
    }
    let secs = days * 86_400 + i64::from(h * 3600 + mi * 60 + se);
    u64::try_from(secs).ok()
}

/// Run `f` (a process spawn) again while it fails with "text file busy".
/// On Linux an executable that some process still holds open for writing
/// cannot be started; a script just written can stay like that for a
/// moment while another thread's forked child still holds the descriptor.
pub fn retry_busy<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut tries = 0;
    loop {
        match f() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => return r,
        }
    }
}

/// Seconds since the Unix epoch, now.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_sha256_hex(&sha256_hex(b"")));
        assert!(!is_sha256_hex(&sha256_hex(b"").to_uppercase()));
        assert!(!is_sha256_hex(&"a".repeat(63)));
        assert!(!is_sha256_hex(&"g".repeat(64)));
    }

    #[test]
    fn oid_shapes() {
        assert!(is_oid(&"a".repeat(40)));
        assert!(is_oid(&"0".repeat(64)));
        assert!(!is_oid(&"a".repeat(41)));
        assert!(!is_oid(&"A".repeat(40)));
        assert!(!is_oid(&format!("{}g", "a".repeat(39))));
        assert!(!is_oid(""));
    }

    #[test]
    fn safe_names() {
        assert!(safe_name("plotnode-grid-bot"));
        assert!(safe_name("a.b_c-D9"));
        assert!(!safe_name(""));
        assert!(!safe_name("a/b"));
        assert!(!safe_name("a b"));
        assert!(!safe_name("a:b"));
    }

    #[test]
    fn clean_neutralises_controls_and_truncates() {
        assert_eq!(clean("a\u{1b}[31mb\u{200b}c\n", 100), "a?[31mb?c?");
        assert_eq!(clean("abcdef", 3), "abc...");
        assert_eq!(clean("abc", 3), "abc");
    }

    #[test]
    fn utc_formats() {
        assert_eq!(utc_rfc3339(0), "1970-01-01T00:00:00Z");
        // 2026-12-03T00:00:00Z (privacy-gate's UTC cutoff).
        assert_eq!(utc_rfc3339(1_796_256_000), "2026-12-03T00:00:00Z");
        assert_eq!(utc_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_rfc3339(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(utc_compact(1_709_210_096), "20240229T123456Z");
        assert_eq!(utc_rfc3339(4_102_444_799), "2099-12-31T23:59:59Z");
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(59), (1970, 3, 1));
        assert_eq!(civil_from_days(58), (1970, 2, 28));
    }

    #[test]
    fn parse_utc_round_trips_and_refuses_other_shapes() {
        for t in [0, 951_782_400, 1_709_210_096, 1_796_256_000, 4_102_444_799] {
            assert_eq!(parse_utc(&utc_rfc3339(t)), Some(t));
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
        for bad in [
            "",
            "2026-12-02T13:20:00",
            "2026-12-02T13:20:00+00:00",
            "2026-12-02 13:20:00Z",
            "2026/12/02T13:20:00Z",
            "2026-12-02T13-20-00Z",
            "2026-13-02T13:20:00Z",
            "2026-00-02T13:20:00Z",
            "2026-02-30T13:20:00Z",
            "2026-12-00T13:20:00Z",
            "2026-99-99T13:20:00Z",
            "2026-00-00T13:20:00Z",
            "2026-04-31T13:20:00Z",
            "2026-12-02T24:00:00Z",
            "2026-12-02T23:60:00Z",
            "2026-12-02T23:59:60Z",
            "1969-12-31T23:59:59Z",
            "2026-1a-02T13:20:00Z",
            "+026-12-02T13:20:00Z",
        ] {
            assert_eq!(parse_utc(bad), None, "{bad}");
        }
    }

    #[test]
    fn busy_executables_are_retried_and_other_errors_are_not() {
        use std::io::{Error, ErrorKind};
        let mut n = 0;
        let r = retry_busy(|| {
            n += 1;
            if n < 3 {
                Err(Error::from(ErrorKind::ExecutableFileBusy))
            } else {
                Ok(n)
            }
        });
        assert_eq!(r.unwrap(), 3);
        let mut m = 0;
        let r: std::io::Result<()> = retry_busy(|| {
            m += 1;
            // A second call means the error was retried: answer Ok so the
            // assertions below fail at once instead of retrying forever
            // (D-058: a hang is not a catch).
            if m > 1 {
                return Ok(());
            }
            Err(Error::from(ErrorKind::NotFound))
        });
        assert_eq!(r.unwrap_err().kind(), ErrorKind::NotFound);
        assert_eq!(m, 1);
        let mut k = 0;
        let r: std::io::Result<()> = retry_busy(|| {
            k += 1;
            // Past the 51st call the retries did not stop: answer Ok so the
            // assertions below fail at once.
            if k > 51 {
                return Ok(());
            }
            Err(Error::from(ErrorKind::ExecutableFileBusy))
        });
        assert_eq!(r.unwrap_err().kind(), ErrorKind::ExecutableFileBusy);
        assert_eq!(k, 51, "gives up");
    }

    #[test]
    fn now_is_after_2026() {
        assert!(now_secs() > 1_767_225_600);
    }
}
