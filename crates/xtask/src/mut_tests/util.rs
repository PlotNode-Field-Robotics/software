use crate::util::{parse_utc, truncate};

#[test]
fn century_and_quad_century_leap_years() {
    // is_leap: divisible by 4 but not by 100, or by 400.
    assert_eq!(parse_utc("2000-02-29T00:00:00Z"), Ok(951_782_400));
    assert_eq!(parse_utc("2400-02-29T00:00:00Z"), Ok(13_574_563_200));
    assert!(parse_utc("1900-02-29T00:00:00Z").is_err());
    assert!(parse_utc("2100-02-29T00:00:00Z").is_err());
    assert!(parse_utc("2023-02-29T00:00:00Z").is_err());
    assert!(parse_utc("2026-02-29T00:00:00Z").is_err());
    assert!(parse_utc("2024-02-30T00:00:00Z").is_err());
    // 2022 is not a multiple of 4 (a `%` turned into `+` or `/` would say leap).
    assert!(parse_utc("2022-02-29T00:00:00Z").is_err());
    assert!(parse_utc("2021-02-29T00:00:00Z").is_err());
    assert_eq!(parse_utc("2023-02-28T00:00:00Z"), Ok(1_677_542_400));
}

#[test]
fn thirty_day_months_have_no_31st() {
    for m in ["04", "06", "09", "11"] {
        assert!(parse_utc(&format!("2026-{m}-31T00:00:00Z")).is_err(), "{m}");
        assert!(parse_utc(&format!("2026-{m}-30T00:00:00Z")).is_ok(), "{m}");
    }
    for m in ["01", "03", "05", "07", "08", "10", "12"] {
        assert!(parse_utc(&format!("2026-{m}-31T00:00:00Z")).is_ok(), "{m}");
    }
    assert_eq!(parse_utc("2026-04-30T00:00:00Z"), Ok(1_777_507_200));
    assert_eq!(parse_utc("2026-06-30T00:00:00Z"), Ok(1_782_777_600));
    assert_eq!(parse_utc("2026-09-30T00:00:00Z"), Ok(1_790_726_400));
    assert_eq!(parse_utc("1999-11-30T23:59:59Z"), Ok(944_006_399));
}

#[test]
fn dates_before_the_epoch_and_year_zero() {
    assert_eq!(parse_utc("1969-12-31T23:59:59Z"), Ok(-1));
    // Year 0000 is negative after the Jan/Feb shift (era -1 in the algorithm).
    assert_eq!(parse_utc("0000-01-01T00:00:00Z"), Ok(-62_167_219_200));
    assert_eq!(parse_utc("0000-03-01T00:00:00Z"), Ok(-62_162_035_200));
}

#[test]
fn every_field_bound_is_enforced_on_its_own() {
    for bad in [
        // separators and the Z
        "2026x12-01T10:00:05Z",
        "2026-12x01T10:00:05Z",
        "2026-12-01x10:00:05Z",
        "2026-12-01T10x00:05Z",
        "2026-12-01T10:00x05Z",
        "2026-12-01T10:00:05X",
        // length
        "2026-12-01T10:00:05",
        "2026-12-01T10:00:05ZZ",
        // ranges, one field at a time (all other fields valid)
        "2026-00-01T10:00:05Z",
        "2026-13-01T10:00:05Z",
        "2026-12-00T10:00:05Z",
        "2026-12-32T10:00:05Z",
        "2026-12-01T24:00:05Z",
        "2026-12-01T10:60:05Z",
        "2026-12-01T10:00:60Z",
        // sign characters are not digits
        "2026-12-01T10:00:+5Z",
        "+026-12-01T10:00:05Z",
    ] {
        assert!(parse_utc(bad).is_err(), "{bad} should be rejected");
    }
    assert_eq!(parse_utc("2026-12-31T23:59:59Z"), Ok(1_798_761_599));
    assert_eq!(parse_utc("2026-01-01T00:00:00Z"), Ok(1_767_225_600));
}

#[test]
fn truncate_marks_only_real_cuts() {
    assert_eq!(truncate("abc", 3), "abc");
    assert_eq!(truncate("abcd", 3), "abc…");
    assert_eq!(truncate("", 0), "");
    assert_eq!(truncate("é", 1), "é");
}
