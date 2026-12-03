//! Boundaries of `flynn approve`'s target and of the card's line diff,
//! with exact results on each side. Plain values only: no repository, no
//! key, no network.

use flynn::approve::{Target, parse_target};

fn refused(s: &str) -> Result<Target, String> {
    Err(format!(
        "{s:?}: want a PR number or a full 40-hex head commit"
    ))
}

#[test]
fn the_smallest_pr_number_is_one() {
    assert_eq!(parse_target("1"), Ok(Target::Pr(1)));
    assert_eq!(parse_target("2"), Ok(Target::Pr(2)));
    // Zero is refused in every spelling, also those an integer parser takes.
    for zero in ["0", "00", "000000000", "+0", "-0"] {
        assert_eq!(parse_target(zero), refused(zero));
    }
    // Digits only, no leading zero: a sign or a zero in front is refused
    // even when the number behind it is a fine PR number.
    for bad in ["+1", "-1", "01", "007"] {
        assert_eq!(parse_target(bad), refused(bad));
    }
    // Nine digits at most.
    assert_eq!(parse_target("999999999"), Ok(Target::Pr(999_999_999)));
    assert_eq!(parse_target("1000000000"), refused("1000000000"));
}
