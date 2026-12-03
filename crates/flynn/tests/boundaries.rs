//! Boundaries of `flynn approve`'s target and of the card's line diff,
//! with exact results on each side. Plain values only: no repository, no
//! key, no network.

use flynn::approve::{Target, parse_target};
use flynn::card::diff_lines;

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

#[test]
fn diff_adds_before_a_kept_line_and_removes_before_one() {
    // The new side has a line in front of a common one: it is added, and
    // the common line stays.
    assert_eq!(diff_lines(&["k"], &["x", "k"]), ["+ x", "  k"]);
    // The old side has one in front: it is removed, the common line stays.
    assert_eq!(diff_lines(&["x", "k"], &["k"]), ["- x", "  k"]);
    // Nothing in common: the old line goes first, then the new one.
    assert_eq!(diff_lines(&["p"], &["q"]), ["- p", "+ q"]);
}

#[test]
fn diff_change_in_the_middle_has_two_lines_of_context_each_side() {
    let old = ["a", "b", "c", "d", "e", "f", "g", "h"];
    let new = ["a", "b", "c", "NEW", "d", "e", "f", "g", "h"];
    assert_eq!(
        diff_lines(&old, &new),
        ["  b", "  c", "+ NEW", "  d", "  e"]
    );
    assert_eq!(
        diff_lines(&new, &old),
        ["  b", "  c", "- NEW", "  d", "  e"]
    );
}

#[test]
fn diff_removal_then_far_addition_are_two_hunks() {
    let old = ["l0", "l1", "l2", "l3", "l4", "l5", "l6", "l7", "l8", "l9"];
    let new = ["l0", "l2", "l3", "l4", "l5", "l6", "l7", "new", "l8", "l9"];
    assert_eq!(
        diff_lines(&old, &new),
        [
            "  l0", "- l1", "  l2", "  l3", "...", "  l6", "  l7", "+ new", "  l8", "  l9"
        ]
    );
}
