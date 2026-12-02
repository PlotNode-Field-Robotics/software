use crate::evidence::{
    MAX_BUNDLE_BYTES, Privacy, TestResult, TestStatus, check_all_passed, make_bundle, parse_bundle,
    parse_junit,
};
use crate::util::Sha;

fn bundle_text() -> String {
    let head = Sha::parse("0123456789abcdef0123456789abcdef01234567").unwrap();
    let b = make_bundle(&head, vec![], Privacy::Unavailable);
    serde_json::to_string(&b).unwrap()
}

fn padded(len: usize) -> String {
    let mut t = bundle_text();
    assert!(t.len() <= len);
    t.push_str(&" ".repeat(len - t.len()));
    t
}

#[test]
fn bundle_size_limit_is_eight_mebibytes_inclusive() {
    assert_eq!(MAX_BUNDLE_BYTES, 8 * 1024 * 1024);
    // Comfortably under the limit but over 1 MiB and over 9 KiB.
    assert!(parse_bundle(&padded(2 * 1024 * 1024)).is_ok());
    // Exactly the limit is accepted, one byte more is refused.
    assert!(parse_bundle(&padded(MAX_BUNDLE_BYTES)).is_ok());
    let e = parse_bundle(&padded(MAX_BUNDLE_BYTES + 1)).unwrap_err();
    assert!(e.contains("too large"), "{e}");
}

fn not_run(n: usize) -> Vec<TestResult> {
    (0..n)
        .map(|i| TestResult {
            binary: "b".into(),
            name: format!("t{i}"),
            status: TestStatus::NotRun,
        })
        .collect()
}

#[test]
fn failing_tests_are_listed_up_to_twenty_then_counted() {
    let e = check_all_passed(&not_run(20)).unwrap_err();
    assert_eq!(e.len(), 20);
    assert!(e.iter().all(|l| l.starts_with("test not passed")), "{e:?}");
    let e = check_all_passed(&not_run(21)).unwrap_err();
    assert_eq!(e.len(), 21);
    assert_eq!(e[20], "... and 1 more tests not passed");
    let e = check_all_passed(&not_run(22)).unwrap_err();
    assert_eq!(e.len(), 21);
    assert_eq!(e[20], "... and 2 more tests not passed");
    assert_eq!(check_all_passed(&[]).unwrap_err(), vec!["no tests"]);
}

#[test]
fn junit_output_streams_do_not_fail_a_passing_case() {
    let xml = r#"<testsuites><testsuite name="s">
<testcase classname="b" name="out"><system-out>hello</system-out><system-err>e</system-err></testcase>
<testcase classname="b" name="props"><properties><property name="k" value="v"/></properties></testcase>
<testcase classname="b" name="bad"><failure message="x"/></testcase>
<testcase classname="b" name="skip"><skipped/></testcase>
<testcase classname="b" name="empty"/>
</testsuite></testsuites>"#;
    let m = parse_junit(xml).unwrap();
    let ok = |n: &str| m[&("b".to_string(), n.to_string())];
    assert!(ok("out"));
    assert!(ok("props"));
    assert!(!ok("bad"));
    assert!(!ok("skip"));
    assert!(ok("empty"));
    assert_eq!(m.len(), 5);
}

#[test]
fn junit_tags_outside_a_case_do_not_leak_into_the_next_one() {
    let xml = r#"<testsuites><testsuite name="s"><note/><testcase classname="b" name="a"></testcase></testsuite></testsuites>"#;
    let m = parse_junit(xml).unwrap();
    assert!(m[&("b".to_string(), "a".to_string())]);
}
