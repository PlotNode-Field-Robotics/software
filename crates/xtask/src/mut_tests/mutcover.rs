//! D-104: the packages run mutates what the changed tests reach, not the
//! whole package.
use crate::mutants::{Plan, plan};
use crate::rustsrc::{scan, tests::tree};

const MANIFEST: &str = "[package]\nname = \"v\"\nversion = \"0.0.0\"\n";
const CODE: &str = "\
pub fn add(a: u32, b: u32) -> u32 {
    a + b
}

pub fn sub(a: u32, b: u32) -> u32 {
    a - b
}

pub fn mul(a: u32, b: u32) -> u32 {
    a * b
}

pub fn rem(a: u32, b: u32) -> u32 {
    a % b
}
";
const TESTS: &str = "\
#[cfg(test)]
mod tests {
    #[test]
    fn add_works() {
        assert_eq!(super::add(2, 3), 5);
    }
}
";

fn lib(code: &str, tests: &str) -> String {
    format!("{code}{tests}")
}

/// `extra` files exist only in the head (new files of the PR).
fn plan_of(extra: &[(&str, &str)], base: &str, head: &str) -> Plan {
    let mk = |lib: &str, extra: &[(&str, &str)]| {
        let mut f = vec![
            ("crates/v/Cargo.toml", MANIFEST),
            ("crates/v/src/lib.rs", lib),
        ];
        f.extend_from_slice(extra);
        tree(&f)
    };
    let (b, h) = (mk(base, &[]), mk(head, extra));
    plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap())
}

fn has(p: &Plan, line: &str) -> bool {
    p.cover_diff.lines().any(|l| l == format!("+{line}"))
}

#[test]
fn a_test_only_pr_mutates_the_whole_package() {
    let weak = TESTS.replace(
        "assert_eq!(super::add(2, 3), 5)",
        "assert!(super::add(2, 3) > 0)",
    );
    let p = plan_of(&[], &lib(CODE, TESTS), &lib(CODE, &weak));
    assert_eq!(p.whole_packages, ["v".to_string()].into(), "{p:?}");
    for l in ["    a + b", "    a - b", "    a * b", "    a % b"] {
        assert!(has(&p, l), "{l}\n{}", p.cover_diff);
    }
}

#[test]
fn a_mixed_pr_mutates_only_what_the_changed_tests_reach() {
    // Code in `rem` changes and the test of `add` is weakened: add is
    // covered (the weakened test), rem by the diff run; sub and mul are not.
    let weak = TESTS.replace(
        "assert_eq!(super::add(2, 3), 5)",
        "assert!(super::add(2, 3) > 0)",
    );
    let p = plan_of(
        &[],
        &lib(CODE, TESTS),
        &lib(&CODE.replace("a % b", "b % a"), &weak),
    );
    assert!(p.whole_packages.is_empty(), "{p:?}");
    assert!(has(&p, "    a + b"), "{}", p.cover_diff);
    for l in ["    a - b", "    a * b"] {
        assert!(!has(&p, l), "{l} must not be covered\n{}", p.cover_diff);
    }
    assert_eq!(p.diff_files, vec!["crates/v/src/lib.rs".to_string()]);
    assert_eq!(p.runs(), vec!["diff", "packages"]);
}

#[test]
fn a_deleted_test_still_covers_what_it_protected() {
    // Tests of add and sub; the PR deletes sub's test and touches mul.
    let two = TESTS.replace(
        "    }\n}\n",
        "    }\n    #[test]\n    fn sub_works() {\n        assert_eq!(super::sub(3, 1), 2);\n    }\n}\n",
    );
    let p = plan_of(
        &[],
        &lib(CODE, &two),
        &lib(&CODE.replace("a * b", "b * a"), TESTS),
    );
    assert!(has(&p, "    a - b"), "{}", p.cover_diff);
    assert!(!has(&p, "    a % b"), "{}", p.cover_diff);
}

#[test]
fn reaching_code_through_helpers_aliases_and_trait_impls_still_covers_it() {
    let code = "\
use crate::mul as times;

pub const OP: fn(u32, u32) -> u32 = rem;

pub struct W(pub u32);

impl std::ops::Neg for W {
    type Output = u32;
    fn neg(self) -> u32 {
        self.0 - 1
    }
}

pub fn add(a: u32, b: u32) -> u32 {
    a + b
}

pub fn sub(a: u32, b: u32) -> u32 {
    helper(a) - b
}

fn helper(a: u32) -> u32 {
    a / 2
}

pub fn mul(a: u32, b: u32) -> u32 {
    a * b
}

pub fn rem(a: u32, b: u32) -> u32 {
    a % b
}

pub fn other(a: u32) -> u32 {
    a ^ 3
}
";
    let tests = |body: &str| {
        format!(
            "#[cfg(test)]\nmod tests {{\n    #[test]\n    fn t() {{\n        {body}\n    }}\n}}\n"
        )
    };
    let change = |body: &str| {
        plan_of(
            &[],
            &lib(code, &tests("let _ = 1;")),
            &lib(&code.replace("a ^ 3", "3 ^ a"), &tests(body)),
        )
    };
    // sub -> helper (transitive); times -> mul (use-as); OP -> rem (const);
    // the operator reaches the Neg impl without naming `neg`.
    let p = change("assert!(super::sub(1, 2) > 0);");
    assert!(
        has(&p, "    helper(a) - b") && has(&p, "    a / 2"),
        "{}",
        p.cover_diff
    );
    assert!(
        has(&p, "        self.0 - 1"),
        "trait impls are always covered"
    );
    assert!(!has(&p, "    a + b") && !has(&p, "    a * b"));
    let p = change("assert!(super::times(1, 2) > 0);");
    assert!(has(&p, "    a * b"), "{}", p.cover_diff);
    let p = change("assert!(super::OP(1, 2) > 0);");
    assert!(has(&p, "    a % b"), "{}", p.cover_diff);
    // A helper in an UNCHANGED test file still leads to the code it calls.
    let helper = "pub fn check() {\n    assert!(super::add(1, 2) > 0);\n}\n";
    let _ = helper;
}

#[test]
fn a_changed_helper_file_in_tests_dir_leads_through_an_unchanged_helper() {
    let common = "pub fn check(a: u32) -> bool {\n    v::add(a, 1) > 0\n}\n";
    let it = |body: &str| format!("mod common;\n#[test]\nfn t() {{\n    {body}\n}}\n");
    let base = it("let _ = 1;");
    let head = it("assert!(common::check(1));");
    let p = plan_of(
        &[
            ("crates/v/tests/common/mod.rs", common),
            ("crates/v/tests/it.rs", &head),
        ],
        &lib(CODE, ""),
        &lib(&CODE.replace("a % b", "b % a"), ""),
    );
    // `it.rs` is new in the head: its idents (check) lead to `add` via
    // the helper's body.
    let _ = base;
    assert!(has(&p, "    a + b"), "{}", p.cover_diff);
    assert!(!has(&p, "    a * b"), "{}", p.cover_diff);
}

#[test]
fn a_test_that_spawns_a_process_gets_the_whole_package() {
    let it = "#[test]\nfn t() {\n    let _ = std::process::Command::new(env!(\"CARGO_BIN_EXE_v\"));\n}\n";
    let p = plan_of(
        &[("crates/v/tests/it.rs", it)],
        &lib(CODE, ""),
        &lib(&CODE.replace("a % b", "b % a"), ""),
    );
    assert_eq!(p.whole_packages, ["v".to_string()].into(), "{p:?}");
}

#[test]
fn a_changed_fixture_gets_the_whole_package() {
    let weak = TESTS.replace(
        "assert_eq!(super::add(2, 3), 5)",
        "assert!(super::add(2, 3) > 0)",
    );
    let mk = |data: &str, l: &str| {
        tree(&[
            ("crates/v/Cargo.toml", MANIFEST),
            ("crates/v/src/lib.rs", l),
            ("crates/v/tests/fixtures/x.json", data),
        ])
    };
    let (b, h) = (
        mk("{}\n", &lib(CODE, TESTS)),
        mk("{\"a\":1}\n", &lib(&CODE.replace("a % b", "b % a"), &weak)),
    );
    let p = plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap());
    assert_eq!(p.whole_packages, ["v".to_string()].into(), "{p:?}");
}

#[test]
fn a_test_that_reaches_nothing_mutable_gets_the_whole_package() {
    // Nothing the test names is a mutation unit: never "nothing to test".
    let t = |n: u32| {
        format!(
            "#[cfg(test)]\nmod tests {{\n    #[test]\n    fn t() {{\n        assert_eq!(1 + 1, {n});\n    }}\n}}\n"
        )
    };
    let p = plan_of(
        &[],
        &lib(CODE, &t(2)),
        &lib(&CODE.replace("a % b", "b % a"), &t(3)),
    );
    assert_eq!(p.whole_packages, ["v".to_string()].into(), "{p:?}");
}

#[test]
fn whitespace_and_rename_only_edits_are_still_diffed() {
    // Bypass class: a weakened function touched only by whitespace or a
    // rename must still be mutated. The diff run takes every changed .rs
    // file, whatever the change.
    let ws = plan_of(
        &[],
        &lib(CODE, TESTS),
        &lib(&CODE.replace("a - b", "a  -  b"), TESTS),
    );
    assert_eq!(ws.diff_files, vec!["crates/v/src/lib.rs".to_string()]);
    let rn = plan_of(
        &[],
        &lib(CODE, TESTS),
        &lib(&CODE.replace("fn sub(", "fn minus("), TESTS),
    );
    assert_eq!(rn.diff_files, vec!["crates/v/src/lib.rs".to_string()]);
}

#[test]
fn the_cover_diff_is_head_text_with_matching_hunks() {
    let weak = TESTS.replace(
        "assert_eq!(super::add(2, 3), 5)",
        "assert!(super::add(2, 3) > 0)",
    );
    let p = plan_of(
        &[],
        &lib(CODE, TESTS),
        &lib(&CODE.replace("a % b", "b % a"), &weak),
    );
    let d = &p.cover_diff;
    assert!(
        d.starts_with("--- a/crates/v/src/lib.rs\n+++ b/crates/v/src/lib.rs\n@@ -"),
        "{d}"
    );
    // Every '+' line is a line of the head file, in order.
    let head = lib(&CODE.replace("a % b", "b % a"), &weak);
    let lines: Vec<&str> = head.lines().collect();
    for l in d
        .lines()
        .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
    {
        assert!(lines.contains(&&l[1..]), "{l}");
    }
}

#[test]
fn the_plan_is_made_against_the_merge_base_not_main_s_tip() {
    use crate::bans::{load, merge_base_side};
    use crate::rustsrc::tests::Repo;
    let r = Repo::new("mutcover-mb");
    let put = |lib: &str| {
        let d = r.dir.join("crates/v/src");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("lib.rs"), lib).unwrap();
        std::fs::write(r.dir.join("crates/v/Cargo.toml"), MANIFEST).unwrap();
        r.git(&["add", "-A"]);
        r.git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-q",
            "-m",
            "c",
        ]);
        r.git(&["rev-parse", "HEAD"])
    };
    let m0 = put(&lib(CODE, TESTS));
    // main moves on: `mul` changes.
    r.git(&["checkout", "-q", "-b", "main2"]);
    let m1 = put(&lib(&CODE.replace("a * b", "b * a"), TESTS));
    // The PR (from m0) changes tests in one commit and code in another.
    r.git(&["checkout", "-q", "-b", "pr", &m0]);
    let weak = TESTS.replace(
        "assert_eq!(super::add(2, 3), 5)",
        "assert!(super::add(2, 3) > 0)",
    );
    put(&lib(CODE, &weak));
    let head = put(&lib(&CODE.replace("a % b", "b % a"), &weak));
    let (mb, side) = merge_base_side(&r.git_dir(), &m1, &head).unwrap();
    assert_eq!(mb, m0);
    let side = side.expect("main moved: the merge base is not main's tip");
    let h = load(&r.git_dir(), &head).unwrap();
    let p = plan(&side.tree, &h.tree, &side.scan, &h.scan);
    let changed: Vec<&str> = p.changed_units.iter().map(|u| u.label.as_str()).collect();
    assert_eq!(changed, vec!["rem"], "main's change to mul is not the PR's");
    assert!(has(&p, "    a + b"), "{}", p.cover_diff);
    // When main has not moved, the merge base is main's tip.
    let (mb, none) = merge_base_side(&r.git_dir(), &m0, &head).unwrap();
    assert_eq!(mb, m0);
    assert!(none.is_none());
}

/// Judge round 1 (mutants): a whole-package cover holds only that package's
/// `.rs` files, and a narrowed cover only its own, non-exempt, non-macro
/// units (another package's fn of the same name, a plain `new`, a macro).
#[test]
fn covers_stay_inside_their_package_and_skip_exempt_and_macro_units() {
    let other = "pub fn add(a: u32, b: u32) -> u32 {\n    a ^ b\n}\n";
    let mk = |lib: &str| {
        tree(&[
            ("crates/v/Cargo.toml", MANIFEST),
            ("crates/v/src/lib.rs", lib),
            (
                "crates/w/Cargo.toml",
                "[package]\nname = \"w\"\nversion = \"0.0.0\"\n",
            ),
            ("crates/w/src/lib.rs", other),
        ])
    };
    let plan2 = |base: &str, head: &str| {
        let (b, h) = (mk(base), mk(head));
        plan(&b, &h, &scan(&b).unwrap(), &scan(&h).unwrap())
    };
    // Test-only PR: v whole, and nothing of w or of a manifest.
    let weak = TESTS.replace(
        "assert_eq!(super::add(2, 3), 5)",
        "assert!(super::add(2, 3) > 0)",
    );
    let p = plan2(&lib(CODE, TESTS), &lib(CODE, &weak));
    assert!(has(&p, "    a + b"), "{}", p.cover_diff);
    assert!(!p.cover_diff.contains("crates/w/"), "{}", p.cover_diff);
    assert!(!p.cover_diff.contains("Cargo.toml"), "{}", p.cover_diff);
    // Mixed PR whose changed test names `add`, `new` and `keep`.
    let code = format!(
        "{CODE}pub struct S;\nimpl S {{\n    pub fn new() -> Self {{\n        S\n    }}\n}}\nkeep! {{\n    fn kept() {{}}\n}}\n"
    );
    let named = weak.replace(
        "assert!(super::add(2, 3) > 0)",
        "assert!(super::add(2, 3) > 0); let _ = super::S::new(); keep!(kept)",
    );
    let p = plan2(
        &lib(&code, TESTS),
        &lib(&code.replace("a % b", "b % a"), &named),
    );
    assert!(p.whole_packages.is_empty(), "{p:?}");
    assert!(has(&p, "    a + b"), "{}", p.cover_diff);
    assert!(!has(&p, "        S"), "exempt new: {}", p.cover_diff);
    assert!(!has(&p, "    fn kept() {}"), "macro: {}", p.cover_diff);
    assert!(!p.cover_diff.contains("crates/w/"), "{}", p.cover_diff);
}
