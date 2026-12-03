//! D-147: `xtask check-tests` and `xtask sealed-run` with a product workspace
//! beside the gate's, through the real binary. The trees are synthetic; the
//! product root is named through `flynn::protected::PRODUCT_ROOT` only.

use flynn::protected::PRODUCT_ROOT;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn xtask(args: &[&str]) -> Out {
    let o = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .env_remove("GRID_TEST_SEED")
        .output()
        .unwrap();
    Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn put(root: &Path, rel: &str, text: &str) -> String {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_string()
}

/// The `::error` lines of a run, without the common title.
fn errors(o: &Out) -> Vec<String> {
    o.stdout
        .lines()
        .filter_map(|l| l.strip_prefix("::error title=xtask check-tests::"))
        .map(str::to_string)
        .collect()
}

const GATE_LIST: &str = r#"{"rust-suites":{"demo":{"status":"listed","testcases":{"tests::adds":{"ignored":false,"filter-match":{"status":"matches"}}}}}}"#;
const GATE_JUNIT: &str =
    r#"<testsuites><testcase name="tests::adds" classname="demo"/></testsuites>"#;

/// A repository with one gate crate (one test) and three heads: no product
/// workspace, a product root without its lock file, and one with it.
struct Repo {
    root: PathBuf,
    plain: String,
    unlocked: String,
    locked: String,
}

impl Repo {
    fn new(tag: &str) -> Repo {
        let root = flynn_testkit::tempdir(tag);
        let git = |args: &[&str]| flynn_testkit::git(&root, args);
        git(&["init", "-q"]);
        put(
            &root,
            "crates/demo/Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n",
        );
        put(
            &root,
            "crates/demo/src/lib.rs",
            "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() {\n        assert_eq!(super::add(2, 2), 4);\n    }\n}\n",
        );
        git(&["add", "-A"]);
        git(&["commit", "-qm", "gate"]);
        let plain = git(&["rev-parse", "HEAD"]);
        put(
            &root,
            &format!("{PRODUCT_ROOT}/Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n",
        );
        git(&["add", "-A"]);
        git(&["commit", "-qm", "product root, no lock"]);
        let unlocked = git(&["rev-parse", "HEAD"]);
        put(
            &root,
            &format!("{PRODUCT_ROOT}/Cargo.lock"),
            "version = 4\n",
        );
        git(&["add", "-A"]);
        git(&["commit", "-qm", "product root, locked"]);
        let locked = git(&["rev-parse", "HEAD"]);
        put(&root, "ev/list.json", GATE_LIST);
        put(&root, "ev/junit.xml", GATE_JUNIT);
        Repo {
            root,
            plain,
            unlocked,
            locked,
        }
    }

    fn f(&self, rel: &str) -> String {
        self.root.join(rel).to_str().unwrap().to_string()
    }

    /// `check-tests --no-mutants` on `head` against the gate-only base, with
    /// the gate's evidence and `extra` arguments.
    fn check(&self, head: &str, extra: &[&str]) -> Out {
        let (list, junit, gd) = (
            self.f("ev/list.json"),
            self.f("ev/junit.xml"),
            self.f(".git"),
        );
        let mut args = vec![
            "check-tests",
            "--list",
            &list,
            "--junit",
            &junit,
            "--git-dir",
            &gd,
            "--base",
            &self.plain,
            "--head",
            head,
            "--no-mutants",
        ];
        args.extend(extra);
        xtask(&args)
    }
}

const LOCK_MISSING: &str = "product-lock-missing: the tree has a product workspace (flynnos/) without a Cargo.lock at its root: the judge fetches and builds it --locked, so the lock file must be committed";
const EVIDENCE_MISSING: &str = "product-evidence: the tree has a product workspace (flynnos/) but the tests-run evidence holds no product report (its fetch or build did not finish)";

#[test]
fn a_tree_without_a_product_workspace_is_judged_as_before() {
    let r = Repo::new("xt-pw-plain");
    // RINZLER and the canaries: no product options at all.
    let o = r.check(&r.plain, &[]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.trim_end().ends_with("check-tests: 1 tests passed"),
        "{}",
        o.stdout
    );
    // The judge's action: both options, naming files the run did not make.
    let (pl, pj) = (r.f("ev/product/list.json"), r.f("ev/product/junit.xml"));
    let o = r.check(&r.plain, &["--product-list", &pl, "--product-junit", &pj]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(errors(&o).is_empty(), "{}", o.stdout);
    // A product report for a tree without a product workspace is refused.
    put(&r.root, "ev/product/list.json", r#"{"rust-suites":{}}"#);
    let o = r.check(&r.plain, &["--product-list", &pl, "--product-junit", &pj]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        errors(&o),
        [
            "product-evidence: the tests-run evidence holds a product report, but the tree has no product workspace (flynnos/)"
        ]
    );
    let _ = std::fs::remove_dir_all(&r.root);
}

#[test]
fn the_two_product_options_go_together() {
    let r = Repo::new("xt-pw-usage");
    for one in ["--product-list", "--product-junit"] {
        let o = r.check(&r.plain, &[one, "x"]);
        assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
        assert!(
            o.stderr
                .starts_with("xtask check-tests: --product-list and --product-junit go together\n"),
            "{}",
            o.stderr
        );
    }
    let _ = std::fs::remove_dir_all(&r.root);
}

#[test]
fn a_product_workspace_needs_its_lock_file_and_its_own_report() {
    let r = Repo::new("xt-pw-product");
    let (pl, pj) = (r.f("ev/product/list.json"), r.f("ev/product/junit.xml"));
    let with = [
        "--product-list",
        pl.as_str(),
        "--product-junit",
        pj.as_str(),
    ];
    // No lock file: tests-run built nothing, so there is no report either.
    let o = r.check(&r.unlocked, &with);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert_eq!(errors(&o), [LOCK_MISSING, EVIDENCE_MISSING]);
    assert!(!o.stdout.contains("tests passed"), "{}", o.stdout);
    // The lock rule is the tree's state: it holds for a scoped check too.
    let o = r.check(&r.unlocked, &["--packages", "demo"]);
    assert_eq!(errors(&o), [LOCK_MISSING]);
    // Locked, no report: refused, with or without the options.
    for extra in [&with[..], &[]] {
        let o = r.check(&r.locked, extra);
        assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
        assert_eq!(errors(&o), [EVIDENCE_MISSING]);
    }
    // A check scoped to gate packages (RINZLER's zoo) does not demand it.
    let o = r.check(&r.locked, &["--packages", "demo"]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.trim_end().ends_with("check-tests: 1 tests passed"),
        "{}",
        o.stdout
    );
    // A report that does not parse.
    put(&r.root, "ev/product/list.json", "{");
    let o = r.check(&r.locked, &with);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        errors(&o),
        [format!(
            "product-evidence: product test evidence unusable: nextest list: bad JSON: {}",
            serde_json::from_str::<serde_json::Value>("{").unwrap_err()
        )]
    );
    // A report without a test.
    put(&r.root, "ev/product/list.json", r#"{"rust-suites":{}}"#);
    let o = r.check(&r.locked, &with);
    assert_eq!(
        errors(&o),
        ["product-evidence: product workspace: no tests"]
    );
    let _ = std::fs::remove_dir_all(&r.root);
}

#[test]
fn a_report_counts_for_its_own_workspace_only() {
    let r = Repo::new("xt-pw-mix");
    let (pl, pj) = (r.f("ev/product/list.json"), r.f("ev/product/junit.xml"));
    // The product run (a build script there needs no card) reports the gate
    // crate's test as passed, while the gate's own run did not run it.
    put(&r.root, "ev/product/list.json", GATE_LIST);
    put(&r.root, "ev/product/junit.xml", GATE_JUNIT);
    put(
        &r.root,
        "ev/list.json",
        r#"{"rust-suites":{"other":{"status":"listed","testcases":{"t":{"ignored":false,"filter-match":{"status":"matches"}}}}}}"#,
    );
    put(
        &r.root,
        "ev/junit.xml",
        r#"<testsuites><testcase name="t" classname="other"/></testsuites>"#,
    );
    let o = r.check(&r.locked, &["--product-list", &pl, "--product-junit", &pj]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        errors(&o),
        [
            "evidence-wrong-workspace: the product run reports a test of demo, which is not a product package: demo tests::adds (a workspace's tests count only from its own run)",
            "test-not-run: test in the source was not run (not compiled: cfg, target or manifest settings?): demo tests::adds",
        ]
    );
    let _ = std::fs::remove_dir_all(&r.root);
}

/// `--product` is a flag of `sealed-run` (it takes no value), and the run
/// still fails closed on its first bad input.
#[test]
fn sealed_run_takes_the_product_flag() {
    let d = flynn_testkit::tempdir("xt-pw-sealed");
    let p = |x: &str| d.join(x).to_str().unwrap().to_string();
    let o = xtask(&[
        "sealed-run",
        "--product",
        "--nextest",
        "/bin/false",
        "--image",
        "x",
        "--room",
        "r",
        "--src",
        "rel/src",
        "--target",
        &p("t"),
        "--meta",
        &p("m"),
        "--work",
        &p("w"),
        "--out",
        &p("o"),
    ]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout
            .contains("::error title=xtask sealed-run::sealed-room: bad path \"rel/src\""),
        "{}",
        o.stdout
    );
    // Not a flag of any other command.
    let o = xtask(&["check-ignored", "--product"]);
    assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
    let _ = std::fs::remove_dir_all(&d);
}
