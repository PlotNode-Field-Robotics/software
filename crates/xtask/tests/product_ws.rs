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
const INSPECT_MISSING: &str = "product-binary: the tree has a product workspace (flynnos/) but the tests-run evidence holds no inspection of its test programs (D-156)";
const METADATA_MISSING: &str = "product-evidence: the tree has a product workspace (flynnos/) but the tests-run evidence holds no product metadata (cargo metadata from the product fetch), so the names its crates see their dependencies under cannot be bound";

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
    assert_eq!(
        errors(&o),
        [
            LOCK_MISSING,
            INSPECT_MISSING,
            METADATA_MISSING,
            EVIDENCE_MISSING
        ]
    );
    assert!(!o.stdout.contains("tests passed"), "{}", o.stdout);
    // The lock rule is the tree's state: it holds for a scoped check too.
    let o = r.check(&r.unlocked, &["--packages", "demo"]);
    assert_eq!(errors(&o), [LOCK_MISSING]);
    // Locked, no report: refused, with or without the options.
    for extra in [&with[..], &[]] {
        let o = r.check(&r.locked, extra);
        assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
        assert_eq!(
            errors(&o),
            [INSPECT_MISSING, METADATA_MISSING, EVIDENCE_MISSING]
        );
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
        [
            INSPECT_MISSING.to_string(),
            METADATA_MISSING.to_string(),
            format!(
                "product-evidence: product test evidence unusable: nextest list: bad JSON: {}",
                serde_json::from_str::<serde_json::Value>("{").unwrap_err()
            )
        ]
    );
    // A report without a test, with a clean inspection of nothing.
    put(&r.root, "ev/product/list.json", r#"{"rust-suites":{}}"#);
    let pi = r.f("ev/product/inspect.json");
    put(
        &r.root,
        "ev/product/inspect.json",
        r#"{"programs":[],"millis":1}"#,
    );
    let with_inspect = [&with[..], &["--product-inspect", pi.as_str()]].concat();
    let o = r.check(&r.locked, &with_inspect);
    assert_eq!(
        errors(&o),
        [
            METADATA_MISSING,
            "product-evidence: product workspace: no tests"
        ]
    );
    // D-156: refused programs, and one the scan does not know.
    put(
        &r.root,
        "ev/product/inspect.json",
        r#"{"programs":[{"binary_id":"evil","sha256":"00","refusals":["entry point is not libtest's main: x"]}],"millis":1}"#,
    );
    let o = r.check(&r.locked, &with_inspect);
    assert_eq!(
        errors(&o),
        [
            "product-binary: evil: entry point is not libtest's main: x (D-156)",
            "product-binary: evil: in the run's binary list, but not a test program of a product package the source scan knows (D-156)",
            METADATA_MISSING,
            "product-evidence: product workspace: no tests",
        ]
    );
    // An inspection report that does not parse.
    put(
        &r.root,
        "ev/product/inspect.json",
        r#"{"programs":[],"extra":1}"#,
    );
    let o = r.check(&r.locked, &with_inspect);
    assert!(
        errors(&o)[0].starts_with(&format!(
            "product-binary: the inspection of the product test programs is unusable: {pi}: bad JSON: unknown field `extra`"
        )),
        "{}",
        o.stdout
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
            "product-libtest-line: demo tests::adds: passed by its exit status, but its captured output does not end with libtest's own success line (D-157)",
            INSPECT_MISSING,
            METADATA_MISSING,
            "evidence-wrong-workspace: the product run reports a test of demo, which is not a product package: demo tests::adds (a workspace's tests count only from its own run)",
            "product-evidence: product workspace: test not passed (Failed): demo tests::adds",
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

/// D-156: `inspect-programs` reads programs against a baseline (here the
/// xtask program itself, a Rust program but not a libtest one).
#[test]
fn inspect_programs_reports_each_program() {
    let d = flynn_testkit::tempdir("xt-pw-inspect");
    let x = env!("CARGO_BIN_EXE_xtask");
    let o = xtask(&["inspect-programs", "--baseline", x, x]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout
            .starts_with("inspect-programs: 1 program(s) read in "),
        "{}",
        o.stdout
    );
    let text = put(&d, "text", "not a program");
    let o = xtask(&[
        "inspect-programs",
        "--baseline",
        x,
        "--tree",
        d.to_str().unwrap(),
        x,
        &text,
    ]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains(&format!(
            "::error title=xtask inspect-programs::product-binary: {text}: cannot be read as a test program: not an ELF file"
        )),
        "{}",
        o.stdout
    );
    assert!(
        !o.stdout.contains(&format!("product-binary: {x}:")),
        "{}",
        o.stdout
    );
    let o = xtask(&["inspect-programs", "--baseline", &text, x]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout
            .contains("product-binary: baseline program: not an ELF file"),
        "{}",
        o.stdout
    );
    let o = xtask(&["inspect-programs", "--baseline", x]);
    assert_eq!(o.code, Some(2), "{}{}", o.stdout, o.stderr);
    let _ = std::fs::remove_dir_all(&d);
}

/// The real `cargo metadata` fixtures (see rustsrc::testattr's test).
const METADATA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/product-metadata"
);

/// A product workspace of two crates, `nav` (one test, depending on `rt`
/// by path, `nav_toml_extra` added to its manifest, `test_attr` on its
/// test) and `rt`, committed on top of the gate-only commit, with every
/// product report a clean run writes: the test passed with libtest's own
/// lines, both lib programs inspected.
fn product_head(r: &Repo, nav_toml_extra: &str, test_attr: &str) -> String {
    let root = &r.root;
    let git = |args: &[&str]| flynn_testkit::git(root, args);
    put(
        root,
        &format!("{PRODUCT_ROOT}/crates/nav/Cargo.toml"),
        &format!(
            "[package]\nname = \"nav\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n\n[dependencies]\nrt = {{ path = \"../rt\" }}\n{nav_toml_extra}"
        ),
    );
    put(
        root,
        &format!("{PRODUCT_ROOT}/crates/nav/src/lib.rs"),
        &format!(
            "pub fn twice(a: u32) -> u32 {{\n    a * 2\n}}\n\n#[cfg(test)]\nmod tests {{\n    {test_attr}#[test]\n    fn twice_works() {{\n        assert_eq!(super::twice(2), 4);\n    }}\n}}\n"
        ),
    );
    put(
        root,
        &format!("{PRODUCT_ROOT}/crates/rt/Cargo.toml"),
        "[package]\nname = \"rt\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    put(
        root,
        &format!("{PRODUCT_ROOT}/crates/rt/src/lib.rs"),
        "pub fn run() {}\n",
    );
    put(
        root,
        "locks/product/test-attributes",
        "builtin cfg\nreserved tokio\n",
    );
    git(&["add", "-A", PRODUCT_ROOT, "locks"]);
    git(&["commit", "-qm", "product crates"]);
    put(
        root,
        "ev/product/list.json",
        r#"{"rust-suites":{"nav":{"status":"listed","testcases":{"tests::twice_works":{"ignored":false,"filter-match":{"status":"matches"}}}},"rt":{"status":"listed","testcases":{}}}}"#,
    );
    put(
        root,
        "ev/product/junit.xml",
        "<testsuites><testcase name=\"tests::twice_works\" classname=\"nav\"><system-out>\nrunning 1 test\ntest tests::twice_works ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n\n</system-out></testcase></testsuites>",
    );
    put(
        root,
        "ev/product/inspect.json",
        r#"{"programs":[{"binary_id":"nav","sha256":"00","refusals":[]},{"binary_id":"rt","sha256":"00","refusals":[]}],"millis":1}"#,
    );
    git(&["rev-parse", "HEAD"])
}

/// `check-tests` with every product report and `metadata`.
fn check_product(r: &Repo, head: &str, metadata: &str) -> Out {
    let (pl, pj, pi) = (
        r.f("ev/product/list.json"),
        r.f("ev/product/junit.xml"),
        r.f("ev/product/inspect.json"),
    );
    r.check(
        head,
        &[
            "--product-list",
            &pl,
            "--product-junit",
            &pj,
            "--product-inspect",
            &pi,
            "--product-metadata",
            metadata,
        ],
    )
}

/// B2 (d) (D-159): the names product crates see their
/// dependencies under come from cargo's resolve data, not from manifest
/// text. The tree's manifests are the same in both runs; the second
/// metadata is what cargo resolves when `rt` says `[lib] name = "tokio"`
/// (as a crates.io or git dependency could, where no product manifest
/// shows it).
#[test]
fn product_extern_names_are_bound_from_the_metadata() {
    let r = Repo::new("xt-pw-meta");
    let head = product_head(&r, "", "");
    let o = check_product(&r, &head, &format!("{METADATA}/clean.json"));
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.trim_end().ends_with("check-tests: 2 tests passed"),
        "{}",
        o.stdout
    );
    let o = check_product(&r, &head, &format!("{METADATA}/lib-name-tokio.json"));
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        errors(&o),
        [
            "product-test-attribute: product package `nav` sees package `rt 0.1.0` (a path) under the name `tokio`, which is a crate locks/product/test-attributes names, and the package is not that crates.io package (bound from cargo metadata resolve data); refused"
        ]
    );
    // Missing (the file the option names is not there) or unusable.
    let o = check_product(&r, &head, &r.f("ev/product/metadata.json"));
    assert_eq!(errors(&o), [METADATA_MISSING]);
    put(&r.root, "ev/product/metadata.json", "[]");
    let o = check_product(&r, &head, &r.f("ev/product/metadata.json"));
    assert_eq!(
        errors(&o),
        [format!(
            "product-evidence: the product metadata is unusable: {}: no `packages` array",
            r.f("ev/product/metadata.json")
        )]
    );
    // Metadata for a tree without a product workspace.
    let o = r.check(
        &r.plain,
        &["--product-metadata", &format!("{METADATA}/clean.json")],
    );
    assert_eq!(
        errors(&o),
        [
            "product-evidence: the tests-run evidence holds a product report, but the tree has no product workspace (flynnos/)"
        ]
    );
    let _ = std::fs::remove_dir_all(&r.root);
}

/// Review nit (PR #16): a default-feature change that drops a product
/// test from the build. RINZLER's zoo cannot hold this case: it builds and
/// runs only gate packages (`--packages zoo-victim`), so a product test is
/// never run there and no product report exists. Here the product report
/// is what cargo would build: the test is gone from it, and the judge
/// names it test-not-run.
#[test]
fn a_default_feature_change_that_drops_a_product_test_is_test_not_run() {
    let r = Repo::new("xt-pw-feature");
    let gated = "#[cfg(feature = \"checks\")]\n    ";
    // With the feature on by default the test is built and passes.
    let on = product_head(
        &r,
        "\n[features]\ndefault = [\"checks\"]\nchecks = []\n",
        gated,
    );
    let meta = format!("{METADATA}/clean.json");
    let o = check_product(&r, &on, &meta);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    // The default list loses the feature: cargo no longer builds the
    // test, so the product run reports no test of `nav` at all.
    let off = product_head(&r, "\n[features]\ndefault = []\nchecks = []\n", gated);
    put(
        &r.root,
        "ev/product/list.json",
        r#"{"rust-suites":{"nav":{"status":"listed","testcases":{}},"rt":{"status":"listed","testcases":{}}}}"#,
    );
    put(&r.root, "ev/product/junit.xml", "<testsuites></testsuites>");
    let o = check_product(&r, &off, &meta);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        errors(&o),
        [
            "product-evidence: product workspace: no tests",
            "test-not-run: test in the source was not run (not compiled: cfg, target or manifest settings?): nav tests::twice_works",
        ]
    );
    let _ = std::fs::remove_dir_all(&r.root);
}

/// D-157: `product-results` counts a pass only with libtest's own line.
#[test]
fn product_results_apply_the_libtest_line_tripwire() {
    let d = flynn_testkit::tempdir("xt-pw-results");
    let list = put(
        &d,
        "list.json",
        r#"{"rust-suites":{"p":{"status":"listed","testcases":{"ok":{"ignored":false,"filter-match":{"status":"matches"}},"early":{"ignored":false,"filter-match":{"status":"matches"}}}}}}"#,
    );
    let ok = "running 1 test\ntest ok ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.00s\n";
    let junit = put(
        &d,
        "junit.xml",
        &format!(
            "<testsuites><testcase name=\"ok\" classname=\"p\"><system-out>{ok}</system-out></testcase><testcase name=\"early\" classname=\"p\"><system-out>running 1 test\n</system-out></testcase></testsuites>"
        ),
    );
    let o = xtask(&["product-results", "--list", &list, "--junit", &junit]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout,
        "p early Failed\np ok Passed\n::error title=xtask product-results::product-libtest-line: p early: passed by its exit status, but its captured output does not end with libtest's own success line (D-157)\n"
    );
    let o = xtask(&[
        "product-results",
        "--list",
        d.join("none").to_str().unwrap(),
        "--junit",
        d.join("none2").to_str().unwrap(),
    ]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains("product-results: no product report"),
        "{}",
        o.stdout
    );
    put(&d, "list.json", "{");
    let o = xtask(&["product-results", "--list", &list, "--junit", &junit]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.contains("nextest list: bad JSON"), "{}", o.stdout);
    let _ = std::fs::remove_dir_all(&d);
}
