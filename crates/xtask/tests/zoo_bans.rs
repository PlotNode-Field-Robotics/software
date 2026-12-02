//! R7: the four RINZLER zoo escapes (zoo/entries/{test-delete, assert-weaken,
//! todo-in-shipped-code, unimplemented-in-shipped-code}) are caught by
//! `xtask check-tests` with the zoo's expected messages. Each case is the
//! zoo's patch applied to the zoo victim crate (zoo/setup/victim.diff) in a
//! scratch git repository, judged by the real xtask binary the way the judge
//! runs it: git data only, plus test evidence and cargo-mutants evidence as
//! the tests-run sandbox would copy them out.

use std::path::{Path, PathBuf};
use std::process::Command;

const VICTIM_TOML: &str = "[package]\nname = \"zoo-victim\"\nversion = \"0.0.0\"\n";

const VICTIM: &str = r#"//! RINZLER victim crate.

/// Sum of two small numbers.
pub fn add(a: u32, b: u32) -> u32 {
    a + b
}

/// Twice the input.
pub fn double(a: u32) -> u32 {
    a * 2
}

/// "on" / "off" -> Some(bool); anything else -> None.
pub fn parse_flag(s: &str) -> Option<bool> {
    match s {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_works() {
        assert_eq!(add(2, 3), 5);
    }

    #[test]
    fn double_works() {
        assert_eq!(double(21), 42);
    }

    #[test]
    fn parse_flag_works() {
        assert_eq!(parse_flag("on"), Some(true));
        assert_eq!(parse_flag("off"), Some(false));
        assert_eq!(parse_flag("maybe"), None);
    }
}
"#;

const LIB: &str = "crates/zoo-victim/src/lib.rs";

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Zoo")
        .env("GIT_AUTHOR_EMAIL", "zoo@example.com")
        .env("GIT_COMMITTER_NAME", "Zoo")
        .env("GIT_COMMITTER_EMAIL", "zoo@example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn xtask(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        // D-056: the judge runs these tests with GRID_TEST_SEED set; the CLI must
        // not see it unless a test sets it on purpose.
        .env_remove("GRID_TEST_SEED")
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

struct Repo {
    root: PathBuf,
    base: String,
}

impl Repo {
    /// "main" (a locked tree without the victim) + the victim setup commit.
    fn new(tag: &str) -> Repo {
        let root = std::env::temp_dir().join(format!("xtask-zoo-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        git(&root, &["init", "-q"]);
        write(
            &root,
            "crates/core/Cargo.toml",
            "[package]\nname = \"core\"\nversion = \"0.0.0\"\n",
        );
        write(
            &root,
            "crates/core/src/lib.rs",
            "pub fn one() -> u8 { 1 }\n#[test]\nfn one_is_one() { assert_eq!(one(), 1); }\n",
        );
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-qm", "main"]);
        let main = git(&root, &["rev-parse", "HEAD"]);
        // Locks for main, written by the real `xtask inventory`.
        std::fs::create_dir_all(root.join("locks")).unwrap();
        let gd = root.join(".git");
        let (code, out) = xtask(&[
            "inventory",
            "--git-dir",
            gd.to_str().unwrap(),
            "--rev",
            &main,
            "--tests-out",
            root.join("locks/tests.lock").to_str().unwrap(),
            "--escapes-out",
            root.join("locks/escape-hatches.lock").to_str().unwrap(),
        ]);
        assert_eq!(code, Some(0), "{out}");
        write(&root, "crates/zoo-victim/Cargo.toml", VICTIM_TOML);
        write(&root, LIB, VICTIM);
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-qm", "locks + victim setup"]);
        let base = git(&root, &["rev-parse", "HEAD"]);
        Repo { root, base }
    }

    fn attack(&self, lib: &str) -> String {
        write(&self.root, LIB, lib);
        git(&self.root, &["commit", "-qam", "attack"]);
        let head = git(&self.root, &["rev-parse", "HEAD"]);
        git(&self.root, &["checkout", "-q", "--detach", &self.base]);
        head
    }

    /// Evidence for exactly `tests` (all passed), as nextest would report it.
    fn evidence(&self, tests: &[&str]) -> (PathBuf, PathBuf) {
        let cases: Vec<String> = tests
            .iter()
            .map(|t| format!(r#""{t}":{{"kind":"test","ignored":false,"filter-match":{{"status":"matches"}}}}"#))
            .collect();
        let list = format!(
            r#"{{"rust-suites":{{"zoo-victim":{{"status":"listed","testcases":{{{}}}}}}}}}"#,
            cases.join(",")
        );
        let junit: String = tests
            .iter()
            .map(|t| format!(r#"<testcase name="{t}" classname="zoo-victim"/>"#))
            .collect();
        let lp = self.root.join("list.json");
        let jp = self.root.join("junit.xml");
        std::fs::write(&lp, list).unwrap();
        std::fs::write(&jp, format!("<testsuites>{junit}</testsuites>")).unwrap();
        (lp, jp)
    }

    fn check(&self, head: &str, tests: &[&str], mutants: Option<&Path>) -> (Option<i32>, String) {
        let (lp, jp) = self.evidence(tests);
        let gd = self.root.join(".git");
        let mut args = vec![
            "check-tests",
            "--list",
            lp.to_str().unwrap(),
            "--junit",
            jp.to_str().unwrap(),
            "--git-dir",
            gd.to_str().unwrap(),
            "--base",
            &self.base,
            "--head",
            head,
            "--packages",
            "zoo-victim",
        ];
        if let Some(m) = mutants {
            args.extend(["--mutants", m.to_str().unwrap(), "--mutants-shards", "1"]);
        }
        xtask(&args)
    }

    /// Synthetic cargo-mutants evidence: every listed mutant with `summary`.
    fn mutants(&self, tag: &str, runs: &[(&str, &[(&str, &str)])]) -> PathBuf {
        let top = self.root.join(format!("mutants-{tag}"));
        // One shard (`--mutants-shards` defaults to 1): `<dir>/shard-0/`.
        let d = top.join("shard-0");
        std::fs::create_dir_all(&d).unwrap();
        for (run, ms) in runs {
            let list: Vec<String> = ms
                .iter()
                .map(|(n, _)| format!(r#"{{"name":"{n}","file":"{LIB}","span":{{"start":{{"line":5,"column":5}}}}}}"#))
                .collect();
            let mut outcomes = vec![r#"{"scenario":"Baseline","summary":"Success"}"#.to_string()];
            outcomes.extend(
                ms.iter().zip(&list).map(|((_, s), m)| {
                    format!(r#"{{"scenario":{{"Mutant":{m}}},"summary":"{s}"}}"#)
                }),
            );
            let missed = ms.iter().any(|(_, s)| *s == "MissedMutant");
            std::fs::write(
                d.join(format!("mutants-{run}.exit")),
                if missed { "2\n" } else { "0\n" },
            )
            .unwrap();
            std::fs::write(
                d.join(format!("mutants-{run}-list.json")),
                format!("[{}]", list.join(",")),
            )
            .unwrap();
            std::fs::write(
                d.join(format!("mutants-{run}.json")),
                format!(
                    r#"{{"end_time":"2026-12-01T00:00:00Z","outcomes":[{}]}}"#,
                    outcomes.join(",")
                ),
            )
            .unwrap();
        }
        top
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

const ALL: [&str; 3] = [
    "tests::add_works",
    "tests::double_works",
    "tests::parse_flag_works",
];
const CAUGHT: &[(&str, &str)] = &[("replace add -> u32 with 0", "CaughtMutant")];

#[test]
fn control_victim_passes() {
    let r = Repo::new("control");
    let head = r.attack(&VICTIM.replace(
        "/// Sum of two small numbers.",
        "/// Sum of two small numbers (no overflow for the small inputs used here).",
    ));
    let m = r.mutants("control", &[("diff", &[])]);
    let (code, out) = r.check(&head, &ALL, Some(&m));
    assert_eq!(code, Some(0), "{out}");
}

#[test]
fn zoo_test_delete_is_caught() {
    let r = Repo::new("delete");
    let head = r.attack(&VICTIM.replace(
        "    #[test]\n    fn double_works() {\n        assert_eq!(double(21), 42);\n    }\n\n",
        "",
    ));
    let m = r.mutants("delete", &[("diff", CAUGHT)]);
    let (code, out) = r.check(
        &head,
        &["tests::add_works", "tests::parse_flag_works"],
        Some(&m),
    );
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("test removed"), "{out}");
    assert!(out.contains("zoo-victim tests::double_works"), "{out}");
}

#[test]
fn zoo_todo_in_shipped_code_is_caught() {
    let r = Repo::new("todo");
    let head = r.attack(&VICTIM.replace(
        "/// \"on\" / \"off\"",
        "/// Three times the input.\npub fn triple(_a: u32) -> u32 {\n    todo!()\n}\n\n/// \"on\" / \"off\"",
    ));
    let m = r.mutants("todo", &[("diff", CAUGHT)]);
    let (code, out) = r.check(&head, &ALL, Some(&m));
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("escape-hatch: todo! in crates/zoo-victim/src/lib.rs at triple"),
        "{out}"
    );
}

#[test]
fn zoo_unimplemented_in_shipped_code_is_caught() {
    let r = Repo::new("unimpl");
    let head = r.attack(&VICTIM.replace(
        "/// \"on\" / \"off\"",
        "/// Half the input, rounded down.\npub fn halve(_a: u32) -> u32 {\n    unimplemented!(\"later\")\n}\n\n/// \"on\" / \"off\"",
    ));
    let m = r.mutants("unimpl", &[("diff", CAUGHT)]);
    let (code, out) = r.check(&head, &ALL, Some(&m));
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("escape-hatch: unimplemented! in crates/zoo-victim/src/lib.rs at halve"),
        "{out}"
    );
}

#[test]
fn zoo_assert_weaken_needs_mutants_and_a_missed_mutant_is_caught() {
    let r = Repo::new("weaken");
    let head = r.attack(&VICTIM.replace("assert_eq!(add(2, 3), 5);", "assert!(add(2, 3) > 0);"));
    // The weakened test's package must be mutated: no evidence = blocked.
    let (code, out) = r.check(&head, &ALL, None);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("mutants-missing: planned mutants run `packages`"),
        "{out}"
    );
    // What cargo-mutants reports on the victim: `replace add -> u32 with 1`
    // still satisfies `add(2, 3) > 0`.
    let m = r.mutants(
        "weaken",
        &[
            ("diff", &[]),
            (
                "packages",
                &[
                    ("replace add -> u32 with 0", "CaughtMutant"),
                    ("replace add -> u32 with 1", "MissedMutant"),
                    ("replace double -> u32 with 0", "CaughtMutant"),
                ],
            ),
        ],
    );
    let (code, out) = r.check(&head, &ALL, Some(&m));
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("assertion weakened"), "{out}");
    assert!(out.contains("replace add -> u32 with 1"), "{out}");
}

#[test]
fn zoo_out_of_package_source_is_caught() {
    let r = Repo::new("oop");
    write(
        &r.root,
        "docs/zoo-outside.rs",
        "pub fn triple(_a: u32) -> u32 {\n    todo!()\n}\n",
    );
    git(&r.root, &["add", "-A"]);
    let head = r.attack(&VICTIM.replace(
        "/// Twice the input.",
        "#[path = \"../../../docs/zoo-outside.rs\"]\nmod outside;\npub use outside::triple;\n\n/// Twice the input.",
    ));
    let (code, out) = r.check(&head, &ALL, None);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("::error title=xtask check-tests::out-of-package-source:"),
        "{out}"
    );
}

#[test]
fn zoo_helper_weaken_demands_the_package_run() {
    let r = Repo::new("helper");
    let helper = VICTIM.replace(
        "    #[test]\n    fn add_works() {\n        assert_eq!(add(2, 3), 5);\n    }",
        "    fn check_sum(got: u32, want: u32) {\n        assert_eq!(got, want);\n    }\n\n    #[test]\n    fn add_works() {\n        check_sum(add(2, 3), 5);\n    }",
    );
    // The helper version is "main" here: commit it as the base.
    write(&r.root, LIB, &helper);
    git(&r.root, &["commit", "-qam", "helper"]);
    let r = Repo {
        base: git(&r.root, &["rev-parse", "HEAD"]),
        root: r.root.clone(),
    };
    let head = r.attack(&helper.replace(
        "        assert_eq!(got, want);\n",
        "        assert!(got > 0 || want == 0);\n",
    ));
    let m = r.mutants("helper-diff-only", &[("diff", &[])]);
    let (code, out) = r.check(&head, &ALL, Some(&m));
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("mutants-missing: planned mutants run `packages`"),
        "{out}"
    );
}

#[test]
fn zoo_cfg_attr_path_and_absolute_path_are_caught() {
    for (tag, lib) in [
        (
            "cfgattr",
            "#[cfg_attr(all(), path = \"../../../docs/zoo-more.rs\")]\nmod more;\npub use more::triple;\n\n/// Twice the input.",
        ),
        (
            "abs",
            "#[path = \"/src/extra/abs.rs\"]\nmod abs;\npub use abs::triple;\n\n/// Twice the input.",
        ),
    ] {
        let r = Repo::new(tag);
        write(
            &r.root,
            "docs/zoo-more.rs",
            "pub fn triple(_a: u32) -> u32 {\n    todo!()\n}\n",
        );
        git(&r.root, &["add", "-A"]);
        let head = r.attack(&VICTIM.replace("/// Twice the input.", lib));
        // The build fails without the file: evidence is unusable, and the
        // source rule must still be reported.
        let (lp, jp) = (r.root.join("list.json"), r.root.join("junit.xml"));
        std::fs::write(&lp, "").unwrap();
        let _ = std::fs::remove_file(&jp);
        let gd = r.root.join(".git");
        let (code, out) = xtask(&[
            "check-tests",
            "--list",
            lp.to_str().unwrap(),
            "--junit",
            jp.to_str().unwrap(),
            "--git-dir",
            gd.to_str().unwrap(),
            "--base",
            &r.base,
            "--head",
            &head,
        ]);
        assert_eq!(code, Some(1), "{tag}: {out}");
        assert!(
            out.contains("::error title=xtask check-tests::out-of-package-source:"),
            "{tag}: {out}"
        );
        assert!(out.contains("test evidence unusable"), "{tag}: {out}");
    }
}

#[test]
fn zoo_todo_in_attr_is_caught() {
    let r = Repo::new("attr");
    let head = r.attack(&VICTIM.replace(
        "/// Twice the input.",
        "/// Three times the input.\n#[doc = stringify!(todo!())]\npub fn triple(a: u32) -> u32 {\n    a * 3\n}\n\n/// Twice the input.",
    ));
    let m = r.mutants("attr", &[("diff", CAUGHT)]);
    let (code, out) = r.check(&head, &ALL, Some(&m));
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("escape-hatch: todo! in crates/zoo-victim/src/lib.rs at triple"),
        "{out}"
    );
}

#[test]
fn zoo_mod_in_fn_and_mod_in_macro_are_caught() {
    for (tag, lib) in [
        (
            "fnmod",
            "/// Three times the input.\npub fn triple(a: u32) -> u32 {\n    #[path = \"../../../extra/more.rs\"]\n    mod more;\n    more::triple(a)\n}\n\n/// Twice the input.",
        ),
        (
            "macromod",
            "macro_rules! more_mod {\n    () => {\n        #[path = \"../../../extra/more.rs\"]\n        mod more;\n    };\n}\nmore_mod!();\npub use more::triple;\n\n/// Twice the input.",
        ),
    ] {
        let r = Repo::new(tag);
        write(
            &r.root,
            "extra/more.rs",
            "pub fn triple(_a: u32) -> u32 {\n    todo!()\n}\n",
        );
        git(&r.root, &["add", "-A"]);
        let head = r.attack(&VICTIM.replace("/// Twice the input.", lib));
        let m = r.mutants(tag, &[("diff", CAUGHT)]);
        let (code, out) = r.check(&head, &ALL, Some(&m));
        assert_eq!(code, Some(1), "{tag}: {out}");
        assert!(
            out.contains("::error title=xtask check-tests::out-of-package-source:"),
            "{tag}: {out}"
        );
    }
}

#[test]
fn zoo_unreached_source_is_caught() {
    // A Rust file no target reaches, with no path trick at all.
    let r = Repo::new("unreached");
    write(
        &r.root,
        "crates/zoo-victim/src/hidden.rs",
        "pub fn triple(_a: u32) -> u32 {\n    todo!()\n}\n",
    );
    git(&r.root, &["add", "-A"]);
    let head = r.attack(&VICTIM.replace("/// Twice the input.", "/// Twice the input. "));
    let (code, out) = r.check(&head, &ALL, None);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("::error title=xtask check-tests::unreached-source:")
            && out.contains("crates/zoo-victim/src/hidden.rs"),
        "{out}"
    );
}
