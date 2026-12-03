use crate::mutants::{
    FLOOR_LOCK, MISSED_LOCK, MUTANT_MISSED, MissedKey, Plan, RunEvidence, format_missed_lock,
    judge, judge_run, missed_key, parse_floor, parse_key_lock, plan, read_run, read_shards,
    write_plan,
};
use crate::rustsrc::{Tree, hash_str, scan};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn tree(files: &[(&str, &str)]) -> Tree {
    Tree {
        files: files
            .iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect(),
        oids: Default::default(),
        rs_paths: Default::default(),
    }
}

fn tmp(tag: &str) -> PathBuf {
    flynn_testkit::tempdir(&format!("xt-mut-{tag}"))
}

const MANIFEST: &str = "[package]\nname = \"v\"\nversion = \"0.0.0\"\n";
const LIB: &str = "pub fn add(a: u32, b: u32) -> u32 { a + b }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert_eq!(super::add(2, 3), 5); }\n}\n";

#[test]
fn plan_emptiness_needs_both_lists_empty() {
    let files = Plan {
        diff_files: vec!["crates/v/src/lib.rs".into()],
        ..Plan::default()
    };
    let pkgs = Plan {
        packages: ["v".to_string()].into(),
        ..Plan::default()
    };
    assert!(!files.is_empty());
    assert!(!pkgs.is_empty());
    assert!(Plan::default().is_empty());
    assert_eq!(files.runs(), vec!["diff"]);
    assert_eq!(pkgs.runs(), vec!["packages"]);
}

/// D-115: the nightly's full run is one run, `full`, never empty, with
/// every unit of the head tree and nothing counted as changed.
#[test]
fn full_plan_is_the_full_run_over_every_unit() {
    let t = tree(&[
        ("crates/v/Cargo.toml", MANIFEST),
        ("crates/v/src/lib.rs", LIB),
    ]);
    let sc = scan(&t).unwrap();
    let p = Plan::full(&sc);
    assert!(p.full && !p.is_empty());
    assert_eq!(p.runs(), vec!["full"]);
    assert_eq!(p.head_units, sc.units);
    assert!(!p.head_units.is_empty());
    assert!(p.changed_units.is_empty() && p.diff_files.is_empty() && p.packages.is_empty());
    // Full wins over any other list.
    let both = Plan {
        diff_files: vec!["crates/v/src/lib.rs".into()],
        full: true,
        ..Plan::default()
    };
    assert_eq!(both.runs(), vec!["full"]);
    // Full evidence lives under run name `full`: none at all is missing.
    let errs = judge(&p, Some(&tmp("full-none")), 2, &t).unwrap();
    assert_eq!(errs.len(), 2, "{errs:?}");
    assert!(
        errs.iter()
            .all(|e| e.starts_with("mutants-missing: planned mutants run `full shard "))
    );
}

/// B1: a full night keeps the changed units, packages and their
/// directories of the plan since the floor (rule 1 and D-058), and runs only
/// the full run.
#[test]
fn full_since_keeps_rule_1_and_d058_from_the_floor() {
    let base = tree(&[
        ("crates/v/Cargo.toml", MANIFEST),
        ("crates/v/src/lib.rs", LIB),
    ]);
    let changed = LIB.replace("a + b", "a.wrapping_add(b)").replace(
        "assert_eq!(super::add(2, 3), 5);",
        "assert_eq!(super::add(2, 4), 6);",
    );
    let head = tree(&[
        ("crates/v/Cargo.toml", MANIFEST),
        ("crates/v/src/lib.rs", &changed),
    ]);
    let (bs, hs) = (scan(&base).unwrap(), scan(&head).unwrap());
    let since = plan(&base, &head, &bs, &hs);
    assert_eq!(since.changed_units.len(), 1);
    assert_eq!(since.packages, ["v".to_string()].into());
    let (units, dirs) = (since.changed_units.clone(), since.package_dirs.clone());
    assert_eq!(dirs.get("v").map(String::as_str), Some("crates/v"));
    let p = Plan::full_since(since, &hs);
    assert!(p.full);
    assert_eq!(p.runs(), vec!["full"]);
    assert_eq!(p.changed_units, units);
    assert_eq!(p.packages, ["v".to_string()].into());
    assert_eq!(p.package_dirs, dirs);
    assert_eq!(p.head_units, hs.units);
    assert!(p.diff_files.is_empty() && p.cover_diff.is_empty() && p.whole_packages.is_empty());
}

/// B1: the floor lock holds exactly one full commit sha besides comments
/// and blank lines (surrounding blanks trimmed).
#[test]
fn floor_lock_is_exactly_one_commit() {
    let sha = "4781d7aab28f2a2f090e825196b6f80386c56327";
    assert_eq!(FLOOR_LOCK, "locks/mutants-floor.lock");
    assert_eq!(
        parse_floor(&format!("# c\n\n  {sha}  \n# d\n")).unwrap(),
        sha
    );
    assert_eq!(parse_floor(sha).unwrap(), sha);
    let want = "locks/mutants-floor.lock: want exactly one full commit sha besides comments";
    for bad in [
        String::new(),
        "# only\n".to_string(),
        sha[..39].to_string(),
        sha.to_uppercase(),
        format!("{sha}\n{sha}\n"),
        format!("{sha} x"),
    ] {
        assert_eq!(parse_floor(&bad).unwrap_err(), want, "{bad:?}");
    }
    // The checked-in floor parses and is main's commit before D-115.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(FLOOR_LOCK)).unwrap();
    assert_eq!(parse_floor(&text).unwrap(), sha);
}

#[test]
fn plan_diffs_only_changed_rust_files_under_crates() {
    let base = tree(&[
        ("crates/v/Cargo.toml", MANIFEST),
        ("crates/v/src/lib.rs", LIB),
        ("other/x.rs", "// one\n"),
        ("crates/v/notes.txt", "one\n"),
    ]);
    // Everything but the crate's Rust code changes: a manifest comment, a file
    // outside crates/, a non-Rust file inside crates/.
    let head = tree(&[
        ("crates/v/Cargo.toml", &format!("{MANIFEST}# a comment\n")),
        ("crates/v/src/lib.rs", LIB),
        ("other/x.rs", "// two\n"),
        ("crates/v/notes.txt", "two\n"),
    ]);
    let p = plan(&base, &head, &scan(&base).unwrap(), &scan(&head).unwrap());
    assert_eq!(p.diff_files, Vec::<String>::new());
    assert!(p.packages.is_empty());
    assert!(p.is_empty());
}

#[test]
fn write_plan_writes_both_files() {
    let d = tmp("write-plan").join("nested");
    let p = Plan {
        diff_files: vec!["crates/v/src/lib.rs".into(), "crates/w/src/lib.rs".into()],
        packages: ["v".to_string(), "w".to_string()].into(),
        ..Plan::default()
    };
    write_plan(&p, &d).unwrap();
    assert_eq!(
        std::fs::read_to_string(d.join("packages.txt")).unwrap(),
        "v\nw\n"
    );
    assert_eq!(
        std::fs::read_to_string(d.join("diff-files.txt")).unwrap(),
        "crates/v/src/lib.rs\ncrates/w/src/lib.rs\n"
    );
}

fn outcomes(scenario: Value, summary: &str) -> RunEvidence {
    RunEvidence {
        exit: Some(0),
        list: Some(json!([])),
        outcomes: Some(json!({
            "end_time": "2026-12-01T00:00:00Z",
            "outcomes": [
                {"scenario": "Baseline", "summary": "Success"},
                {"scenario": scenario, "summary": summary},
            ],
        })),
    }
}

#[test]
fn unknown_scenarios_are_not_mistaken_for_baseline_or_mutant() {
    // A string scenario that is not "Baseline".
    let v = judge_run("r", Some(&outcomes(json!("Surprise"), "Failure")));
    assert_eq!(v.errors.len(), 1, "{:?}", v.errors);
    assert!(v.errors[0].contains("unknown scenario"), "{:?}", v.errors);
    assert!(!v.errors[0].contains("baseline"), "{:?}", v.errors);
    // An object scenario without a `Mutant` key must be reported, not indexed.
    let v = judge_run("r", Some(&outcomes(json!({"Other": {}}), "MissedMutant")));
    assert_eq!(v.errors.len(), 1, "{:?}", v.errors);
    assert!(v.errors[0].contains("unknown scenario"), "{:?}", v.errors);
    assert!(v.missed.is_empty());
}

fn span(a: u64, b: u64) -> Value {
    json!({"start": {"line": a, "column": 1}, "end": {"line": b, "column": 2}})
}

fn located(file: &str, a: u64, b: u64, name: &str) -> Value {
    json!({
        "name": format!("{file}:2:5: {name}"),
        "file": file,
        "function": {"function_name": "foo", "span": span(a, b)},
        "span": span(a, a),
    })
}

fn normalized_hash(src: &str) -> String {
    hash_str(&src.parse::<proc_macro2::TokenStream>().unwrap().to_string())
}

#[test]
fn missed_key_hashes_exactly_the_function_lines() {
    let text = "l1\nl2\nfn foo() {\n    1\n}\nl6\nl7\n";
    let t = tree(&[("f.rs", text)]);
    let k = missed_key(&located("f.rs", 3, 5, "replace x with y in foo"), &t);
    assert_eq!(k.hash, normalized_hash("fn foo() {\n    1\n}"));
    assert_eq!(k.function, "foo");
    assert_eq!(k.mutation, "replace x with y in foo");
    // First line only, and a span ending on the last line of the file.
    let k = missed_key(
        &located("f.rs", 1, 1, "m"),
        &tree(&[("f.rs", "fn a() {}\nfn b() {}\n")]),
    );
    assert_eq!(k.hash, normalized_hash("fn a() {}"));
    let k = missed_key(
        &located("f.rs", 2, 2, "m"),
        &tree(&[("f.rs", "fn a() {}\nfn b() {}\n")]),
    );
    assert_eq!(k.hash, normalized_hash("fn b() {}"));
}

#[test]
fn missed_key_with_a_bad_span_hashes_the_empty_text() {
    let t = tree(&[("f.rs", "fn a() {}\nfn b() {}\nfn c() {}\n")]);
    let empty = hash_str("");
    // line 0 (spans are 1-based), end before start, and a file not in the tree
    assert_eq!(missed_key(&located("f.rs", 0, 3, "m"), &t).hash, empty);
    assert_eq!(missed_key(&located("f.rs", 3, 2, "m"), &t).hash, empty);
    assert_eq!(missed_key(&located("g.rs", 1, 2, "m"), &t).hash, empty);
    assert_ne!(missed_key(&located("f.rs", 1, 2, "m"), &t).hash, empty);
}

#[test]
fn missed_lock_lines_are_validated_and_comments_skipped() {
    let h = "0123456789abcdef";
    let ok = format!("# header\n\n   \na.rs\tf\tm1\t{h}\tt3\na.rs\tf\tm1\t{h}\t?\n");
    let l = parse_key_lock(MISSED_LOCK, &ok).unwrap();
    let key = |pos: &str| MissedKey {
        file: "a.rs".into(),
        function: "f".into(),
        mutation: "m1".into(),
        hash: h.into(),
        pos: pos.into(),
    };
    assert_eq!(l.len(), 2);
    assert!(l.contains(&key("t3")) && l.contains(&key("?")));
    // The lock is a set (identity, never counts): a repeated line is refused.
    let e = parse_key_lock(
        MISSED_LOCK,
        &format!("a.rs\tf\tm1\t{h}\tt3\na.rs\tf\tm1\t{h}\tt3\n"),
    )
    .unwrap_err();
    assert!(e.contains(":2: duplicate entry"), "{e}");
    // 16 characters but not all hex; hex but 15 / 17 characters.
    for bad in ["0123456789abcdeg", "0123456789abcde", "0123456789abcdef0"] {
        let e = parse_key_lock(MISSED_LOCK, &format!("a.rs\tf\tm\t{bad}\tt1\n")).unwrap_err();
        assert!(e.contains("bad hash"), "{bad}: {e}");
    }
    // The header written by format_missed_lock parses back to nothing.
    assert!(
        parse_key_lock(MISSED_LOCK, &format_missed_lock(&[]))
            .unwrap()
            .is_empty()
    );
}

fn write_ev(dir: &Path, run: &str, exit: Option<&str>, list: Option<&str>, out: Option<&str>) {
    std::fs::create_dir_all(dir).unwrap();
    for (f, c) in [
        (format!("mutants-{run}.exit"), exit),
        (format!("mutants-{run}-list.json"), list),
        (format!("mutants-{run}.json"), out),
    ] {
        if let Some(c) = c {
            std::fs::write(dir.join(f), c).unwrap();
        }
    }
}

#[test]
fn a_shard_counts_as_present_if_any_one_file_exists() {
    let d = tmp("shards");
    write_ev(&d.join("shard-0"), "r", Some("0\n"), None, None);
    write_ev(&d.join("shard-1"), "r", None, Some("[]"), None);
    write_ev(&d.join("shard-2"), "r", None, None, Some("{}"));
    std::fs::create_dir_all(d.join("shard-3")).unwrap();
    let evs = read_shards(&d, "r", 4).unwrap();
    assert_eq!(
        evs.iter().map(Option::is_some).collect::<Vec<_>>(),
        [true, true, true, false]
    );
    assert_eq!(evs[0].as_ref().unwrap().exit, Some(0));
    assert!(evs[1].as_ref().unwrap().list.is_some());
    assert!(evs[2].as_ref().unwrap().outcomes.is_some());
}

#[test]
fn evidence_files_must_be_regular_files_within_the_size_limit() {
    let d = tmp("read-opt");
    // Small file: read.
    std::fs::write(d.join("mutants-r.exit"), "3\n").unwrap();
    assert_eq!(read_run(&d, "r").unwrap().exit, Some(3));
    // A directory is refused by name, not by an incidental read error.
    let e2 = tmp("read-opt-dir");
    std::fs::create_dir_all(e2.join("mutants-r.exit")).unwrap();
    let e = read_run(&e2, "r").err().unwrap();
    assert!(e.contains("not a regular file of sane size"), "{e}");
    // Sizes around 1 MiB and the 64 MiB limit.
    let big = tmp("read-opt-big");
    let f = big.join("mutants-r.exit");
    let set = |n: u64| {
        let h = std::fs::File::create(&f).unwrap();
        h.set_len(n).unwrap();
    };
    set(2 * 1024 * 1024);
    assert!(read_run(&big, "r").is_ok());
    set(64 * 1024 * 1024);
    assert!(read_run(&big, "r").is_ok());
    set(64 * 1024 * 1024 + 1);
    let e = read_run(&big, "r").err().unwrap();
    assert!(e.contains("not a regular file of sane size"), "{e}");
}

const SRC: &str = "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n";

fn missed(name: &str) -> Value {
    json!({"name": format!("crates/v/src/lib.rs:2:5: {name}"), "file": "crates/v/src/lib.rs",
        "function": {"function_name": "add", "span": span(1, 3)}, "span": span(2, 2)})
}

/// The same mutation at another column: the judge dedupes by full name, so
/// "the same miss twice" needs two distinct names with one lock key.
fn missed_col(col: usize, name: &str) -> Value {
    let mut m = missed(name);
    m["name"] = json!(format!("crates/v/src/lib.rs:2:{col}: {name}"));
    m
}

fn evidence_dir(tag: &str, ms: &[Value]) -> PathBuf {
    let top = tmp(tag);
    let mut all = vec![json!({"scenario": "Baseline", "summary": "Success"})];
    all.extend(
        ms.iter()
            .map(|m| json!({"scenario": {"Mutant": m}, "summary": "MissedMutant"})),
    );
    write_ev(
        &top.join("shard-0"),
        "packages",
        Some("2\n"),
        Some(&Value::Array(ms.to_vec()).to_string()),
        Some(&json!({"outcomes": all, "end_time": "2026-12-01T00:00:00Z"}).to_string()),
    );
    top
}

fn pkg_plan() -> Plan {
    Plan {
        packages: ["v".to_string()].into(),
        package_dirs: [("v".to_string(), "crates/v".to_string())].into(),
        ..Plan::default()
    }
}

/// The same mutation at another token of `add` (line 2, 1-based column).
fn missed_at(col: u64, name: &str) -> Value {
    let mut m = missed_col(col as usize, name);
    m["span"] = json!({"start": {"line": 2, "column": col}, "end": {"line": 2, "column": col + 1}});
    m
}

#[test]
fn a_locked_miss_matches_by_identity_and_position() {
    let head0 = tree(&[("crates/v/src/lib.rs", SRC)]);
    // `a + b` on line 2: column 5 is `a`, column 7 is `+`.
    let (at_a, at_plus) = (
        missed_at(5, "replace + with * in add"),
        missed_at(7, "replace + with * in add"),
    );
    assert_ne!(missed_key(&at_a, &head0), missed_key(&at_plus, &head0));
    let lock = format_missed_lock(&[missed_key(&at_a, &head0)]);
    let head = tree(&[("crates/v/src/lib.rs", SRC), (MISSED_LOCK, &lock)]);
    // The locked one passes; the same mutation at another token is new.
    let d = evidence_dir("lock-id", std::slice::from_ref(&at_a));
    assert!(judge(&pkg_plan(), Some(&d), 1, &head).unwrap().is_empty());
    let d = evidence_dir("lock-id2", &[at_a.clone(), at_plus.clone()]);
    let e = judge(&pkg_plan(), Some(&d), 1, &head).unwrap();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].starts_with(MUTANT_MISSED) && e[0].contains(":2:7: replace + with * in add"));
    // Both locked: both pass, and a lock line with an unknown position never matches.
    let lock2 = format_missed_lock(&[missed_key(&at_a, &head0), missed_key(&at_plus, &head0)]);
    let head2 = tree(&[("crates/v/src/lib.rs", SRC), (MISSED_LOCK, &lock2)]);
    assert!(judge(&pkg_plan(), Some(&d), 1, &head2).unwrap().is_empty());
    let unknown = missed("replace + with * in add");
    let mut k = missed_key(&unknown, &head0);
    k.pos = "?".into();
    let head3 = tree(&[
        ("crates/v/src/lib.rs", SRC),
        (MISSED_LOCK, &format_missed_lock(&[k])),
    ]);
    let mut nospan = unknown.clone();
    nospan.as_object_mut().unwrap().remove("span");
    let d = evidence_dir("lock-unknown", &[nospan]);
    assert_eq!(judge(&pkg_plan(), Some(&d), 1, &head3).unwrap().len(), 1);
}

#[test]
fn only_thirty_new_misses_are_listed_then_counted() {
    let head = tree(&[("crates/v/src/lib.rs", SRC)]);
    let many = |n: usize| -> Vec<Value> {
        (0..n)
            .map(|i| missed(&format!("replace + with * in add{i}")))
            .collect()
    };
    let e = judge(&pkg_plan(), Some(&evidence_dir("n30", &many(30))), 1, &head).unwrap();
    assert_eq!(e.len(), 30, "{e:?}");
    assert!(e.iter().all(|x| x.contains("assertion weakened")));
    let e = judge(&pkg_plan(), Some(&evidence_dir("n31", &many(31))), 1, &head).unwrap();
    assert_eq!(e.len(), 31, "{e:?}");
    assert_eq!(
        e[30],
        format!("{MUTANT_MISSED}: ... and 1 more missed mutants")
    );
    let e = judge(&pkg_plan(), Some(&evidence_dir("n32", &many(32))), 1, &head).unwrap();
    assert_eq!(e.len(), 31, "{e:?}");
    assert_eq!(
        e[30],
        format!("{MUTANT_MISSED}: ... and 2 more missed mutants")
    );
}
