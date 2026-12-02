//! R7 (J-17.a): the twin driver parses a case `.res` file as data. A `.res` is written by the
//! code under test, so one holding `$(touch x)` must be rejected without running anything.
//! The tests drive `twin/parse-res.sh` (the function `twin/run-twins.sh` sources) with bash.

use std::path::{Path, PathBuf};
use std::process::Command;

fn twin_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../twin")
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("twin-res-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs `parse_res` on `content` inside `dir`; returns (exit code, "name rc expect rss_kb").
fn parse(dir: &Path, content: &str) -> (i32, String) {
    let f = dir.join("case.res");
    std::fs::write(&f, content).unwrap();
    let out = Command::new("bash")
        .arg("-c")
        .arg(
            r#"cd "$1" && . "$2" && parse_res "$3"; rc=$?; echo "$rc|$name $rc $expect $rss_kb"; exit 0"#,
        )
        .arg("_")
        .arg(dir)
        .arg(twin_dir().join("parse-res.sh"))
        .arg(&f)
        .output()
        .expect("bash runs");
    let text = String::from_utf8(out.stdout).unwrap();
    let (code, rest) = text.trim().split_once('|').expect("marker line");
    (code.parse().unwrap(), rest.to_string())
}

#[test]
fn res_with_command_substitution_is_inert() {
    let dir = scratch("inert");
    let hostile = [
        "name=$(touch pwned) rc=0 expect=0 rss_kb=1 elapsed=0:00.01 cg_peak_kb=0\n",
        "name=a$(touch${IFS}pwned) rc=0 expect=0 rss_kb=1 elapsed=0:00.01 cg_peak_kb=0\n",
        "name=`touch pwned` rc=0 expect=0 rss_kb=1 elapsed=0:00.01 cg_peak_kb=0\n",
        "name=x rc=$(touch pwned) expect=0 rss_kb=1 elapsed=0:00.01\n",
        "name=x\"; touch pwned; \" rc=0 expect=0 rss_kb=1 elapsed=0:00.01\n",
    ];
    for h in hostile {
        let (code, _) = parse(&dir, h);
        assert_eq!(code, 1, "hostile .res must be rejected: {h}");
        assert!(!dir.join("pwned").exists(), "command ran for: {h}");
    }
}

#[test]
fn driver_does_not_eval_result_files() {
    let src = std::fs::read_to_string(twin_dir().join("run-twins.sh")).unwrap();
    let live: Vec<&str> = src
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter(|l| l.split_whitespace().any(|w| w == "eval" || w == "source"))
        .collect();
    assert!(
        live.is_empty(),
        "run-twins.sh must not eval or source data: {live:?}"
    );
    assert!(
        src.contains("parse_res"),
        "run-twins.sh must parse .res with parse_res"
    );
}

#[test]
fn well_formed_res_parses() {
    let dir = scratch("good");
    let (code, vals) = parse(
        &dir,
        "name=new-clean-scan rc=0 expect=0 rss_kb=4096 elapsed=0:01.23 cg_peak_kb=9000\n",
    );
    assert_eq!(code, 0);
    assert_eq!(vals, "new-clean-scan 0 0 4096");
}

#[test]
fn malformed_res_is_rejected() {
    let dir = scratch("bad");
    let bad = [
        "name=x rc=abc expect=0 rss_kb=1 elapsed=1\n",
        "name=x rc=0 expect=0 rss_kb=1 elapsed=1 extra=1\n",
        "name=x rc=0 expect=0 rss_kb=1\n",
        "name=x rc=0 expect=0 rss_kb=1 elapsed=1\nname=y rc=0 expect=0 rss_kb=1 elapsed=1\n",
        "garbage\n",
        "",
    ];
    for b in bad {
        let (code, vals) = parse(&dir, b);
        assert_eq!(code, 1, "must reject: {b:?}");
        assert_eq!(vals.trim(), "1", "variables cleared: {b:?}");
    }
}
