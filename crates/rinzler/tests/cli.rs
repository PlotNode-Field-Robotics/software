//! The `rinzler` binary's process-level contract: exit codes and where the
//! messages go (the logic itself is unit-tested in the modules).

use std::path::PathBuf;
use std::process::{Command, Output};

fn rinzler(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rinzler"))
        .args(args)
        .output()
        .expect("rinzler runs")
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rinzler-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn line(id: &str, status: &str) -> String {
    format!(
        "{{\"id\":\"{id}\",\"class\":\"canary\",\"expected\":\"guard-check\",\"status\":\"{status}\",\"checks\":{{}},\"detail\":\"d\"}}\n"
    )
}

#[test]
fn no_arguments_is_a_usage_error() {
    let o = rinzler(&[]);
    assert_eq!(o.status.code(), Some(2));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.starts_with("usage: rinzler (run | scoreboard"), "{err}");
}

#[test]
fn unknown_command_exits_2_and_names_it() {
    let o = rinzler(&["frobnicate"]);
    assert_eq!(o.status.code(), Some(2));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.starts_with("rinzler frobnicate: unknown command"),
        "{err}"
    );
}

#[test]
fn a_caught_zoo_exits_0() {
    let d = scratch("ok");
    let f = d.join("r.jsonl");
    std::fs::write(&f, line("a", "caught")).unwrap();
    let o = rinzler(&["scoreboard", "--results", f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("rinzler: all 1 entries caught, 0 controls ok"),
        "{out}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn an_escape_exits_1_with_annotations_on_stdout() {
    let d = scratch("bad");
    let f = d.join("r.jsonl");
    std::fs::write(&f, line("a", "escaped")).unwrap();
    let o = rinzler(&["scoreboard", "--results", f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("::error title=rinzler scoreboard::R7 GRID BUG: zoo entry `a`"),
        "{out}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}
