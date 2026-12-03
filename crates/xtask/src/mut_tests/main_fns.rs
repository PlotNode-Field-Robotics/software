use crate::{Args, Fail, privacy_run, read, read_json, run};
use flynn_testkit::tempdir;
use std::collections::BTreeMap;

fn args(opts: &[(&str, &str)]) -> Args {
    Args {
        positional: vec![],
        opts: opts
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<BTreeMap<_, _>>(),
        flags: vec![],
    }
}

#[test]
fn get_or_prefers_the_option_over_the_default() {
    let a = args(&[("dir", "given")]);
    assert_eq!(a.get_or("dir", "fallback"), "given");
    assert_eq!(a.get_or("other", "fallback"), "fallback");
    assert_eq!(args(&[]).get_or("dir", "main"), "main");
}

#[test]
fn privacy_run_is_strict_or_lenient_about_bad_json() {
    let d = tempdir("xt-mut-privacy");
    let good = d.join("good.json");
    let bad = d.join("bad.json");
    std::fs::write(&good, "{\"ok\":true}").unwrap();
    std::fs::write(&bad, "not json").unwrap();
    let a = |p: &std::path::Path| {
        args(&[
            ("privacy-scan", p.to_str().unwrap()),
            ("privacy-scan-exit", "3"),
        ])
    };
    let r = privacy_run(&a(&good), "scan", true).unwrap();
    assert_eq!(r.exit_code, 3);
    assert_eq!(r.report, serde_json::json!({"ok": true}));
    let r = privacy_run(&a(&good), "scan", false).unwrap();
    assert_eq!(r.report, serde_json::json!({"ok": true}));
    // Strict: unreadable or invalid reports are errors; lenient: they are null.
    let e = privacy_run(&a(&bad), "scan", true).unwrap_err();
    assert!(e.contains("bad JSON"), "{e}");
    let missing = d.join("missing.json");
    assert!(privacy_run(&a(&missing), "scan", true).is_err());
    let r = privacy_run(&a(&bad), "scan", false).unwrap();
    assert_eq!((r.exit_code, r.report), (3, serde_json::Value::Null));
    let r = privacy_run(&a(&missing), "scan", false).unwrap();
    assert_eq!(r.report, serde_json::Value::Null);
}

#[test]
fn read_enforces_the_sixty_four_mebibyte_limit() {
    let d = tempdir("xt-mut-read");
    let f = d.join("f");
    let set = |n: u64| std::fs::File::create(&f).unwrap().set_len(n).unwrap();
    let p = f.to_str().unwrap();
    let mib = 1024 * 1024;
    set(2 * mib);
    assert_eq!(read(p).unwrap().len(), 2 * mib as usize);
    set(64 * mib);
    assert_eq!(read(p).unwrap().len(), 64 * mib as usize);
    set(64 * mib + 1);
    assert!(read(p).unwrap_err().ends_with("file too large"));
}

#[test]
fn read_json_returns_the_parsed_document() {
    let d = tempdir("xt-mut-read-json");
    let f = d.join("f.json");
    std::fs::write(&f, "{\"a\": [1, 2]}").unwrap();
    assert_eq!(
        read_json(f.to_str().unwrap()).unwrap(),
        serde_json::json!({"a": [1, 2]})
    );
    std::fs::write(&f, "{").unwrap();
    assert!(
        read_json(f.to_str().unwrap())
            .unwrap_err()
            .contains("bad JSON")
    );
}

#[test]
fn every_command_name_is_routed() {
    // An unknown command is a usage error; every real command, even with no
    // arguments, gets past routing to its own argument checks (which also
    // complain, but about missing options, not about the command name).
    let unknown = |cmd: &str| match run(cmd, &[]) {
        Err(Fail::Usage(m)) => m.contains("unknown command"),
        _ => false,
    };
    assert!(unknown("no-such-command"));
    for cmd in [
        "lint-workflows",
        "prepare-scan",
        "make-evidence",
        "verify-evidence",
        "resolve-pr",
        "check-pr",
        "check-protected",
        "guard-check",
        "zoo-diff",
        "check-env-approval",
        "verify-miracle",
        "check-ci-ok",
        "pushed-at",
        "check-merge-request",
        "check-ignored",
        "check-tests",
        "inventory",
        "mutants-lock",
        "mutants-plan",
        "mutants-fresh",
        "mutants-anchor",
        "mutants-nightly",
        "mutants-marker",
        "export-tree",
        "check-diff",
        "canaries",
        "derezz-plan",
    ] {
        assert!(!unknown(cmd), "{cmd} is not routed");
    }
}
