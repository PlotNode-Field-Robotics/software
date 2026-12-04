//! The sealed mutants path's I/O through the real binary: the `cargo` shim
//! (`xtask mutants-cargo`) against a stand-in `docker`, and `xtask
//! mutants-run` against a stand-in cargo-mutants. The stand-ins are shell
//! scripts under Cargo's target dir (the judge's /tmp is noexec); nothing
//! here needs docker or cargo-mutants.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const NAME: &str = "mrio-judge";

fn image() -> String {
    format!("ghcr.io/x/toolbox@sha256:{}", "a".repeat(64))
}

/// True when `d` can be created and written to (create-and-remove probe).
fn writable(d: &Path) -> bool {
    if std::fs::create_dir_all(d).is_err() {
        return false;
    }
    let probe = d.join(format!(
        ".probe-{}-{:?}-{}",
        std::process::id(),
        std::thread::current().id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(&probe, b"").is_ok() && std::fs::remove_file(&probe).is_ok()
}

/// The scratch root: Cargo's target tmp dir when it is writable (plain CI
/// runners, the mutants sandbox), else `temp_dir()` (the sealed test room
/// mounts the target read-only and gives tests an exec `/tmp`). Both allow exec.
fn scratch_root() -> PathBuf {
    let t = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    if writable(&t) {
        t
    } else {
        std::env::temp_dir()
    }
}

fn root(tag: &str) -> PathBuf {
    let d = scratch_root().join(format!("mrio-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    for s in [
        "src", "scratch", "state", "reg", "git", "bin", "work", "out", "plan",
    ] {
        std::fs::create_dir_all(d.join(s)).unwrap();
    }
    std::fs::write(d.join("src/lib.rs"), "").unwrap();
    d
}

fn p(d: &Path, s: &str) -> String {
    d.join(s).to_str().unwrap().to_string()
}

fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A `docker` that logs each call and exits with the code in `<root>/code`
/// for `run`; `ps` lists two leftover containers.
fn docker(d: &Path) {
    let r = d.to_str().unwrap();
    script(
        &d.join("bin/docker"),
        &format!(
            "printf '%s\\n' \"$*\" >> {r}/docker.log\n\
             case \"$1\" in\n\
             run) exit \"$(cat {r}/code 2>/dev/null || echo 0)\";;\n\
             ps) echo c1; echo c2;;\n\
             esac\n\
             exit 0\n"
        ),
    );
}

fn conf_env(d: &Path) -> Vec<(String, String)> {
    [
        ("IMAGE", image()),
        ("SRC", p(d, "src")),
        ("SCRATCH", p(d, "scratch")),
        ("STATE", p(d, "state")),
        ("REGISTRY", p(d, "reg")),
        ("GIT", p(d, "git")),
        ("NAME", NAME.to_string()),
        ("TOOLCHAIN", "1.97.0".to_string()),
        ("MEMORY", "6g".to_string()),
        ("CPUS", "2".to_string()),
        ("PASS", String::new()),
    ]
    .into_iter()
    .map(|(k, v)| (format!("GRID_MUT_{k}"), v))
    .collect()
}

/// `xtask mutants-cargo ARGS` in `cwd`, with only the stand-in docker on PATH.
fn shim(d: &Path, cwd: &Path, args: &[&str]) -> i32 {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("mutants-cargo")
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", p(d, "bin")))
        .envs(conf_env(d))
        .status()
        .unwrap()
        .code()
        .unwrap()
}

fn read(d: &Path, f: &str) -> String {
    std::fs::read_to_string(d.join(f)).unwrap_or_default()
}

#[test]
fn the_shim_runs_each_cargo_call_in_a_fresh_container_and_returns_its_code() {
    let d = root("shim");
    docker(&d);
    let bd = d.join("scratch/cargo-mutants-src-Ab12.tmp");
    std::fs::create_dir_all(&bd).unwrap();
    let rm = |log: &str| log.lines().filter(|l| l.starts_with("rm --force ")).count();

    // Build: the target is made for the container user, the call's code comes back.
    std::fs::write(d.join("code"), "3").unwrap();
    assert_eq!(shim(&d, &bd, &["build", "--workspace"]), 3);
    let log = read(&d, "docker.log");
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 3, "{log}");
    assert!(lines[0].starts_with(&format!("rm --force {NAME}")), "{log}");
    assert!(lines[1].starts_with("run "), "{log}");
    assert_eq!(lines[2], lines[0], "{log}");
    let mode = std::fs::metadata(bd.join("target"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o777);
    assert_eq!(read(&d, "state/packages"), "--workspace");
    assert_eq!(read(&d, "state/errors"), "");

    // A second build reuses the target; a test call needs it.
    std::fs::write(d.join("code"), "0").unwrap();
    assert_eq!(shim(&d, &bd, &["build", "--workspace"]), 0);
    assert_eq!(shim(&d, &bd, &["test", "--workspace"]), 0);
    assert_eq!(rm(&read(&d, "docker.log")), 6);
    assert_eq!(read(&d, "state/errors"), "");

    // A target that is not a directory, or a test call without one: refused (125).
    let bd2 = d.join("scratch/cargo-mutants-src-Cd34.tmp");
    std::fs::create_dir_all(&bd2).unwrap();
    std::fs::write(bd2.join("target"), "").unwrap();
    assert_eq!(shim(&d, &bd2, &["build", "--workspace"]), 125);
    assert!(read(&d, "state/errors").contains("is not a directory"));
    let bd3 = d.join("scratch/cargo-mutants-src-Ef56.tmp");
    std::fs::create_dir_all(&bd3).unwrap();
    assert_eq!(shim(&d, &bd3, &["test", "--workspace"]), 125);
    assert!(read(&d, "state/errors").contains("test phase without a built target"));

    // docker's own failure is never a verdict.
    std::fs::write(d.join("code"), "125").unwrap();
    assert_eq!(shim(&d, &bd, &["build", "--workspace"]), 125);
    assert!(read(&d, "state/errors").contains("docker run failed (exit 125)"));
    let _ = std::fs::remove_dir_all(&d);
}

/// A cargo-mutants whose behaviour `<root>/cm-mode` picks; it leaves a
/// scratch copy behind for the sweep.
fn cargo_mutants(d: &Path) -> PathBuf {
    let r = d.to_str().unwrap();
    let f = d.join("bin/cargo-mutants");
    script(
        &f,
        &format!(
            "out=; prev=\n\
             for a in \"$@\"; do [ \"$prev\" = --output ] && out=$a; prev=$a; done\n\
             printf '%s\\n' \"$*\" >> {r}/cm.log\n\
             mkdir -p \"$TMPDIR/cargo-mutants-src-Zz99.tmp/target\"\n\
             case \"$(cat {r}/cm-mode)\" in\n\
             empty) exit 0;;\n\
             list) mkdir -p \"$out/mutants.out\"\n\
             echo '[{{\"m\":1}}]' > \"$out/mutants.out/mutants.json\"\n\
             echo '{{\"o\":1}}' > \"$out/mutants.out/outcomes.json\"\n\
             exit 0;;\n\
             fail) exit 2;;\n\
             refuse) \"$CARGO\" bogus; exit 1;;\n\
             esac\n\
             exit 9\n"
        ),
    );
    f
}

struct Run {
    code: i32,
    text: String,
}

fn mutants_run(d: &Path, mode: &str, runs: &[&str]) -> Run {
    docker(d);
    let cm = cargo_mutants(d);
    std::fs::write(d.join("cm-mode"), mode).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("mutants-run")
        .args(["--cargo-mutants", cm.to_str().unwrap()])
        .args(["--image", &image()])
        .args(["--src", &p(d, "src")])
        .args(["--scratch", &p(d, "scratch")])
        .args(["--state", &p(d, "state")])
        .args(["--registry", &p(d, "reg")])
        .args(["--git", &p(d, "git")])
        .args(["--name", NAME])
        .args(["--toolchain", "1.97.0"])
        .args(["--work", &p(d, "work")])
        .args(["--out", &p(d, "out")])
        .args(["--jobs", "3"])
        .args(runs)
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", p(d, "bin")))
        .output()
        .unwrap();
    Run {
        code: o.status.code().unwrap(),
        text: format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    }
}

fn plan(d: &Path) -> String {
    std::fs::write(d.join("plan/shard"), "0/1\n").unwrap();
    std::fs::write(d.join("plan/in.diff"), "diff --git a/x b/x\n").unwrap();
    p(d, "plan")
}

#[test]
fn mutants_run_writes_the_evidence_and_sweeps_up() {
    let d = root("run-list");
    std::fs::create_dir_all(d.join("state/locks/old")).unwrap();
    let r = mutants_run(&d, "list", &["--plan", &plan(&d)]);
    assert_eq!(r.code, 0, "{}", r.text);
    assert!(
        r.text.contains("1 run(s) over 1 source entries"),
        "{}",
        r.text
    );
    assert!(
        r.text.contains("run `diff`: cargo-mutants exit 0"),
        "{}",
        r.text
    );
    assert_eq!(read(&d, "out/mutants-diff.exit"), "0\n");
    assert_eq!(read(&d, "out/mutants-diff-list.json"), "[{\"m\":1}]\n");
    assert_eq!(read(&d, "out/mutants-diff.json"), "{\"o\":1}\n");
    let cm = read(&d, "cm.log");
    assert!(
        cm.contains("--jobs 3") && cm.contains("--shard 0/1 --in-diff "),
        "{cm}"
    );
    // The sweep: leftover containers removed, scratch copies and locks gone.
    let log = read(&d, "docker.log");
    assert!(
        log.contains(&format!(
            "ps --all --quiet --filter label=grid.mutants={NAME}"
        )),
        "{log}"
    );
    assert!(
        log.contains("rm --force c1") && log.contains("rm --force c2"),
        "{log}"
    );
    assert_eq!(std::fs::read_dir(d.join("scratch")).unwrap().count(), 0);
    assert!(!d.join("state/locks").exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_exit_0_without_output_is_an_empty_list_and_a_failure_writes_none() {
    let d = root("run-empty");
    let r = mutants_run(&d, "empty", &["--full", "0/1"]);
    assert_eq!(r.code, 0, "{}", r.text);
    assert!(read(&d, "cm.log").contains("--shard 0/1 --workspace"));
    assert_eq!(read(&d, "out/mutants-full.exit"), "0\n");
    assert_eq!(read(&d, "out/mutants-full-list.json"), "[]\n");
    let _ = std::fs::remove_dir_all(&d);

    let d = root("run-fail");
    let r = mutants_run(&d, "fail", &["--full", "0/1"]);
    assert_eq!(r.code, 0, "{}", r.text);
    assert_eq!(read(&d, "out/mutants-full.exit"), "2\n");
    assert!(!d.join("out/mutants-full-list.json").exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_shim_refusal_leaves_no_evidence_and_fails_the_run() {
    let d = root("run-refuse");
    let r = mutants_run(&d, "refuse", &["--plan", &plan(&d)]);
    assert_eq!(r.code, 1, "{}", r.text);
    assert!(
        r.text.contains("the shim refused or docker failed"),
        "{}",
        r.text
    );
    assert!(
        r.text.contains("is not a call cargo-mutants makes"),
        "{}",
        r.text
    );
    assert!(!d.join("out/mutants-diff.exit").exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn mutants_run_needs_an_empty_scratch_dir() {
    let d = root("run-dirty");
    std::fs::write(d.join("scratch/left"), "").unwrap();
    let r = mutants_run(&d, "empty", &["--full", "0/1"]);
    assert_eq!(r.code, 1, "{}", r.text);
    assert!(
        r.text.contains("scratch directory is not empty"),
        "{}",
        r.text
    );
    assert!(!d.join("cm.log").exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// D-150: the product night's run is named `product` and gives
/// cargo-mutants the product manifest, from the repository root (S4).
#[test]
fn the_product_run_mutates_the_product_manifest() {
    let d = root("run-product");
    let r = mutants_run(&d, "list", &["--full", "1/3", "--product"]);
    assert_eq!(r.code, 0, "{}", r.text);
    assert!(
        r.text.contains("run `product`: cargo-mutants exit 0"),
        "{}",
        r.text
    );
    assert!(
        read(&d, "cm.log").contains("--shard 1/3 --manifest-path flynnos/Cargo.toml --workspace")
    );
    assert_eq!(read(&d, "out/mutants-product.exit"), "0\n");
    assert_eq!(read(&d, "out/mutants-product-list.json"), "[{\"m\":1}]\n");
    assert!(!d.join("out/mutants-full.exit").exists());
    let _ = std::fs::remove_dir_all(&d);
}
