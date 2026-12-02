//! The sealed test room (D-053; design and threat model in
//! docs/sealed-test-room.md). The code under test must not be able to write
//! its own report card.
//!
//! Split:
//! - a **build** container (PR code: build scripts, proc macros) compiles the
//!   test binaries and writes nextest's binaries metadata and `cargo
//!   metadata`. Everything it leaves behind is untrusted data;
//! - the **room**: a long-lived container (`sleep infinity`, no network, all
//!   capabilities dropped, source and target read-only). Nothing runs there
//!   except what `room-exec` starts in it with `docker exec`;
//! - the **reader**: main's pinned nextest, on the host, outside every
//!   container, with a cleared environment, a neutral working directory and
//!   main's own nextest config. It lists and runs every test by name, one
//!   process per test, through the target runner `xtask room-exec`, so each
//!   test process runs in the room and nextest sees only its exit status
//!   (from the kernel, via `docker exec`). `list.json` and `junit.xml` are
//!   written by the reader into a host directory no container mounts.
//!
//! Before the reader touches the build container's metadata it is checked
//! here: one native platform only (a foreign triple would make nextest skip
//! the target runner and run the binary on the host) and every binary inside
//! the target directory.

use crate::util::truncate;
use serde_json::Value;
use std::path::Path;

/// Rule id for every refusal here (`::error title=xtask sealed-run::sealed-room: ...`).
pub const RULE: &str = "sealed-room";
/// The room's user: the toolbox image's non-root user, as in the other phases.
pub const ROOM_USER: &str = "10001:10001";
/// Upper bound on a metadata file the reader parses (bytes).
pub const MAX_META_BYTES: usize = 32 * 1024 * 1024;

/// The host's target triple. The room runs the same architecture.
pub fn native_triple() -> Result<&'static str, String> {
    if cfg!(all(
        target_os = "linux",
        target_env = "gnu",
        target_arch = "x86_64"
    )) {
        Ok("x86_64-unknown-linux-gnu")
    } else if cfg!(all(
        target_os = "linux",
        target_env = "gnu",
        target_arch = "aarch64"
    )) {
        Ok("aarch64-unknown-linux-gnu")
    } else {
        Err(format!(
            "{RULE}: the sealed room runs on linux-gnu x86_64 or aarch64 hosts only"
        ))
    }
}

/// Cargo's target-runner variable for a triple, e.g.
/// `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`.
pub fn runner_var(triple: &str) -> String {
    format!(
        "CARGO_TARGET_{}_RUNNER",
        triple.to_ascii_uppercase().replace(['-', '.'], "_")
    )
}

/// A container name we create: `[a-z0-9][a-z0-9-]{0,62}`.
pub fn valid_room_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A pinned image reference `name@sha256:<64 hex>`.
pub fn valid_image(s: &str) -> bool {
    let Some((name, digest)) = s.split_once("@sha256:") else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"./_-:".contains(&b))
        && digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A host path we mount or pass in a runner string: absolute, normal
/// components only, and only `[A-Za-z0-9/._-]` (docker's `--mount` syntax
/// splits on `,` and `=`; cargo splits a runner string on whitespace).
pub fn valid_host_path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() > 1
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        && normal_abs(s)
}

/// Absolute, no empty, `.` or `..` segment, no trailing `/`.
fn normal_abs(s: &str) -> bool {
    s.strip_prefix('/').is_some_and(|r| {
        r.split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
    })
}

/// `path` is strictly inside `dir` (both absolute, no `.`/`..` components).
pub fn inside(path: &str, dir: &str) -> bool {
    normal_abs(path) && path.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

fn parse(text: &str, what: &str) -> Result<Value, String> {
    if text.len() > MAX_META_BYTES {
        return Err(format!("{RULE}: {what} too large ({} bytes)", text.len()));
    }
    serde_json::from_str(text).map_err(|e| {
        format!(
            "{RULE}: {what} is not JSON: {}",
            truncate(&e.to_string(), 200)
        )
    })
}

fn triple_of(platform: &Value) -> Option<&str> {
    platform.get("triple").and_then(Value::as_str)
}

/// nextest's binaries metadata (`cargo nextest list --list-type
/// binaries-only --message-format json`), written by the build container.
/// Refused unless every platform is `triple` and every test binary lies
/// inside `target`, so the reader runs each one through the room.
pub fn check_binaries_metadata(text: &str, target: &str, triple: &str) -> Result<usize, String> {
    let v = parse(text, "binaries metadata")?;
    let meta = v
        .get("rust-build-meta")
        .ok_or(format!("{RULE}: binaries metadata has no rust-build-meta"))?;
    let dir = meta.get("target-directory").and_then(Value::as_str);
    if dir != Some(target) {
        return Err(format!(
            "{RULE}: binaries metadata target-directory {:?} is not the sealed target {target:?}",
            truncate(dir.unwrap_or(""), 120)
        ));
    }
    // The legacy single-target field must be unset: we never cross-compile.
    if !meta.get("target-platform").is_none_or(Value::is_null) {
        return Err(format!("{RULE}: binaries metadata sets target-platform"));
    }
    let targets = meta
        .get("target-platforms")
        .and_then(Value::as_array)
        .ok_or(format!("{RULE}: binaries metadata has no target-platforms"))?;
    for t in targets {
        if triple_of(t) != Some(triple) {
            return Err(format!(
                "{RULE}: binaries metadata names target platform {:?}, want {triple} (a foreign triple would bypass the room)",
                truncate(&t.to_string(), 120)
            ));
        }
    }
    if let Some(p) = meta.get("platforms") {
        let host = p.get("host").and_then(|h| h.get("platform"));
        if host.and_then(triple_of) != Some(triple) {
            return Err(format!(
                "{RULE}: binaries metadata host platform is not {triple}"
            ));
        }
        for t in p
            .get("targets")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            if t.get("platform").and_then(triple_of) != Some(triple) {
                return Err(format!(
                    "{RULE}: binaries metadata names target platform {:?}, want {triple}",
                    truncate(&t.to_string(), 120)
                ));
            }
        }
    }
    let bins = v
        .get("rust-binaries")
        .and_then(Value::as_object)
        .ok_or(format!("{RULE}: binaries metadata has no rust-binaries"))?;
    for (id, b) in bins {
        let path = b.get("binary-path").and_then(Value::as_str).unwrap_or("");
        if !inside(path, target) {
            return Err(format!(
                "{RULE}: test binary {} at {:?} is outside the sealed target {target:?}",
                truncate(id, 80),
                truncate(path, 160)
            ));
        }
        let bp = b.get("build-platform").and_then(Value::as_str);
        if !matches!(bp, Some("target" | "host")) {
            return Err(format!(
                "{RULE}: test binary {} has build-platform {:?}",
                truncate(id, 80),
                truncate(bp.unwrap_or(""), 40)
            ));
        }
    }
    Ok(bins.len())
}

/// `cargo metadata --format-version 1 --no-deps`, written by the build
/// container: the workspace is the sealed source and every package (each
/// test's working directory) lies inside it.
pub fn check_cargo_metadata(text: &str, src: &str) -> Result<usize, String> {
    let v = parse(text, "cargo metadata")?;
    let root = v.get("workspace_root").and_then(Value::as_str);
    if root != Some(src) {
        return Err(format!(
            "{RULE}: cargo metadata workspace_root {:?} is not the sealed source {src:?}",
            truncate(root.unwrap_or(""), 120)
        ));
    }
    let pkgs = v
        .get("packages")
        .and_then(Value::as_array)
        .ok_or(format!("{RULE}: cargo metadata has no packages"))?;
    for p in pkgs {
        let m = p.get("manifest_path").and_then(Value::as_str).unwrap_or("");
        if !inside(m, src) {
            return Err(format!(
                "{RULE}: package manifest {:?} is outside the sealed source",
                truncate(m, 160)
            ));
        }
    }
    Ok(pkgs.len())
}

/// Environment names that belong to the host side and never enter the room.
/// Everything else the runner receives was set by nextest for this test (or
/// passed through on purpose with `--pass-env`): the reader's own
/// environment is cleared, so no host secret is among it.
fn host_only(name: &str) -> bool {
    matches!(name, "PATH" | "HOME" | "PWD" | "OLDPWD" | "SHLVL" | "_")
        || (name.starts_with("CARGO_TARGET_") && name.ends_with("_RUNNER"))
        || name.starts_with("DOCKER_")
}

/// An environment name docker's `-e NAME=VALUE` takes as is.
pub fn valid_env_name(s: &str) -> bool {
    !s.is_empty()
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The `docker` arguments that run one test process in the room: the
/// working directory nextest chose (the package directory, mounted at the
/// same path in the room) and the test's environment, then the binary and
/// its arguments exactly as nextest gave them.
pub fn exec_argv(
    room: &str,
    cwd: &str,
    env: &[(String, String)],
    program_and_args: &[String],
) -> Result<Vec<String>, String> {
    if !valid_room_name(room) {
        return Err(format!("{RULE}: bad room name {:?}", truncate(room, 80)));
    }
    if program_and_args.is_empty() {
        return Err(format!("{RULE}: room-exec needs a program"));
    }
    if !Path::new(cwd).is_absolute() {
        return Err(format!("{RULE}: working directory is not absolute"));
    }
    let mut v: Vec<String> = ["exec", "--user", ROOM_USER, "--workdir", cwd]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut env: Vec<&(String, String)> = env
        .iter()
        .filter(|(k, _)| valid_env_name(k) && !host_only(k))
        .collect();
    env.sort();
    for (k, val) in env {
        v.push("-e".into());
        v.push(format!("{k}={val}"));
    }
    v.push(room.into());
    v.extend(program_and_args.iter().cloned());
    Ok(v)
}

/// What the room is made of.
pub struct RoomSpec<'a> {
    pub room: &'a str,
    pub image: &'a str,
    /// The source, at the same path inside the room (compile-time paths such
    /// as `CARGO_MANIFEST_DIR` stay valid).
    pub src: &'a str,
    /// The target directory as the reader and the room see it.
    pub target: &'a str,
    /// The host directory mounted at `target` inside the room.
    pub target_src: &'a str,
    pub cpus: usize,
}

/// `docker run` arguments for the room. The same limits as the action's
/// fetch and build containers (.github/actions/judge-tests-run/action.yml):
/// keep the two in step.
pub fn room_argv(s: &RoomSpec) -> Result<Vec<String>, String> {
    if !valid_room_name(s.room) {
        return Err(format!("{RULE}: bad room name {:?}", truncate(s.room, 80)));
    }
    if !valid_image(s.image) {
        return Err(format!(
            "{RULE}: image must be pinned by digest: {:?}",
            truncate(s.image, 120)
        ));
    }
    for p in [s.src, s.target, s.target_src] {
        if !valid_host_path(p) {
            return Err(format!("{RULE}: bad path {:?}", truncate(p, 160)));
        }
    }
    let cpus = s.cpus.max(1).to_string();
    let v = [
        "run",
        "--detach",
        "--name",
        s.room,
        "--network",
        "none",
        "--init",
        "--user",
        ROOM_USER,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "4096",
        "--ulimit",
        "nofile=8192:8192",
        "--memory",
        "12g",
        "--memory-swap",
        "12g",
        "--cpus",
        &cpus,
        // `exec`: tests run helper scripts they write to temp dirs (docker's
        // tmpfs default is noexec). PR code already runs here; this adds nothing.
        "--tmpfs",
        "/tmp:rw,exec,nosuid,nodev,size=2g",
        "--mount",
        &format!("type=bind,src={},dst={},readonly", s.src, s.src),
        "--mount",
        &format!("type=bind,src={},dst={},readonly", s.target_src, s.target),
        "--entrypoint",
        "sleep",
        s.image,
        "infinity",
    ];
    Ok(v.iter().map(|s| s.to_string()).collect())
}

/// Main's nextest config for the reader: it replaces the PR's
/// `.config/nextest.toml` (whose setup scripts would run on the host), keeps
/// the store (and so `junit.xml`) in a host-only directory, and matches the
/// `gate` profile the judge has always used.
pub fn reader_config(store: &str) -> String {
    format!(
        "[store]\ndir = {}\n\n[profile.gate]\nretries = 0\nfail-fast = false\nfailure-output = \"final\"\n\n[profile.gate.junit]\npath = \"junit.xml\"\n",
        toml_string(store)
    )
}

fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// The reader's nextest arguments (after the `nextest` subcommand word).
pub fn reader_args(list: bool, binaries: &str, cargo_meta: &str, config: &str) -> Vec<String> {
    let mut v: Vec<String> = vec![
        "nextest".into(),
        if list { "list" } else { "run" }.into(),
        "--binaries-metadata".into(),
        binaries.into(),
        "--cargo-metadata".into(),
        cargo_meta.into(),
        "--config-file".into(),
        config.into(),
        "--profile".into(),
        "gate".into(),
        "--color".into(),
        "never".into(),
    ];
    if list {
        v.extend(["--message-format", "json", "--run-ignored", "all"].map(String::from));
    } else {
        v.extend(["--retries", "0", "--no-tests", "fail"].map(String::from));
    }
    v
}

/// Parse `--pass-env A,B`: names of the reader's environment variables to
/// hand to every test (e.g. the D-056 test seed).
pub fn parse_pass_env(s: &str) -> Result<Vec<String>, String> {
    let names: Vec<String> = s
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect();
    for n in &names {
        if !valid_env_name(n) || host_only(n) {
            return Err(format!(
                "{RULE}: --pass-env: bad name {:?}",
                truncate(n, 60)
            ));
        }
    }
    Ok(names)
}

// ---- I/O: the reader (`xtask sealed-run`) and the runner (`xtask room-exec`).

use std::path::PathBuf;
use std::process::{Command, Stdio};

/// What `xtask sealed-run` needs.
pub struct RunOpts {
    /// Main's pinned nextest binary (host side).
    pub nextest: PathBuf,
    /// This xtask binary (nextest calls it back as the target runner).
    pub xtask: String,
    pub image: String,
    pub room: String,
    pub src: String,
    pub target: String,
    pub target_src: String,
    /// The build container's `binaries.json` and `cargo-metadata.json`.
    pub meta: PathBuf,
    /// Host-only scratch for the reader (config, store, HOME, working dir).
    pub work: PathBuf,
    /// Where `list.json` and `junit.xml` go (host-only).
    pub out: PathBuf,
    pub pass_env: Vec<(String, String)>,
}

/// Read an untrusted regular file (no symlink), size-capped.
fn read_meta(p: &Path) -> Result<String, String> {
    let m = std::fs::symlink_metadata(p).map_err(|e| format!("{RULE}: {}: {e}", p.display()))?;
    if !m.file_type().is_file() || m.len() > MAX_META_BYTES as u64 {
        return Err(format!(
            "{RULE}: {} is not a regular file under {MAX_META_BYTES} bytes",
            p.display()
        ));
    }
    std::fs::read_to_string(p).map_err(|e| format!("{RULE}: {}: {e}", p.display()))
}

fn s(p: &Path) -> Result<&str, String> {
    p.to_str().ok_or(format!("{RULE}: non-UTF-8 path"))
}

fn mkdir(p: &Path) -> Result<(), String> {
    std::fs::create_dir_all(p).map_err(|e| format!("{RULE}: {}: {e}", p.display()))
}

/// A fresh token for `::stop-commands::` (test output must not issue
/// workflow commands; it cannot guess the token to turn them back on).
pub fn stop_token() -> Result<String, String> {
    use std::io::Read;
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("{RULE}: /dev/urandom: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Removes the room however `sealed_run` ends.
struct Room<'a>(&'a str);

impl Drop for Room<'_> {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "--force", self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Start the room, list and run every test from the host through it, and
/// write `list.json` and `junit.xml` to `out`. Returns notes for the log; an
/// error means some evidence is missing (tests-check then fails closed).
pub fn sealed_run(o: &RunOpts) -> Result<Vec<String>, Vec<String>> {
    let one = |e: String| vec![e];
    let triple = native_triple().map_err(one)?;
    for p in [&o.src, &o.target, &o.target_src, &o.xtask] {
        if !valid_host_path(p) {
            return Err(one(format!("{RULE}: bad path {:?}", truncate(p, 160))));
        }
    }
    if !valid_room_name(&o.room) {
        return Err(one(format!("{RULE}: bad room name")));
    }
    let binaries = o.meta.join("binaries.json");
    let cargo_meta = o.meta.join("cargo-metadata.json");
    let nbins = check_binaries_metadata(&read_meta(&binaries).map_err(one)?, &o.target, triple)
        .map_err(one)?;
    let npkgs = check_cargo_metadata(&read_meta(&cargo_meta).map_err(one)?, &o.src).map_err(one)?;
    let mut notes = vec![format!(
        "sealed-run: {nbins} test binaries, {npkgs} packages; reader on the host, tests in room {}",
        o.room
    )];

    let (home, cwd, store) = (
        o.work.join("home"),
        o.work.join("cwd"),
        o.work.join("store"),
    );
    for d in [&home, &cwd, &store, &o.out] {
        mkdir(d).map_err(one)?;
    }
    let config = o.work.join("gate.toml");
    std::fs::write(&config, reader_config(s(&store).map_err(one)?))
        .map_err(|e| one(format!("{RULE}: {}: {e}", config.display())))?;

    let _ = Command::new("docker")
        .args(["rm", "--force", &o.room])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let argv = room_argv(&RoomSpec {
        room: &o.room,
        image: &o.image,
        src: &o.src,
        target: &o.target,
        target_src: &o.target_src,
        cpus,
    })
    .map_err(one)?;
    let _room = Room(&o.room);
    let st = Command::new("docker")
        .args(&argv)
        .stdout(Stdio::null())
        .status()
        .map_err(|e| one(format!("{RULE}: cannot run docker: {e}")))?;
    if !st.success() {
        return Err(one(format!("{RULE}: the room did not start ({st})")));
    }

    // The reader: a cleared environment, a neutral working directory (no
    // .cargo/config.toml of the PR is in reach), main's config file, and
    // this binary as the only runner.
    let reader = |list: bool| -> Command {
        let mut c = Command::new(&o.nextest);
        c.env_clear()
            .env("HOME", &home)
            .env(
                runner_var(triple),
                format!("{} room-exec {}", o.xtask, o.room),
            )
            .current_dir(&cwd)
            .stdin(Stdio::null())
            .args(reader_args(
                list,
                s(&binaries).unwrap_or_default(),
                s(&cargo_meta).unwrap_or_default(),
                s(&config).unwrap_or_default(),
            ));
        if let Some(p) = std::env::var_os("PATH") {
            c.env("PATH", p);
        }
        for (k, v) in &o.pass_env {
            c.env(k, v);
        }
        c
    };
    let tok = stop_token().map_err(one)?;
    let mut errs = vec![];
    println!("::stop-commands::{tok}");
    match reader(true).stderr(Stdio::inherit()).output() {
        Ok(l) if l.status.success() => {
            let p = o.out.join("list.json");
            if let Err(e) = std::fs::write(&p, &l.stdout) {
                errs.push(format!("{RULE}: {}: {e}", p.display()));
            }
        }
        Ok(l) => errs.push(format!("{RULE}: nextest list failed ({})", l.status)),
        Err(e) => errs.push(format!("{RULE}: cannot run nextest: {e}")),
    }
    let run = reader(false).status();
    println!("::{tok}::");
    match run {
        Ok(st) => notes.push(format!("sealed-run: nextest run exit {:?}", st.code())),
        Err(e) => errs.push(format!("{RULE}: cannot run nextest: {e}")),
    }
    let junit = store.join("gate").join("junit.xml");
    match std::fs::symlink_metadata(&junit) {
        Ok(m) if m.file_type().is_file() => {
            if let Err(e) = std::fs::copy(&junit, o.out.join("junit.xml")) {
                errs.push(format!("{RULE}: copy junit.xml: {e}"));
            }
        }
        _ => errs.push(format!("{RULE}: the reader wrote no junit.xml")),
    }
    if errs.is_empty() {
        Ok(notes)
    } else {
        Err(errs)
    }
}

/// `xtask room-exec ROOM PROGRAM [ARGS...]`: nextest's target runner. Runs
/// one test process in the room with `docker exec` and becomes that docker
/// client, so nextest gets the test's exit status. Returns only on error.
pub fn room_exec(raw: &[String]) -> String {
    let Some((room, prog)) = raw.split_first() else {
        return format!("{RULE}: usage: room-exec ROOM PROGRAM [ARGS...]");
    };
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => return format!("{RULE}: working directory: {e}"),
    };
    let Some(cwd) = cwd.to_str() else {
        return format!("{RULE}: non-UTF-8 working directory");
    };
    let env: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    match exec_argv(room, cwd, &env, prog) {
        Ok(argv) => {
            use std::os::unix::process::CommandExt;
            let e = Command::new("docker").args(argv).exec();
            format!("{RULE}: cannot exec docker: {e}")
        }
        Err(e) => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const T: &str = "x86_64-unknown-linux-gnu";
    const TGT: &str = "/w/target";
    const SRC: &str = "/w/src";

    fn binaries() -> Value {
        json!({
            "rust-build-meta": {
                "target-directory": TGT,
                "base-output-directories": ["debug"],
                "platforms": {
                    "host": {"platform": {"triple": T, "target-features": "unknown"}},
                    "targets": []
                },
                "target-platforms": [{"triple": T, "target-features": "unknown"}],
                "target-platform": null
            },
            "rust-binaries": {
                "v": {"binary-id": "v", "binary-path": "/w/target/debug/deps/v-0123", "build-platform": "target"},
                "m": {"binary-id": "m", "binary-path": "/w/target/debug/deps/m-4567", "build-platform": "host"}
            }
        })
    }

    fn chk(v: &Value) -> Result<usize, String> {
        check_binaries_metadata(&v.to_string(), TGT, T)
    }

    #[test]
    fn honest_binaries_metadata_passes() {
        assert_eq!(chk(&binaries()), Ok(2));
    }

    #[test]
    fn a_foreign_target_triple_is_refused() {
        // nextest would look for CARGO_TARGET_AARCH64_..._RUNNER, find none,
        // and run the binary on the host.
        let mut v = binaries();
        v["rust-build-meta"]["target-platforms"][0]["triple"] = json!("aarch64-unknown-linux-gnu");
        let e = chk(&v).unwrap_err();
        assert!(e.starts_with("sealed-room: "), "{e}");
        assert!(e.contains("bypass the room"), "{e}");
        let mut v = binaries();
        v["rust-build-meta"]["target-platforms"]
            .as_array_mut()
            .unwrap()
            .push(json!({"triple": "riscv64gc-unknown-linux-gnu"}));
        assert!(chk(&v).is_err());
    }

    #[test]
    fn a_foreign_host_triple_or_platform_target_is_refused() {
        let mut v = binaries();
        v["rust-build-meta"]["platforms"]["host"]["platform"]["triple"] =
            json!("aarch64-unknown-linux-gnu");
        assert!(chk(&v).unwrap_err().contains("host platform"));
        let mut v = binaries();
        v["rust-build-meta"]["platforms"]["targets"] =
            json!([{"platform": {"triple": "wasm32-wasip2"}}]);
        assert!(chk(&v).unwrap_err().contains("wasm32"));
        let mut v = binaries();
        v["rust-build-meta"]["platforms"]["targets"] = json!([{"platform": {"triple": T}}]);
        assert_eq!(chk(&v), Ok(2));
    }

    #[test]
    fn legacy_target_platform_or_missing_targets_are_refused() {
        let mut v = binaries();
        v["rust-build-meta"]["target-platform"] = json!("{\"triple\":\"x\"}");
        assert!(chk(&v).unwrap_err().contains("target-platform"));
        let mut v = binaries();
        v["rust-build-meta"]
            .as_object_mut()
            .unwrap()
            .remove("target-platforms");
        assert!(chk(&v).unwrap_err().contains("no target-platforms"));
    }

    #[test]
    fn a_binary_outside_the_target_is_refused() {
        for p in [
            "/usr/bin/env",
            "/w/target",
            "/w/target/../src/run.sh",
            "/w/targetx/debug/v",
            "debug/deps/v",
            "",
        ] {
            let mut v = binaries();
            v["rust-binaries"]["v"]["binary-path"] = json!(p);
            assert!(
                chk(&v).unwrap_err().contains("outside the sealed target"),
                "{p}"
            );
        }
    }

    #[test]
    fn odd_build_platform_or_target_dir_or_shape_is_refused() {
        let mut v = binaries();
        v["rust-binaries"]["v"]["build-platform"] = json!("other");
        assert!(chk(&v).unwrap_err().contains("build-platform"));
        let mut v = binaries();
        v["rust-build-meta"]["target-directory"] = json!("/elsewhere");
        assert!(chk(&v).unwrap_err().contains("target-directory"));
        let mut v = binaries();
        v.as_object_mut().unwrap().remove("rust-binaries");
        assert!(chk(&v).unwrap_err().contains("no rust-binaries"));
        assert!(
            check_binaries_metadata("{", TGT, T)
                .unwrap_err()
                .contains("not JSON")
        );
        assert!(
            check_binaries_metadata("{}", TGT, T)
                .unwrap_err()
                .contains("no rust-build-meta")
        );
        let big = " ".repeat(MAX_META_BYTES + 1);
        assert!(
            check_binaries_metadata(&big, TGT, T)
                .unwrap_err()
                .contains("too large")
        );
    }

    #[test]
    fn cargo_metadata_must_be_the_sealed_workspace() {
        let ok = json!({"workspace_root": SRC, "packages": [
            {"name": "v", "manifest_path": "/w/src/crates/v/Cargo.toml"}
        ]});
        assert_eq!(check_cargo_metadata(&ok.to_string(), SRC), Ok(1));
        let mut v = ok.clone();
        v["workspace_root"] = json!("/w");
        assert!(
            check_cargo_metadata(&v.to_string(), SRC)
                .unwrap_err()
                .contains("workspace_root")
        );
        let mut v = ok.clone();
        v["packages"][0]["manifest_path"] = json!("/w/src/../evil/Cargo.toml");
        assert!(
            check_cargo_metadata(&v.to_string(), SRC)
                .unwrap_err()
                .contains("outside")
        );
        let mut v = ok;
        v.as_object_mut().unwrap().remove("packages");
        assert!(
            check_cargo_metadata(&v.to_string(), SRC)
                .unwrap_err()
                .contains("no packages")
        );
    }

    #[test]
    fn runner_var_names_the_triple() {
        assert_eq!(
            runner_var(T),
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"
        );
        assert_eq!(
            runner_var("aarch64-unknown-linux-gnu"),
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER"
        );
        assert!(native_triple().is_ok());
    }

    #[test]
    fn names_images_and_paths_are_validated() {
        assert!(valid_room_name("judge-room-123-1"));
        for bad in ["", "-a", "A", "a b", "a_b", "a/b", &"a".repeat(64)] {
            assert!(!valid_room_name(bad), "{bad}");
        }
        let img = format!("ghcr.io/o/toolbox@sha256:{}", "a".repeat(64));
        assert!(valid_image(&img));
        for bad in [
            "ghcr.io/o/toolbox:latest",
            "ghcr.io/o/toolbox@sha256:abc",
            &format!("@sha256:{}", "a".repeat(64)),
            &format!("Ghcr.io/x@sha256:{}", "a".repeat(64)),
            &format!("x@sha256:{}", "A".repeat(64)),
        ] {
            assert!(!valid_image(bad), "{bad}");
        }
        assert!(valid_host_path("/home/runner/work/_temp/judge-tests/src"));
        for bad in [
            "", "/", "rel/x", "/a,b", "/a=b", "/a b", "/a/../b", "/a/./b",
        ] {
            assert!(!valid_host_path(bad), "{bad}");
        }
        assert!(inside("/w/target/a", "/w/target"));
        assert!(!inside("/w/target", "/w/target"));
        assert!(!inside("/w/targets/a", "/w/target"));
        assert!(!inside("/w/target/./a", "/w/target"));
        assert!(!inside("/w/target//a", "/w/target"));
        assert!(!inside("/w/target/a/", "/w/target"));
    }

    fn s(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn exec_argv_forwards_the_test_env_but_not_the_host_side() {
        let env: Vec<(String, String)> = [
            ("PATH", "/usr/bin"),
            ("HOME", "/h"),
            ("PWD", "/w/src/crates/v"),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
                "/x room-exec r",
            ),
            ("DOCKER_HOST", "tcp://198.51.100.1:2375"),
            ("NEXTEST_RUN_ID", "1"),
            ("CARGO_MANIFEST_DIR", "/w/src/crates/v"),
            ("GRID_TEST_SEED", "ab"),
            ("BAD NAME", "x"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let v = exec_argv(
            "room-1",
            "/w/src/crates/v",
            &env,
            &s(&["/w/target/debug/deps/v-1", "--exact", "t", "--nocapture"]),
        )
        .unwrap();
        assert_eq!(
            v,
            s(&[
                "exec",
                "--user",
                "10001:10001",
                "--workdir",
                "/w/src/crates/v",
                "-e",
                "CARGO_MANIFEST_DIR=/w/src/crates/v",
                "-e",
                "GRID_TEST_SEED=ab",
                "-e",
                "NEXTEST_RUN_ID=1",
                "room-1",
                "/w/target/debug/deps/v-1",
                "--exact",
                "t",
                "--nocapture",
            ])
        );
    }

    #[test]
    fn exec_argv_refuses_bad_input() {
        assert!(exec_argv("Bad", "/w", &[], &s(&["/b"])).is_err());
        assert!(exec_argv("r", "/w", &[], &[]).is_err());
        assert!(exec_argv("r", "w", &[], &s(&["/b"])).is_err());
    }

    #[test]
    fn room_argv_is_sealed() {
        let img = format!("ghcr.io/o/toolbox@sha256:{}", "b".repeat(64));
        let spec = RoomSpec {
            room: "room-1",
            image: &img,
            src: "/w/src",
            target: "/w/target",
            target_src: "/w/build",
            cpus: 4,
        };
        let v = room_argv(&spec).unwrap();
        let has = |a: &str, b: &str| v.windows(2).any(|w| w[0] == a && w[1] == b);
        assert!(has("--network", "none"));
        assert!(has("--user", "10001:10001"));
        assert!(has("--cap-drop", "ALL"));
        assert!(has("--security-opt", "no-new-privileges"));
        assert!(has("--cpus", "4"));
        assert!(has("--mount", "type=bind,src=/w/src,dst=/w/src,readonly"));
        assert!(has(
            "--mount",
            "type=bind,src=/w/build,dst=/w/target,readonly"
        ));
        assert!(has("--entrypoint", "sleep"));
        assert!(has("--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=2g"));
        assert_eq!(v.last().map(String::as_str), Some("infinity"));
        assert_eq!(v[v.len() - 2], img);
        assert!(
            !v.iter()
                .any(|a| a.contains("docker.sock") || a == "--privileged")
        );
        let bad = RoomSpec {
            image: "toolbox:latest",
            ..spec
        };
        assert!(room_argv(&bad).is_err());
        let bad = RoomSpec {
            src: "/w/a,b",
            image: &img,
            ..bad
        };
        assert!(room_argv(&bad).is_err());
        let bad = RoomSpec {
            src: "/w/src",
            room: "x y",
            ..bad
        };
        assert!(room_argv(&bad).is_err());
    }

    #[test]
    fn reader_config_and_args() {
        let c = reader_config("/w/reader/store");
        let t: toml::Table = c.parse().unwrap();
        assert_eq!(t["store"]["dir"].as_str(), Some("/w/reader/store"));
        assert_eq!(t["profile"]["gate"]["retries"].as_integer(), Some(0));
        assert_eq!(t["profile"]["gate"]["fail-fast"].as_bool(), Some(false));
        assert_eq!(
            t["profile"]["gate"]["junit"]["path"].as_str(),
            Some("junit.xml")
        );
        assert!(!c.contains("scripts"));
        let l = reader_args(true, "/m/b.json", "/m/c.json", "/r/gate.toml");
        assert_eq!(&l[..2], &s(&["nextest", "list"])[..]);
        assert!(
            l.windows(2)
                .any(|w| w[0] == "--config-file" && w[1] == "/r/gate.toml")
        );
        assert!(
            l.windows(2)
                .any(|w| w[0] == "--run-ignored" && w[1] == "all")
        );
        assert!(
            l.windows(2)
                .any(|w| w[0] == "--message-format" && w[1] == "json")
        );
        let r = reader_args(false, "/m/b.json", "/m/c.json", "/r/gate.toml");
        assert_eq!(r[1], "run");
        assert!(r.windows(2).any(|w| w[0] == "--retries" && w[1] == "0"));
        assert!(r.windows(2).any(|w| w[0] == "--no-tests" && w[1] == "fail"));
        assert!(
            r.windows(2)
                .any(|w| w[0] == "--binaries-metadata" && w[1] == "/m/b.json")
        );
        assert!(
            r.windows(2)
                .any(|w| w[0] == "--cargo-metadata" && w[1] == "/m/c.json")
        );
    }

    #[test]
    fn pass_env_names_are_checked() {
        assert_eq!(
            parse_pass_env("GRID_TEST_SEED, B").unwrap(),
            s(&["GRID_TEST_SEED", "B"])
        );
        assert_eq!(parse_pass_env("").unwrap(), Vec::<String>::new());
        for bad in ["PATH", "A-B", "1A", "DOCKER_HOST", "CARGO_TARGET_X_RUNNER"] {
            assert!(parse_pass_env(bad).is_err(), "{bad}");
        }
    }
}
