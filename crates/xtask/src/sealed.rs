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
//!
//! Review-final F4: nextest also builds the target runner's
//! `LD_LIBRARY_PATH` from the metadata (`libdir`, `linked-paths`,
//! `build-directory`, `base-output-directories`) and sets build scripts'
//! `cargo:rustc-env` values (`build-script-info`) on it. The runner
//! (`room-exec`) runs on the host, so a forged path there loaded PR bytes
//! into a host process. Now:
//! - metadata whose `linked-paths`, `build-directory`,
//!   `base-output-directories` or `build-script-out-dirs` could leave the
//!   target, or whose build-script environment names a loader variable
//!   (`LD_*`, `DYLD_*`), is refused;
//! - the reader never passes the build container's file to nextest: it
//!   rebuilds it ([`sanitize_binaries_metadata`]) with the libdirs pointed
//!   at the target, no build-script environment, and only checked fields;
//! - every library directory nextest derives must resolve (symlinks
//!   followed) inside the target, whose host view is `noexec`;
//! - `room-exec` refuses to start a test when a loader variable is set or
//!   an `LD_LIBRARY_PATH` entry lies outside the target (a tripwire: the
//!   loader has run by then, so the barrier is the rebuild).
//!
//! D-147: the tree may hold two Cargo workspaces, the gate's at the source
//! root and the product's under [`PRODUCT_ROOT`]. Each gets its own build
//! container, target, metadata, room and reader run ([`Workspace`]); a run's
//! `cargo metadata` must describe exactly its own workspace.

use crate::util::truncate;
use flynn::protected::PRODUCT_ROOT;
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

/// A relative path that stays below where it is joined: no leading `/`,
/// no `..`, no empty segment (review-final F4).
fn plain_relative(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('/')
        && !s.contains('\\')
        && s.split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// A loader variable: a host process started with it loads what it names.
pub fn loader_var(name: &str) -> bool {
    name.starts_with("LD_") || name.starts_with("DYLD_")
}

/// Review-final F4: the fields nextest turns into the runner's
/// environment must stay inside the target.
fn check_runner_env_fields(meta: &Value, target: &str) -> Result<(), String> {
    if let Some(b) = meta.get("build-directory")
        && b.as_str() != Some(target)
    {
        return Err(format!(
            "{RULE}: binaries metadata build-directory {:?} is not the sealed target",
            truncate(&b.to_string(), 120)
        ));
    }
    let strs = |k: &str| -> Result<Vec<&str>, String> {
        match meta.get(k) {
            None => Ok(vec![]),
            Some(Value::Array(a)) => a
                .iter()
                .map(|x| {
                    x.as_str()
                        .ok_or(format!("{RULE}: binaries metadata {k} holds a non-string"))
                })
                .collect(),
            Some(_) => Err(format!("{RULE}: binaries metadata {k} is not a list")),
        }
    };
    for d in strs("base-output-directories")? {
        let plain = !d.is_empty()
            && d.len() <= 64
            && d.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !plain {
            return Err(format!(
                "{RULE}: binaries metadata base-output-directory {:?} is not a plain name",
                truncate(d, 80)
            ));
        }
    }
    for l in strs("linked-paths")? {
        if !plain_relative(l) {
            return Err(format!(
                "{RULE}: binaries metadata linked path {:?} could leave the target (it would join the runner's LD_LIBRARY_PATH)",
                truncate(l, 120)
            ));
        }
    }
    if let Some(m) = meta.get("build-script-out-dirs") {
        let m = m.as_object().ok_or(format!(
            "{RULE}: binaries metadata build-script-out-dirs is not a map"
        ))?;
        for (k, d) in m {
            if !d.as_str().is_some_and(plain_relative) {
                return Err(format!(
                    "{RULE}: build script out dir of {} could leave the target",
                    truncate(k, 80)
                ));
            }
        }
    }
    // A build script's `cargo:rustc-env` reaches the runner's environment.
    fn names_loader_var(v: &Value) -> bool {
        match v {
            Value::Object(m) => m.iter().any(|(k, x)| loader_var(k) || names_loader_var(x)),
            Value::Array(a) => a.iter().any(names_loader_var),
            _ => false,
        }
    }
    if meta.get("build-script-info").is_some_and(names_loader_var) {
        return Err(format!(
            "{RULE}: binaries metadata sets a loader variable (LD_*, DYLD_*) for the runner"
        ));
    }
    Ok(())
}

/// nextest's binaries metadata (`cargo nextest list --list-type
/// binaries-only --message-format json`), written by the build container.
/// Refused unless every platform is `triple`, every test binary lies
/// inside `target` (so the reader runs each one through the room), and no
/// field that nextest turns into the runner's environment can leave the
/// target (review-final F4).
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
    check_runner_env_fields(meta, target)?;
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

/// Review-final F4: the binaries metadata the reader hands nextest, rebuilt
/// from a checked one ([`check_binaries_metadata`] first). Only fields
/// nextest needs, each checked; every libdir points at the target (the
/// build container's toolchain path means nothing on the host, and a forged
/// one would load PR bytes into the host-side runner); no build-script
/// environment. Returns the JSON text and the library directories nextest
/// derives from it (relative to `target`), which the caller resolves.
pub fn sanitize_binaries_metadata(
    text: &str,
    target: &str,
    triple: &str,
) -> Result<(String, Vec<String>), String> {
    check_binaries_metadata(text, target, triple)?;
    let v = parse(text, "binaries metadata")?;
    let meta = &v["rust-build-meta"];
    let libdir = serde_json::json!({"status": "available", "path": target});
    let platform = |p: Option<&Value>| -> Value {
        serde_json::json!({
            "platform": p.and_then(|p| p.get("platform")).cloned().unwrap_or(Value::Null),
            "libdir": libdir.clone(),
        })
    };
    let strings = |k: &str| -> Vec<String> {
        meta.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let bases = strings("base-output-directories");
    let linked = strings("linked-paths");
    let mut m = serde_json::Map::new();
    m.insert("target-directory".into(), Value::from(target));
    if meta.get("build-directory").is_some() {
        m.insert("build-directory".into(), Value::from(target));
    }
    m.insert("base-output-directories".into(), Value::from(bases.clone()));
    m.insert(
        "non-test-binaries".into(),
        meta.get("non-test-binaries")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({})),
    );
    m.insert(
        "build-script-out-dirs".into(),
        meta.get("build-script-out-dirs")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({})),
    );
    if meta.get("build-script-info").is_some() {
        m.insert("build-script-info".into(), serde_json::json!({}));
    }
    m.insert("linked-paths".into(), Value::from(linked.clone()));
    if let Some(p) = meta.get("platforms") {
        let targets: Vec<Value> = p
            .get("targets")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(|t| platform(Some(t))).collect())
            .unwrap_or_default();
        m.insert(
            "platforms".into(),
            serde_json::json!({"host": platform(p.get("host")), "targets": targets}),
        );
    }
    m.insert(
        "target-platforms".into(),
        meta.get("target-platforms").cloned().unwrap_or(Value::Null),
    );
    m.insert("target-platform".into(), Value::Null);
    // Non-test binaries: nextest only names them in the environment; each
    // path must still be inside the target or relative.
    if let Some(n) = m.get("non-test-binaries").and_then(Value::as_object) {
        for (pkg, bins) in n {
            for b in bins.as_array().map(Vec::as_slice).unwrap_or(&[]) {
                let p = b.get("path").and_then(Value::as_str).unwrap_or("");
                if !(plain_relative(p) || inside(p, target)) {
                    return Err(format!(
                        "{RULE}: non-test binary of {} at {:?} is outside the sealed target",
                        truncate(pkg, 80),
                        truncate(p, 120)
                    ));
                }
            }
        }
    }
    let out = serde_json::json!({
        "rust-build-meta": Value::Object(m),
        "rust-binaries": v["rust-binaries"].clone(),
    });
    let mut dirs: Vec<String> = vec![String::new()];
    for b in &bases {
        dirs.push(b.clone());
        dirs.push(format!("{b}/deps"));
    }
    dirs.extend(linked);
    Ok((out.to_string(), dirs))
}

/// Review-final F4: each library directory nextest derives (relative to
/// the target; `""` is the target itself), where it exists, must resolve
/// inside the target with every symlink followed: the target's host view
/// is `noexec`, a directory a symlink leads out of it to is not.
pub fn check_lib_dirs(target: &Path, dirs: &[String]) -> Result<(), String> {
    let root = std::fs::canonicalize(target)
        .map_err(|e| format!("{RULE}: target {}: {e}", target.display()))?;
    for d in dirs {
        let p = if d.is_empty() {
            target.to_path_buf()
        } else {
            target.join(d)
        };
        match std::fs::canonicalize(&p) {
            Ok(r) if r == root || r.starts_with(&root) => {}
            Ok(r) => {
                return Err(format!(
                    "{RULE}: library directory {} resolves to {}, outside the target (it would join the runner's LD_LIBRARY_PATH)",
                    truncate(&p.display().to_string(), 160),
                    truncate(&r.display().to_string(), 160)
                ));
            }
            // Absent: the loader finds nothing there.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{RULE}: {}: {e}", p.display())),
        }
    }
    Ok(())
}

/// Review-final F4: the tripwire in `room-exec`, on its own environment:
/// no loader variable but `LD_LIBRARY_PATH`, and each of its entries inside
/// (or equal to) `target`.
pub fn check_runner_env(env: &[(String, String)], target: &str) -> Result<(), String> {
    for (k, v) in env {
        if !loader_var(k) {
            continue;
        }
        if k != "LD_LIBRARY_PATH" {
            return Err(format!(
                "{RULE}: room-exec started with loader variable {k} set; refused"
            ));
        }
        for e in v.split(':').filter(|e| !e.is_empty()) {
            let e = e.trim_end_matches('/');
            if e != target && !inside(e, target) {
                return Err(format!(
                    "{RULE}: LD_LIBRARY_PATH entry {:?} is outside the sealed target; refused",
                    truncate(e, 160)
                ));
            }
        }
    }
    Ok(())
}

/// The variable `sealed-run` sets for `room-exec`: the reader's target.
pub const TARGET_ENV: &str = "GRID_ROOM_TARGET";

/// Which Cargo workspace of the sealed source a run builds and tests
/// (D-147). One `sealed-run` per workspace, each with its own target,
/// metadata, room, scratch and output directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Workspace {
    /// The gate's workspace: the source root.
    Gate,
    /// The product workspace: [`PRODUCT_ROOT`] under the source root.
    Product,
}

impl Workspace {
    /// The directory `cargo metadata` must name as `workspace_root` for the
    /// sealed source `src`.
    pub fn root(self, src: &str) -> String {
        match self {
            Workspace::Gate => src.to_string(),
            Workspace::Product => product_root(src),
        }
    }
}

/// The product workspace's directory in the sealed source `src`.
fn product_root(src: &str) -> String {
    format!("{src}/{PRODUCT_ROOT}")
}

/// `cargo metadata --format-version 1 --no-deps`, written by the build
/// container: the workspace is the one this run tests (`ws`: the sealed
/// source itself, or the product workspace in it) and every package (each
/// test's working directory) lies inside it. A gate run holds no package of
/// the product workspace (D-147: evidence is matched per workspace).
pub fn check_cargo_metadata(text: &str, src: &str, ws: Workspace) -> Result<usize, String> {
    let v = parse(text, "cargo metadata")?;
    let root = v.get("workspace_root").and_then(Value::as_str);
    let want = ws.root(src);
    if root != Some(want.as_str()) {
        let shown = truncate(root.unwrap_or(""), 120);
        return Err(match ws {
            Workspace::Gate => format!(
                "{RULE}: cargo metadata workspace_root {shown:?} is not the sealed source {src:?}"
            ),
            Workspace::Product => format!(
                "{RULE}: cargo metadata workspace_root {shown:?} is not the product workspace {want:?}"
            ),
        });
    }
    let pkgs = v
        .get("packages")
        .and_then(Value::as_array)
        .ok_or(format!("{RULE}: cargo metadata has no packages"))?;
    let product = product_root(src);
    for p in pkgs {
        let m = p.get("manifest_path").and_then(Value::as_str).unwrap_or("");
        let shown = truncate(m, 160);
        if !inside(m, &want) {
            return Err(match ws {
                Workspace::Gate => {
                    format!("{RULE}: package manifest {shown:?} is outside the sealed source")
                }
                Workspace::Product => {
                    format!("{RULE}: package manifest {shown:?} is outside the product workspace")
                }
            });
        }
        if ws == Workspace::Gate && inside(m, &product) {
            return Err(format!(
                "{RULE}: package manifest {shown:?} is in the product workspace; the gate run tests the gate workspace only"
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
    matches!(
        name,
        "PATH" | "HOME" | "PWD" | "OLDPWD" | "SHLVL" | "_" | TARGET_ENV
    ) || (name.starts_with("CARGO_TARGET_") && name.ends_with("_RUNNER"))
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
///
/// D-157: for the product run (`outputs`), the JUnit report also keeps each
/// passing test's captured output, which tests-check reads for libtest's own
/// success line.
pub fn reader_config(store: &str, outputs: bool) -> String {
    format!(
        "[store]\ndir = {}\n\n[profile.gate]\nretries = 0\nfail-fast = false\nfailure-output = \"final\"\n\n[profile.gate.junit]\npath = \"junit.xml\"\n{}",
        toml_string(store),
        if outputs {
            "store-success-output = true\nstore-failure-output = true\n"
        } else {
            ""
        }
    )
}

fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// How many tests the reader runs at once (D-169). Each test is one
/// `docker exec` into the room, so the run waits on Docker far more than on
/// the CPU: twice the free runner's 4 CPUs. The room's limits (memory, CPUs,
/// pids, open files, /tmp) are unchanged and shared by all of them.
pub const READER_TEST_THREADS: &str = "8";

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
        v.extend(
            [
                "--retries",
                "0",
                "--no-tests",
                "fail",
                "--test-threads",
                READER_TEST_THREADS,
            ]
            .map(String::from),
        );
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
    /// The docker client (`docker` on PATH; a stand-in in tests).
    pub docker: PathBuf,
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
    /// The workspace the build container's metadata must describe (D-147).
    pub workspace: Workspace,
    /// D-156: the known-good test program the product's test programs are
    /// compared with before any of them runs. Required for the product run,
    /// refused for the gate run.
    pub baseline: Option<PathBuf>,
}

/// The test programs of checked binaries metadata: (binary id, path).
pub fn test_programs(text: &str) -> Result<Vec<(String, String)>, String> {
    let v = parse(text, "binaries metadata")?;
    let bins = v
        .get("rust-binaries")
        .and_then(Value::as_object)
        .ok_or(format!("{RULE}: binaries metadata has no rust-binaries"))?;
    Ok(bins
        .iter()
        .map(|(id, b)| {
            let p = b.get("binary-path").and_then(Value::as_str).unwrap_or("");
            (id.clone(), p.to_string())
        })
        .collect())
}

/// What [`inspect_product`] found: the log note, the report and the
/// programs, which are checked again just before the room starts.
type Inspection = (String, crate::progcheck::Report, Vec<(String, String)>);

/// D-156: inspect the product's test programs (read, never run) against the
/// baseline plus the carded `locks/product/startup-allow` of the sealed
/// tree (D-158), and write `inspect.json` to `out`. `None` for the gate run.
/// Refusals are errors: then no program of the product may run.
fn inspect_product(o: &RunOpts, built: &str) -> Result<Option<Inspection>, Vec<String>> {
    let one = |e: String| vec![e];
    let baseline = match (o.workspace, &o.baseline) {
        (Workspace::Product, Some(b)) => b,
        (Workspace::Product, None) => {
            return Err(one(format!(
                "{RULE}: the product run needs --baseline (D-156: its test programs are inspected before any runs)"
            )));
        }
        (Workspace::Gate, Some(_)) => {
            return Err(one(format!(
                "{RULE}: --baseline is for the product run only"
            )));
        }
        (Workspace::Gate, None) => return Ok(None),
    };
    let programs = test_programs(built).map_err(one)?;
    let allow = crate::progcheck::read_allow(Path::new(&o.src)).map_err(one)?;
    let report = crate::progcheck::inspect(baseline, &allow, &programs).map_err(one)?;
    mkdir(&o.out).map_err(one)?;
    let f = o.out.join("inspect.json");
    let text = serde_json::to_string(&report).map_err(|e| one(format!("{RULE}: {e}")))?;
    std::fs::write(&f, text).map_err(|e| one(format!("{RULE}: {}: {e}", f.display())))?;
    let note = format!(
        "{}: inspected {} test program(s) in {} ms (D-156)",
        crate::progcheck::RULE,
        report.programs.len(),
        report.millis
    );
    if !report.refused() {
        return Ok(Some((note, report, programs)));
    }
    let mut errs = vec![note];
    for p in &report.programs {
        for w in &p.refusals {
            errs.push(format!(
                "{}: {}: {w}",
                crate::progcheck::RULE,
                truncate(&p.binary_id, 80)
            ));
        }
    }
    errs.push(format!(
        "{RULE}: product test programs refused (D-156); none of them runs"
    ));
    Err(errs)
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
struct Room<'a>(&'a Path, &'a str);

impl Drop for Room<'_> {
    fn drop(&mut self) {
        let _ = Command::new(self.0)
            .args(["rm", "--force", self.1])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// How a run names its workspace in its first note: nothing for the gate
/// (the line every earlier log has), a tag for the product.
fn run_label(ws: Workspace) -> &'static str {
    match ws {
        Workspace::Gate => "",
        Workspace::Product => " (product workspace)",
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
    let cargo_meta = o.meta.join("cargo-metadata.json");
    let built = read_meta(&o.meta.join("binaries.json")).map_err(one)?;
    let nbins = check_binaries_metadata(&built, &o.target, triple).map_err(one)?;
    // Review-final F4: nextest gets a rebuilt copy in the reader's own
    // host-only directory, never the build container's file.
    let (clean, lib_dirs) = sanitize_binaries_metadata(&built, &o.target, triple).map_err(one)?;
    check_lib_dirs(Path::new(&o.target), &lib_dirs).map_err(one)?;
    let npkgs = check_cargo_metadata(&read_meta(&cargo_meta).map_err(one)?, &o.src, o.workspace)
        .map_err(one)?;
    let mut notes = vec![format!(
        "sealed-run{}: {nbins} test binaries, {npkgs} packages; reader on the host, tests in room {}",
        run_label(o.workspace),
        o.room
    )];
    // D-156: before the room exists, so a refused program never starts.
    let inspected = inspect_product(o, &built)?;
    if let Some((note, _, _)) = &inspected {
        notes.push(note.clone());
    }

    let (home, cwd, store) = (
        o.work.join("home"),
        o.work.join("cwd"),
        o.work.join("store"),
    );
    for d in [&home, &cwd, &store, &o.out] {
        mkdir(d).map_err(one)?;
    }
    let binaries = o.work.join("binaries.json");
    std::fs::write(&binaries, clean)
        .map_err(|e| one(format!("{RULE}: {}: {e}", binaries.display())))?;
    let config = o.work.join("gate.toml");
    std::fs::write(
        &config,
        reader_config(s(&store).map_err(one)?, o.workspace == Workspace::Product),
    )
    .map_err(|e| one(format!("{RULE}: {}: {e}", config.display())))?;

    let _ = Command::new(&o.docker)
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
    // D-156: the programs are still the bytes that were inspected.
    if let Some((_, report, programs)) = &inspected {
        crate::progcheck::verify_unchanged(report, programs)?;
    }
    let _room = Room(&o.docker, &o.room);
    let st = Command::new(&o.docker)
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
            .env(TARGET_ENV, &o.target)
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
/// one test process in the room with `docker exec` and waits for it, so
/// nextest gets the test's exit status as this process's (a signal as
/// 128 + its number). It does not `exec` docker (judge round 1: main's
/// judge cannot read an early-exit hatch); nextest signals the whole process
/// group on a timeout, the docker client included.
pub fn room_exec(raw: &[String]) -> Result<i32, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("{RULE}: working directory: {e}"))?;
    let cwd = cwd
        .to_str()
        .ok_or(format!("{RULE}: non-UTF-8 working directory"))?
        .to_string();
    let env: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    room_exec_with(Path::new("docker"), raw, &cwd, &env)
}

/// [`room_exec`] with its inputs given: the docker client, the arguments,
/// the working directory and the environment.
pub fn room_exec_with(
    docker: &Path,
    raw: &[String],
    cwd: &str,
    env: &[(String, String)],
) -> Result<i32, String> {
    let (room, prog) = raw
        .split_first()
        .ok_or(format!("{RULE}: usage: room-exec ROOM PROGRAM [ARGS...]"))?;
    // Review-final F4: the tripwire (see the module docs).
    let target = env
        .iter()
        .find(|(k, _)| k == TARGET_ENV)
        .map(|(_, v)| v)
        .ok_or(format!(
            "{RULE}: room-exec runs only under sealed-run ({TARGET_ENV} unset)"
        ))?;
    check_runner_env(env, target)?;
    let argv = exec_argv(room, cwd, env, prog)?;
    let st = Command::new(docker)
        .args(argv)
        .status()
        .map_err(|e| format!("{RULE}: cannot run docker: {e}"))?;
    use std::os::unix::process::ExitStatusExt;
    Ok(st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A scratch directory for stand-in programs (they run from it, so it
    /// must allow exec): `<target>/<profile>/test-tmp` when writable, else
    /// `temp_dir()` (the sealed test room mounts the target read-only and
    /// gives tests an exec /tmp). Per test and process.
    fn exec_dir(name: &str) -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        let profile = exe.parent().and_then(Path::parent).unwrap();
        let tt = profile.join("test-tmp");
        let tt_ok = std::fs::create_dir_all(&tt).is_ok() && {
            let p = tt.join(format!(
                ".probe-{}-{:?}-{}",
                std::process::id(),
                std::thread::current().id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::write(&p, b"").is_ok() && std::fs::remove_file(&p).is_ok()
        };
        let d = (if tt_ok { tt } else { std::env::temp_dir() })
            .join(format!("sealed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A stand-in program: records its arguments (one per line, then `--`)
    /// in `<name>.calls`, prints `<name>.<first arg>.out`, exits with
    /// `<name>.<first arg>.code`, and runs `<name>.<first arg>.sh` if present.
    fn stand_in(dir: &Path, name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let f = dir.join(name);
        std::fs::write(
            &f,
            "#!/bin/sh\nD=$(dirname \"$0\"); N=$(basename \"$0\"); S=$1\n\
             { printf '%s\\n' \"$@\"; echo --; } >> \"$D/$N.calls\"\n\
             env > \"$D/$N.$S.env\"\n\
             [ -f \"$D/$N.$S.sh\" ] && . \"$D/$N.$S.sh\"\n\
             [ -f \"$D/$N.$S.out\" ] && cat \"$D/$N.$S.out\"\n\
             c=0; [ -f \"$D/$N.$S.code\" ] && c=$(cat \"$D/$N.$S.code\")\nexit $c\n",
        )
        .unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        f
    }

    /// A sealed-run setup in `d`: source, target, metadata, stand-in docker
    /// and nextest (nextest's `run` writes junit.xml into its store).
    fn sealed_setup(d: &Path) -> RunOpts {
        let p = |x: &str| d.join(x).to_str().unwrap().to_string();
        for x in ["src/crates/v", "target/debug/deps", "meta", "bin"] {
            std::fs::create_dir_all(d.join(x)).unwrap();
        }
        let (src, target) = (p("src"), p("target"));
        let bins = json!({
            "rust-build-meta": {
                "target-directory": target,
                "base-output-directories": ["debug"],
                "platforms": {
                    "host": {"platform": {"triple": native_triple().unwrap(), "target-features": "unknown"}},
                    "targets": []
                },
                "target-platforms": [{"triple": native_triple().unwrap(), "target-features": "unknown"}],
                "target-platform": null
            },
            "rust-binaries": {
                "v": {"binary-id": "v", "binary-path": format!("{target}/debug/deps/v-1"), "build-platform": "target"},
                "w": {"binary-id": "w", "binary-path": format!("{target}/debug/deps/w-1"), "build-platform": "target"}
            }
        });
        std::fs::write(d.join("meta/binaries.json"), bins.to_string()).unwrap();
        let cm = json!({"workspace_root": src, "packages": [{"manifest_path": format!("{src}/crates/v/Cargo.toml")}]});
        std::fs::write(d.join("meta/cargo-metadata.json"), cm.to_string()).unwrap();
        let bin = d.join("bin");
        std::fs::write(bin.join("nextest.nextest.out"), "{\"rust-suites\":{}}\n").unwrap();
        // `run` (the second argument is list/run): junit into the store.
        std::fs::write(
            bin.join("nextest.nextest.sh"),
            "if [ \"$2\" = run ]; then mkdir -p \"$HOME/../store/gate\" && echo '<testsuites/>' > \"$HOME/../store/gate/junit.xml\"; fi\n",
        )
        .unwrap();
        RunOpts {
            docker: stand_in(&bin, "docker"),
            nextest: stand_in(&bin, "nextest"),
            xtask: p("bin/xtask"),
            image: format!("ghcr.io/o/t@sha256:{}", "0".repeat(64)),
            room: "room-1".into(),
            src,
            target: target.clone(),
            target_src: target,
            meta: d.join("meta"),
            work: d.join("work"),
            out: d.join("out"),
            pass_env: vec![("GRID_TEST_SEED".into(), "ab".into())],
            workspace: Workspace::Gate,
            baseline: None,
        }
    }

    fn calls(d: &Path, name: &str) -> Vec<Vec<String>> {
        std::fs::read_to_string(d.join("bin").join(format!("{name}.calls")))
            .unwrap_or_default()
            .split("--\n")
            .filter(|c| !c.is_empty())
            .map(|c| c.lines().map(str::to_string).collect())
            .collect()
    }

    /// Judge round 1 (mutants): the reader end to end, with stand-ins for
    /// docker and nextest.
    #[test]
    fn sealed_run_end_to_end_with_stand_ins() {
        let d = exec_dir("run");
        let o = sealed_setup(&d);
        let notes = sealed_run(&o).unwrap();
        assert_eq!(
            notes,
            [
                "sealed-run: 2 test binaries, 1 packages; reader on the host, tests in room room-1",
                "sealed-run: nextest run exit Some(0)"
            ]
        );
        assert_eq!(
            std::fs::read_to_string(o.out.join("list.json")).unwrap(),
            "{\"rust-suites\":{}}\n"
        );
        assert_eq!(
            std::fs::read_to_string(o.out.join("junit.xml")).unwrap(),
            "<testsuites/>\n"
        );
        // docker: clear the room, start it, remove it at the end.
        let dc = calls(&d, "docker");
        assert_eq!(dc.len(), 3, "{dc:?}");
        assert_eq!(dc[0], ["rm", "--force", "room-1"]);
        assert_eq!(dc[1][..4], ["run", "--detach", "--name", "room-1"]);
        assert_eq!(dc[2], ["rm", "--force", "room-1"]);
        // nextest: list then run, on the rebuilt metadata, with the runner,
        // the target and the passed seed in a cleared environment.
        let nc = calls(&d, "nextest");
        assert_eq!((nc[0][1].as_str(), nc[1][1].as_str()), ("list", "run"));
        let meta_arg = |c: &[String]| {
            c[c.iter().position(|x| x == "--binaries-metadata").unwrap() + 1].clone()
        };
        assert_eq!(
            meta_arg(&nc[0]),
            o.work.join("binaries.json").to_str().unwrap()
        );
        let env = std::fs::read_to_string(d.join("bin/nextest.nextest.env")).unwrap();
        assert!(
            env.contains(&format!(
                "{}={} room-exec room-1",
                runner_var(native_triple().unwrap()),
                o.xtask
            )),
            "{env}"
        );
        assert!(env.contains(&format!("{TARGET_ENV}={}", o.target)), "{env}");
        assert!(env.contains("GRID_TEST_SEED=ab"), "{env}");
        assert!(
            env.contains(&format!("HOME={}", o.work.join("home").display())),
            "{env}"
        );
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert!(!env.contains("CARGO_MANIFEST_DIR="), "cleared: {env}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Judge round 1 (mutants): each failure of the reader is an error.
    #[test]
    fn sealed_run_fails_closed_at_every_step() {
        let err = |name: &str, f: &dyn Fn(&Path, &mut RunOpts)| -> String {
            let d = exec_dir(name);
            let mut o = sealed_setup(&d);
            f(&d, &mut o);
            let e = sealed_run(&o).unwrap_err().join("\n");
            let _ = std::fs::remove_dir_all(&d);
            e
        };
        assert!(err("path", &|_, o| o.src = "rel".into()).contains("bad path"));
        assert!(err("room", &|_, o| o.room = "Room 1".into()).contains("bad room name"));
        assert!(
            err("meta", &|d, _| std::fs::remove_file(
                d.join("meta/binaries.json")
            )
            .unwrap())
            .contains("binaries.json")
        );
        assert!(
            err("meta-link", &|d, _| {
                let m = d.join("meta/cargo-metadata.json");
                std::fs::rename(&m, d.join("meta/real.json")).unwrap();
                std::os::unix::fs::symlink(d.join("meta/real.json"), &m).unwrap();
            })
            .contains("not a regular file")
        );
        assert!(
            err("start", &|d, _| std::fs::write(
                d.join("bin/docker.run.code"),
                "1"
            )
            .unwrap())
            .contains("the room did not start")
        );
        assert!(
            err("list", &|d, _| std::fs::write(
                d.join("bin/nextest.nextest.code"),
                "2"
            )
            .unwrap())
            .contains("nextest list failed")
        );
        assert!(
            err("nojunit", &|d, _| std::fs::remove_file(
                d.join("bin/nextest.nextest.sh")
            )
            .unwrap())
            .contains("wrote no junit.xml")
        );
        assert!(
            err("junit-link", &|d, _| std::fs::write(
                d.join("bin/nextest.nextest.sh"),
                "if [ \"$2\" = run ]; then mkdir -p \"$HOME/../store/gate\" && ln -s /etc/hostname \"$HOME/../store/gate/junit.xml\"; fi\n"
            )
            .unwrap())
            .contains("wrote no junit.xml")
        );
    }

    /// Judge round 1 (mutants): read_meta's size bound is exact.
    #[test]
    fn read_meta_bounds() {
        let d = exec_dir("read-meta");
        let f = d.join("m.json");
        std::fs::write(&f, "{}").unwrap();
        assert_eq!(read_meta(&f), Ok("{}".to_string()));
        let big = std::fs::File::create(&f).unwrap();
        big.set_len(MAX_META_BYTES as u64).unwrap();
        assert_eq!(read_meta(&f).map(|t| t.len()), Ok(MAX_META_BYTES));
        big.set_len(MAX_META_BYTES as u64 + 1).unwrap();
        assert!(
            read_meta(&f)
                .unwrap_err()
                .contains("not a regular file under")
        );
        assert!(read_meta(&d).is_err());
        assert_eq!(MAX_META_BYTES, 32 << 20);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Judge round 1 (mutants): room-exec runs docker and returns the
    /// test's status; it refuses before running anything otherwise.
    #[test]
    fn room_exec_waits_for_docker_and_returns_its_status() {
        let d = exec_dir("room-exec");
        let docker = stand_in(&d, "docker");
        let env = |extra: &[(&str, &str)]| -> Vec<(String, String)> {
            let mut v = vec![(TARGET_ENV.to_string(), "/w/target".to_string())];
            v.extend(extra.iter().map(|(k, x)| (k.to_string(), x.to_string())));
            v
        };
        let args: Vec<String> = ["room-1", "/w/target/debug/deps/v-1", "--exact", "t"]
            .map(String::from)
            .to_vec();
        assert_eq!(
            room_exec_with(&docker, &args, "/w/src/crates/v", &env(&[("A", "1")])),
            Ok(0)
        );
        let rec = std::fs::read_to_string(d.join("docker.calls")).unwrap();
        assert!(
            rec.starts_with("exec\n--user\n10001:10001\n--workdir\n/w/src/crates/v\n"),
            "{rec}"
        );
        assert!(
            rec.contains("-e\nA=1\n") && !rec.contains(TARGET_ENV),
            "{rec}"
        );
        std::fs::write(d.join("docker.exec.code"), "3").unwrap();
        assert_eq!(room_exec_with(&docker, &args, "/w", &env(&[])), Ok(3));
        std::fs::write(d.join("docker.exec.sh"), "kill -9 $$\n").unwrap();
        assert_eq!(room_exec_with(&docker, &args, "/w", &env(&[])), Ok(128 + 9));
        // Refused before docker runs.
        std::fs::remove_file(d.join("docker.calls")).unwrap();
        assert!(
            room_exec_with(&docker, &args, "/w", &[])
                .unwrap_err()
                .contains("unset")
        );
        assert!(room_exec_with(&docker, &args, "/w", &env(&[("LD_PRELOAD", "x")])).is_err());
        assert!(room_exec_with(&docker, &args[..1], "/w", &env(&[])).is_err());
        assert!(
            room_exec_with(&docker, &[], "/w", &env(&[]))
                .unwrap_err()
                .contains("usage")
        );
        assert!(!d.join("docker.calls").exists());
        assert!(
            room_exec_with(&d.join("none"), &args, "/w", &env(&[]))
                .unwrap_err()
                .contains("cannot run docker")
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Judge round 1 (mutants): small helpers and bounds.
    #[test]
    fn sealed_helpers_and_bounds() {
        assert!(matches!(
            native_triple(),
            Ok("x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu")
        ));
        let t = stop_token().unwrap();
        assert!(
            t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()),
            "{t}"
        );
        assert_ne!(t, stop_token().unwrap());
        assert_eq!(super::s(Path::new("/a/b")), Ok("/a/b"));
        let d = exec_dir("mkdir");
        assert_eq!(mkdir(&d.join("x/y")), Ok(()));
        assert!(d.join("x/y").is_dir());
        std::fs::write(d.join("f"), "").unwrap();
        assert!(mkdir(&d.join("f/g")).is_err());
        // A file on the way is an error, not "absent".
        assert!(check_lib_dirs(&d, &["f/x".to_string()]).is_err());
        let _ = std::fs::remove_dir_all(&d);
        assert!(!valid_host_path("/"));
        assert!(valid_host_path("/a"));
        // parse's size bound is exact.
        let at = " ".repeat(MAX_META_BYTES);
        assert!(parse(&at, "m").unwrap_err().contains("not JSON"));
        assert!(
            parse(&format!("{at} "), "m")
                .unwrap_err()
                .contains("too large")
        );
        // Plain base output names may hold `-` and `_`.
        let mut v = binaries();
        v["rust-build-meta"]["base-output-directories"] = json!(["my-profile", "x_y"]);
        assert_eq!(chk(&v), Ok(2));
        // A loader variable inside an array of build-script info.
        let mut v = binaries();
        v["rust-build-meta"]["build-script-info"] = json!([{"envs": {"LD_PRELOAD": "x"}}]);
        assert!(chk(&v).unwrap_err().contains("loader variable"));
        // Only a target runner variable is host-only, not every CARGO_TARGET_*.
        let argv = exec_argv(
            "room-1",
            "/w",
            &[
                ("CARGO_TARGET_DIR".to_string(), "/w/t".to_string()),
                ("X_RUNNER".to_string(), "y".to_string()),
                ("CARGO_TARGET_X_RUNNER".to_string(), "z".to_string()),
            ],
            &["p".to_string()],
        )
        .unwrap();
        assert!(
            argv.contains(&"CARGO_TARGET_DIR=/w/t".to_string()),
            "{argv:?}"
        );
        assert!(argv.contains(&"X_RUNNER=y".to_string()), "{argv:?}");
        assert!(
            !argv.iter().any(|a| a.starts_with("CARGO_TARGET_X_RUNNER")),
            "{argv:?}"
        );
    }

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

    /// R7 (review-final F4): the review's forged metadata put PR
    /// directories into the host-side runner's LD_LIBRARY_PATH. Each field
    /// that feeds it is checked, and the reader hands nextest a rebuilt copy.
    #[test]
    fn runner_environment_fields_are_checked_and_rebuilt() {
        let mut v = binaries();
        let m = &mut v["rust-build-meta"];
        m["build-directory"] = json!(TGT);
        m["linked-paths"] = json!(["debug/build/v-1/out"]);
        m["build-script-out-dirs"] = json!({"v 0.1.0": "debug/build/v-1/out"});
        m["build-script-info"] = json!({"v 0.1.0": {"envs": {"V_GEN": "1"}}});
        m["non-test-binaries"] =
            json!({"v 0.1.0": [{"name": "v", "kind": "bin", "path": "/w/target/debug/v"}]});
        m["platforms"]["host"]["libdir"] =
            json!({"status": "available", "path": "/home/toolbox/.rustup/toolchains/x/lib"});
        assert_eq!(chk(&v), Ok(2), "honest metadata passes");
        let (text, dirs) = sanitize_binaries_metadata(&v.to_string(), TGT, T).unwrap();
        let c: Value = serde_json::from_str(&text).unwrap();
        let cm = &c["rust-build-meta"];
        assert_eq!(cm["platforms"]["host"]["libdir"]["path"], json!(TGT));
        assert_eq!(cm["platforms"]["host"]["platform"]["triple"], json!(T));
        assert_eq!(cm["build-directory"], json!(TGT));
        assert_eq!(cm["build-script-info"], json!({}));
        assert_eq!(cm["linked-paths"], json!(["debug/build/v-1/out"]));
        assert_eq!(c["rust-binaries"], v["rust-binaries"]);
        assert_eq!(dirs, ["", "debug", "debug/deps", "debug/build/v-1/out"]);
        assert_eq!(chk(&c), Ok(2), "the rebuilt copy passes its own check");
        // The review's PoC (forged-binaries.json), field by field.
        let refused = |f: &dyn Fn(&mut Value), want: &str| {
            let mut v = binaries();
            f(&mut v["rust-build-meta"]);
            let e = chk(&v).unwrap_err();
            assert!(
                e.starts_with("sealed-room: ") && e.contains(want),
                "{want}: {e}"
            );
            assert!(sanitize_binaries_metadata(&v.to_string(), TGT, T).is_err());
        };
        refused(
            &|m| m["build-directory"] = json!("/w/src/evil3"),
            "build-directory",
        );
        refused(
            &|m| m["linked-paths"] = json!(["/w/src/evil2"]),
            "linked path",
        );
        refused(
            &|m| m["linked-paths"] = json!(["../src/evil2"]),
            "linked path",
        );
        refused(&|m| m["linked-paths"] = json!("x"), "not a list");
        refused(
            &|m| m["base-output-directories"] = json!(["../../src"]),
            "plain name",
        );
        refused(
            &|m| m["base-output-directories"] = json!(["debug/x"]),
            "plain name",
        );
        refused(&|m| m["base-output-directories"] = json!([1]), "non-string");
        refused(
            &|m| m["build-script-out-dirs"] = json!({"v": "/w/src/x"}),
            "out dir",
        );
        refused(
            &|m| m["build-script-info"] = json!({"v": {"envs": {"LD_PRELOAD": "/w/src/x.so"}}}),
            "loader variable",
        );
        refused(
            &|m| m["build-script-info"] = json!({"v": {"envs": {"DYLD_INSERT_LIBRARIES": "x"}}}),
            "loader variable",
        );
        // A forged libdir is not refused (honest ones name the build
        // container's toolchain) but never reaches nextest.
        let mut v = binaries();
        v["rust-build-meta"]["platforms"]["host"]["libdir"] =
            json!({"status": "available", "path": "/w/src/evil"});
        let (text, _) = sanitize_binaries_metadata(&v.to_string(), TGT, T).unwrap();
        assert!(!text.contains("/w/src"), "{text}");
        // A non-test binary outside the target.
        let mut v = binaries();
        v["rust-build-meta"]["non-test-binaries"] =
            json!({"v": [{"name": "v", "kind": "bin", "path": "/w/src/run"}]});
        assert!(
            sanitize_binaries_metadata(&v.to_string(), TGT, T)
                .unwrap_err()
                .contains("non-test binary")
        );
    }

    #[test]
    fn library_directories_must_resolve_inside_the_target() {
        let t = flynn_testkit::tempdir("sealed-libdirs");
        let target = t.as_path().join("target");
        let outside = t.as_path().join("src/evil");
        std::fs::create_dir_all(target.join("debug/deps")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let dirs = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            check_lib_dirs(&target, &dirs(&["", "debug", "debug/deps", "absent"])),
            Ok(())
        );
        std::os::unix::fs::symlink(&outside, target.join("debug/build")).unwrap();
        let e = check_lib_dirs(&target, &dirs(&["debug/build"])).unwrap_err();
        assert!(e.contains("outside the target"), "{e}");
        let e = check_lib_dirs(&target, &dirs(&["debug/build/../.."])).unwrap_err();
        assert!(e.contains("outside the target"), "{e}");
    }

    #[test]
    fn the_runner_refuses_loader_variables_and_outside_library_paths() {
        let env = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        assert_eq!(check_runner_env(&env(&[("PATH", "/usr/bin")]), TGT), Ok(()));
        assert_eq!(
            check_runner_env(
                &env(&[("LD_LIBRARY_PATH", "/w/target:/w/target/debug/deps:")]),
                TGT
            ),
            Ok(())
        );
        for (k, v) in [
            ("LD_LIBRARY_PATH", "/w/src/evil2:/w/target/debug"),
            ("LD_LIBRARY_PATH", "/w/targetx"),
            ("LD_PRELOAD", "/w/target/x.so"),
            ("LD_AUDIT", "x"),
            ("DYLD_INSERT_LIBRARIES", "x"),
        ] {
            let e = check_runner_env(&env(&[(k, v)]), TGT).unwrap_err();
            assert!(e.starts_with("sealed-room: "), "{k}: {e}");
        }
        // The reader's target variable never enters the room or --pass-env.
        let v = exec_argv(
            "room-1",
            "/w/src/crates/v",
            &env(&[(TARGET_ENV, TGT)]),
            &["/w/target/debug/deps/v-1".into()],
        )
        .unwrap();
        assert!(!v.iter().any(|x| x.starts_with(TARGET_ENV)), "{v:?}");
        assert!(parse_pass_env(TARGET_ENV).is_err());
    }

    #[test]
    fn cargo_metadata_must_be_the_sealed_workspace() {
        let ok = json!({"workspace_root": SRC, "packages": [
            {"name": "v", "manifest_path": "/w/src/crates/v/Cargo.toml"}
        ]});
        let gate = |v: &Value| check_cargo_metadata(&v.to_string(), SRC, Workspace::Gate);
        assert_eq!(gate(&ok), Ok(1));
        let mut v = ok.clone();
        v["workspace_root"] = json!("/w");
        assert_eq!(
            gate(&v).unwrap_err(),
            "sealed-room: cargo metadata workspace_root \"/w\" is not the sealed source \"/w/src\""
        );
        let mut v = ok.clone();
        v["packages"][0]["manifest_path"] = json!("/w/src/../evil/Cargo.toml");
        assert_eq!(
            gate(&v).unwrap_err(),
            "sealed-room: package manifest \"/w/src/../evil/Cargo.toml\" is outside the sealed source"
        );
        let mut v = ok;
        v.as_object_mut().unwrap().remove("packages");
        assert!(gate(&v).unwrap_err().contains("no packages"));
    }

    /// D-147: one run per workspace, and each run's metadata is its own
    /// workspace's and nothing else.
    #[test]
    fn cargo_metadata_is_matched_per_workspace() {
        let root = format!("{SRC}/{PRODUCT_ROOT}");
        assert_eq!(Workspace::Gate.root(SRC), "/w/src");
        assert_eq!(Workspace::Product.root(SRC), "/w/src/flynnos");
        assert_eq!(Workspace::Product.root(SRC), root);
        let member = format!("{root}/crates/p/Cargo.toml");
        let ok = json!({"workspace_root": root, "packages": [
            {"name": "p", "manifest_path": member}
        ]});
        let gate = |v: &Value| check_cargo_metadata(&v.to_string(), SRC, Workspace::Gate);
        let product = |v: &Value| check_cargo_metadata(&v.to_string(), SRC, Workspace::Product);
        assert_eq!(product(&ok), Ok(1));
        // The product run refuses the gate's workspace, and the gate run the product's.
        let gate_meta = json!({"workspace_root": SRC, "packages": [
            {"name": "v", "manifest_path": "/w/src/crates/v/Cargo.toml"}
        ]});
        assert_eq!(
            product(&gate_meta).unwrap_err(),
            format!(
                "sealed-room: cargo metadata workspace_root \"/w/src\" is not the product workspace {root:?}"
            )
        );
        assert_eq!(
            gate(&ok).unwrap_err(),
            format!(
                "sealed-room: cargo metadata workspace_root {root:?} is not the sealed source \"/w/src\""
            )
        );
        // A product package outside the product root: a gate crate, a
        // look-alike directory, the root manifest itself.
        for m in [
            "/w/src/crates/v/Cargo.toml".to_string(),
            format!("{root}-evil/crates/p/Cargo.toml"),
            format!("{root}/../crates/v/Cargo.toml"),
            root.clone(),
        ] {
            let mut v = ok.clone();
            v["packages"][0]["manifest_path"] = json!(m);
            assert_eq!(
                product(&v).unwrap_err(),
                format!("sealed-room: package manifest {m:?} is outside the product workspace"),
            );
        }
        // A gate run whose workspace reaches into the product root.
        let mut v = gate_meta.clone();
        v["packages"][0]["manifest_path"] = json!(member);
        assert_eq!(
            gate(&v).unwrap_err(),
            format!(
                "sealed-room: package manifest {member:?} is in the product workspace; the gate run tests the gate workspace only"
            )
        );
        // Look-alikes of the product root are gate paths like any other.
        for m in [
            format!("{root}-evil/Cargo.toml"),
            format!("{SRC}/crates/{PRODUCT_ROOT}/Cargo.toml"),
        ] {
            let mut v = gate_meta.clone();
            v["packages"][0]["manifest_path"] = json!(m);
            assert_eq!(gate(&v), Ok(1), "{m}");
        }
    }

    /// D-147: the product run end to end with stand-ins: its metadata must be
    /// the product workspace's, and its first note says which run it is.
    #[test]
    fn sealed_run_of_the_product_workspace() {
        let d = exec_dir("run-product");
        let mut o = sealed_setup(&d);
        o.workspace = Workspace::Product;
        // The gate's metadata is refused for a product run, before the room starts.
        let e = sealed_run(&o).unwrap_err();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("is not the product workspace"), "{e:?}");
        assert!(calls(&d, "docker").is_empty());
        let root = Workspace::Product.root(&o.src);
        let cm = json!({"workspace_root": root, "packages": [
            {"manifest_path": format!("{root}/crates/p/Cargo.toml")}
        ]});
        std::fs::write(d.join("meta/cargo-metadata.json"), cm.to_string()).unwrap();
        // D-156: no baseline, no run.
        assert_eq!(
            sealed_run(&o).unwrap_err(),
            [
                "sealed-room: the product run needs --baseline (D-156: its test programs are inspected before any runs)"
            ]
        );
        assert!(calls(&d, "docker").is_empty());
        // The baseline and both programs are this test program: accepted,
        // inspect.json written, then the run as before.
        let exe = std::env::current_exe().unwrap();
        for b in ["v-1", "w-1"] {
            std::fs::copy(&exe, d.join("target/debug/deps").join(b)).unwrap();
        }
        o.baseline = Some(exe.clone());
        let notes = sealed_run(&o).unwrap();
        assert_eq!(
            notes[0],
            "sealed-run (product workspace): 2 test binaries, 1 packages; reader on the host, tests in room room-1"
        );
        assert!(
            notes[1].starts_with("product-binary: inspected 2 test program(s) in ")
                && notes[1].ends_with(" ms (D-156)"),
            "{notes:?}"
        );
        assert_eq!(notes[2], "sealed-run: nextest run exit Some(0)");
        let r: crate::progcheck::Report =
            serde_json::from_str(&std::fs::read_to_string(o.out.join("inspect.json")).unwrap())
                .unwrap();
        assert_eq!(
            r.programs
                .iter()
                .map(|p| (p.binary_id.as_str(), p.refusals.len()))
                .collect::<Vec<_>>(),
            [("v", 0), ("w", 0)]
        );
        // The product reader keeps passing tests' output (D-157).
        let cfg = std::fs::read_to_string(o.work.join("gate.toml")).unwrap();
        assert!(cfg.contains("store-success-output = true"), "{cfg}");
        let started = calls(&d, "docker").len();
        // A refused program: nothing starts, the report says why.
        std::fs::write(d.join("target/debug/deps/w-1"), b"not a program").unwrap();
        let e = sealed_run(&o).unwrap_err();
        assert!(
            e[0].starts_with("product-binary: inspected 2 test program(s)"),
            "{e:?}"
        );
        assert_eq!(
            e[1..],
            [
                "product-binary: w: cannot be read as a test program: not an ELF file",
                "sealed-room: product test programs refused (D-156); none of them runs"
            ]
        );
        assert_eq!(calls(&d, "docker").len(), started, "the room was started");
        // A baseline for the gate run is refused; without one it inspects nothing.
        o.workspace = Workspace::Gate;
        assert_eq!(
            inspect_product(&o, "{}").unwrap_err(),
            ["sealed-room: --baseline is for the product run only"]
        );
        o.baseline = None;
        assert!(inspect_product(&o, "{}").unwrap().is_none());
        // And that metadata is refused for a gate run.
        o.workspace = Workspace::Gate;
        let e = sealed_run(&o).unwrap_err();
        assert!(e[0].contains("is not the sealed source"), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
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
        // D-157: only the product reader keeps passing tests' output.
        let p: toml::Table = reader_config("/w/r", true).parse().unwrap();
        let j = &p["profile"]["gate"]["junit"];
        assert_eq!(j["store-success-output"].as_bool(), Some(true));
        assert_eq!(j["store-failure-output"].as_bool(), Some(true));
        let c = reader_config("/w/reader/store", false);
        assert!(!c.contains("store-success-output"));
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
                .any(|w| w[0] == "--test-threads" && w[1] == "8")
        );
        assert!(!l.iter().any(|a| a == "--test-threads"));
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
