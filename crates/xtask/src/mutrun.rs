//! The sealed mutants path (D-053, second half; design in
//! docs/sealed-test-room.md, "The mutants path"). The code under test must
//! not be able to write its own mutation verdict either.
//!
//! Before: cargo-mutants ran inside the `mutants` container, as the same uid
//! as every build script and test it started, and wrote `outcomes.json`
//! there. A test could rewrite that file (zoo `forged-mutants-outcomes`),
//! stop cargo-mutants' parent until it had, or leave a marker file that made
//! every later mutant's tests fail (zoo `mutants-marker-file`).
//!
//! Now:
//! - **the reader**: main's pinned cargo-mutants (copied out of the pinned
//!   image) runs **on the host**, from `xtask mutants-run`, with a cleared
//!   environment. It plans, applies each mutation to its scratch copy,
//!   times every phase and writes `mutants.json` / `outcomes.json` into a
//!   host directory no container mounts;
//! - **the shim**: cargo-mutants' `$CARGO` is `xtask mutants-cargo` (a
//!   symlink named `cargo`). Every cargo call runs in a **fresh** `docker run
//!   --rm` of the pinned image: no network, all capabilities dropped, the
//!   scratch copy read-only, the cargo caches read-only. Build and test
//!   calls see **only** their scratch copy, never the pristine PR tree, and
//!   the copies hold no `.git` (`--copy-vcs=false`): a test has no pristine
//!   copy to compare its source with, so it cannot tell a mutant from the
//!   baseline that way (review-final F3). Only
//!   the build phase (`cargo test --no-run`) may write the scratch copy's
//!   target directory. The test phase (`cargo test`) sees the target
//!   read-only, with fresh empty cargo lock files and a fresh tmpfs at
//!   `target/tmp`; nothing a test writes outlives its container. The
//!   verdict is the container's exit status, observed by cargo-mutants on
//!   the host; timeouts are cargo-mutants' own clock on the host.
//!
//! The shim records any refusal or docker failure in a host-only state
//! file; `mutants-run` then writes no evidence for that run, so tests-check
//! fails closed (`mutants-missing`).

use crate::sealed::{valid_env_name, valid_host_path, valid_image, valid_room_name};
use crate::util::truncate;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Rule id for every refusal here.
pub const RULE: &str = "sealed-mutants";
/// Docker label on every container the shim starts (value: the run's name).
pub const LABEL: &str = "grid.mutants";
/// The toolbox image's user (as in the other sandbox phases).
pub const USER: &str = "10001:10001";
/// The toolbox image's cargo home: the caches are mounted below it.
pub const CARGO_HOME: &str = "/home/toolbox/.cargo";
/// Environment that configures the shim (set by `mutants-run` on
/// cargo-mutants, inherited by every `$CARGO` call).
pub const ENV_PREFIX: &str = "GRID_MUT_";
/// What cargo-mutants itself sets for each cargo call; passed into the
/// container. Everything else from the host stays out.
const FROM_CARGO_MUTANTS: [&str; 3] = [
    "INSTA_UPDATE",
    "INSTA_FORCE_PASS",
    "CARGO_ENCODED_RUSTFLAGS",
];
/// Most fresh lock files the shim mounts into one test-phase container.
const MAX_LOCKS: usize = 32;
/// Most entries `no_symlinks` walks before giving up (fail closed).
const MAX_WALK: usize = 400_000;

/// The shim's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conf {
    pub image: String,
    /// The target commit's tree (read-only everywhere).
    pub src: String,
    /// cargo-mutants' TMPDIR: every scratch copy is a direct child.
    pub scratch: String,
    /// Host-only: the shim's error file and fresh lock files.
    pub state: String,
    /// Cargo caches filled by the fetch phase (mounted read-only).
    pub registry: String,
    pub git: String,
    /// Container name prefix and label value.
    pub name: String,
    /// Main's toolchain (RUSTUP_TOOLCHAIN): the PR's rust-toolchain file
    /// cannot pick the cargo whose output the host parses.
    pub toolchain: String,
    pub memory: String,
    pub cpus: usize,
    /// Names of host variables handed to every container (e.g. the D-056 seed).
    pub pass: Vec<String>,
}

fn valid_memory(s: &str) -> bool {
    s.len() >= 2
        && s.len() <= 8
        && s[..s.len() - 1].bytes().all(|b| b.is_ascii_digit())
        && matches!(s.as_bytes()[s.len() - 1], b'm' | b'g')
}

fn valid_toolchain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !s.starts_with('.')
}

impl Conf {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_image(&self.image) {
            return Err(format!(
                "{RULE}: image must be pinned by digest: {:?}",
                truncate(&self.image, 120)
            ));
        }
        for p in [
            &self.src,
            &self.scratch,
            &self.state,
            &self.registry,
            &self.git,
        ] {
            if !valid_host_path(p) {
                return Err(format!("{RULE}: bad path {:?}", truncate(p, 160)));
            }
        }
        for (a, b) in [
            (&self.src, &self.scratch),
            (&self.src, &self.state),
            (&self.scratch, &self.state),
        ] {
            if a == b || crate::sealed::inside(a, b) || crate::sealed::inside(b, a) {
                return Err(format!(
                    "{RULE}: source, scratch and state must be separate directories"
                ));
            }
        }
        if !valid_room_name(&self.name) || self.name.len() > 40 {
            return Err(format!("{RULE}: bad name {:?}", truncate(&self.name, 60)));
        }
        if !valid_toolchain(&self.toolchain) {
            return Err(format!(
                "{RULE}: bad toolchain {:?}",
                truncate(&self.toolchain, 60)
            ));
        }
        if !valid_memory(&self.memory) || self.cpus == 0 || self.cpus > 1024 {
            return Err(format!("{RULE}: bad memory or cpu limit"));
        }
        for n in &self.pass {
            if !valid_env_name(n)
                || n.starts_with(ENV_PREFIX)
                || FROM_CARGO_MUTANTS.contains(&n.as_str())
            {
                return Err(format!("{RULE}: bad pass-env name {:?}", truncate(n, 60)));
            }
        }
        Ok(())
    }

    /// The environment that carries this configuration to the shim.
    pub fn to_env(&self) -> Vec<(String, String)> {
        let v = |k: &str, x: &str| (format!("{ENV_PREFIX}{k}"), x.to_string());
        vec![
            v("IMAGE", &self.image),
            v("SRC", &self.src),
            v("SCRATCH", &self.scratch),
            v("STATE", &self.state),
            v("REGISTRY", &self.registry),
            v("GIT", &self.git),
            v("NAME", &self.name),
            v("TOOLCHAIN", &self.toolchain),
            v("MEMORY", &self.memory),
            v("CPUS", &self.cpus.to_string()),
            v("PASS", &self.pass.join(",")),
        ]
    }

    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Conf, String> {
        let g = |k: &str| {
            get(&format!("{ENV_PREFIX}{k}")).ok_or(format!("{RULE}: {ENV_PREFIX}{k} is not set"))
        };
        let c = Conf {
            image: g("IMAGE")?,
            src: g("SRC")?,
            scratch: g("SCRATCH")?,
            state: g("STATE")?,
            registry: g("REGISTRY")?,
            git: g("GIT")?,
            name: g("NAME")?,
            toolchain: g("TOOLCHAIN")?,
            memory: g("MEMORY")?,
            cpus: g("CPUS")?
                .parse()
                .map_err(|_| format!("{RULE}: {ENV_PREFIX}CPUS is not a number"))?,
            pass: g("PASS")?
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
        };
        c.validate()?;
        Ok(c)
    }
}

/// What one cargo call may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// `cargo metadata` / `cargo locate-project`: nothing is built or run.
    Read,
    /// `cargo test --no-run` (and `check`/`build`): the scratch copy's target
    /// is writable; no test runs.
    Build,
    /// `cargo test`: tests run; nothing they write outlives the container.
    Test,
}

/// The mode of a cargo call, from the arguments cargo-mutants gives. The
/// subcommand must come first; anything else is refused.
pub fn classify(args: &[String]) -> Result<Mode, String> {
    let Some(sub) = args.first() else {
        return Err(format!("{RULE}: cargo called without a subcommand"));
    };
    match sub.as_str() {
        "metadata" | "locate-project" => Ok(Mode::Read),
        "check" | "build" => Ok(Mode::Build),
        "test" if args.iter().any(|a| a == "--no-run") => Ok(Mode::Build),
        "test" => Ok(Mode::Test),
        other => Err(format!(
            "{RULE}: cargo {:?} is not a call cargo-mutants makes; refused",
            truncate(other, 40)
        )),
    }
}

/// Name of the host-only state file holding a run's canonical package set.
pub const PACKAGES_FILE: &str = "packages";

/// Split a Build or Test call into (everything else, its package selection).
/// cargo-mutants selects packages only as `--package=NAME@VERSION` or
/// `--workspace`; any other selecting form is refused.
pub fn package_selection(args: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
    let (mut rest, mut sel) = (vec![], vec![]);
    for a in args {
        if a == "--workspace" || a.strip_prefix("--package=").is_some_and(|p| !p.is_empty()) {
            sel.push(a.clone());
        } else if matches!(a.as_str(), "-p" | "--package" | "--all" | "--exclude")
            || a.starts_with("-p")
            || a.starts_with("--exclude=")
            || a.starts_with("--package")
        {
            return Err(format!(
                "{RULE}: package selection {:?} is not one cargo-mutants makes; refused",
                truncate(a, 60)
            ));
        } else {
            rest.push(a.clone());
        }
    }
    sel.sort();
    sel.dedup();
    Ok((rest, sel))
}

/// R7 (sealed2): one fixed package set for every Build and Test call of a
/// run. cargo-mutants names every package of the run for the baseline but
/// only the mutated one for a mutant, so a test that reads cargo's arguments
/// (its parent's command line) could tell a mutant from the baseline. The
/// first such call of a run (the baseline, which cargo-mutants runs before
/// any mutant) fixes the set (`recorded` is None); every later call must
/// select a subset of it and gets exactly that set. Returns the call's new
/// arguments and the set.
pub fn canonical_args(
    args: &[String],
    recorded: Option<&[String]>,
) -> Result<(Vec<String>, Vec<String>), String> {
    let (rest, sel) = package_selection(args)?;
    let set = match recorded {
        None => sel,
        Some(r) => {
            if let Some(x) = sel.iter().find(|x| !r.contains(x)) {
                return Err(format!(
                    "{RULE}: {:?} is outside the run's package set; refused",
                    truncate(x, 80)
                ));
            }
            r.to_vec()
        }
    };
    let mut out = rest;
    out.extend(set.iter().cloned());
    Ok((out, set))
}

/// The run's canonical package set: recorded by the first Build or Test
/// call (atomically), read by every later one.
fn run_packages(state: &str, args: &[String]) -> Result<Vec<String>, String> {
    use std::io::Write;
    let p = Path::new(state).join(PACKAGES_FILE);
    let recorded = match std::fs::read_to_string(&p) {
        Ok(t) => Some(t.lines().map(str::to_string).collect::<Vec<_>>()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{RULE}: {}: {e}", p.display())),
    };
    let (out, set) = canonical_args(args, recorded.as_deref())?;
    if recorded.is_none() {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(|e| format!("{RULE}: {}: {e}", p.display()))?;
        f.write_all(set.join("\n").as_bytes())
            .map_err(|e| format!("{RULE}: {}: {e}", p.display()))?;
    }
    Ok(out)
}

/// The scratch copy `cwd` lies in: `<scratch>/cargo-mutants-*.tmp` (as
/// cargo-mutants names its build directories), or None.
pub fn build_dir_of(cwd: &str, scratch: &str) -> Option<String> {
    let rest = cwd.strip_prefix(scratch)?.strip_prefix('/')?;
    let first = rest.split('/').next()?;
    (first.starts_with("cargo-mutants-") && first.ends_with(".tmp") && valid_host_path(cwd))
        .then(|| format!("{scratch}/{first}"))
}

/// One container per scratch copy at a time: its name is fixed by the
/// directory, so a call first removes whatever an earlier (timed-out) call
/// in the same directory left running.
pub fn container_name(prefix: &str, dir: &str) -> String {
    let h = Sha256::digest(dir.as_bytes());
    let hex: String = h.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{prefix}-{hex}")
}

/// Cargo's lock files (`.cargo-lock`, `.cargo-build-lock`, ...): a name the
/// shim replaces with a fresh empty file in the test phase.
pub fn is_cargo_lock_name(n: &str) -> bool {
    n.len() <= 64
        && n.starts_with(".cargo-")
        && n.ends_with("lock")
        && n[1..].bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}

/// Everything one container needs.
pub struct Call<'a> {
    pub conf: &'a Conf,
    pub mode: Mode,
    pub cwd: &'a str,
    /// The scratch copy (Build and Test; may be set for Read).
    pub build_dir: Option<&'a str>,
    /// (fresh host file, lock path inside the target), Test only.
    pub locks: &'a [(String, String)],
    /// The target has a `tmp` directory (CARGO_TARGET_TMPDIR): Test mounts a
    /// fresh tmpfs over it.
    pub target_tmp: bool,
    /// The shim's own environment (cargo-mutants' variables and pass-env values).
    pub env: &'a [(String, String)],
    pub args: &'a [String],
}

/// The container's environment: cargo-mutants' own variables, the
/// pass-through names, and fixed values. Wrappers are cleared and main's
/// toolchain is pinned, so the PR's config cannot choose the program whose
/// output the host parses (metadata) or that builds the tests.
pub fn container_env(c: &Call) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = c
        .env
        .iter()
        .filter(|(k, _)| {
            FROM_CARGO_MUTANTS.contains(&k.as_str()) || c.conf.pass.iter().any(|p| p == k)
        })
        .cloned()
        .collect();
    let fixed = [
        ("CARGO_NET_OFFLINE", "true"),
        ("CARGO_TERM_COLOR", "never"),
        ("CARGO_INCREMENTAL", "0"),
        ("TMPDIR", "/tmp"),
        ("RUSTUP_TOOLCHAIN", c.conf.toolchain.as_str()),
        ("RUSTC_WRAPPER", ""),
        ("RUSTC_WORKSPACE_WRAPPER", ""),
        ("CARGO_BUILD_RUSTC_WRAPPER", ""),
        ("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", ""),
        ("CARGO_BUILD_RUSTC", "rustc"),
    ];
    out.extend(fixed.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    if let (Some(d), Mode::Build | Mode::Test) = (c.build_dir, c.mode) {
        // Env outranks the PR's config: the target cannot move off the mount.
        for k in ["CARGO_TARGET_DIR", "CARGO_BUILD_BUILD_DIR"] {
            out.push((k.to_string(), format!("{d}/target")));
        }
    }
    out.sort();
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

/// `docker` arguments for one cargo call.
pub fn docker_argv(c: &Call) -> Result<Vec<String>, String> {
    let k = c.conf;
    k.validate()?;
    if !valid_host_path(c.cwd) {
        return Err(format!(
            "{RULE}: bad working directory {:?}",
            truncate(c.cwd, 160)
        ));
    }
    let in_src = c.cwd == k.src || crate::sealed::inside(c.cwd, &k.src);
    let bd = c.build_dir;
    match (c.mode, bd) {
        (Mode::Build | Mode::Test, Some(d)) if d == c.cwd => {}
        (Mode::Build | Mode::Test, _) => {
            return Err(format!(
                "{RULE}: build and test calls must run in a scratch copy under {}",
                truncate(&k.scratch, 120)
            ));
        }
        (Mode::Read, Some(d)) if c.cwd == d || crate::sealed::inside(c.cwd, d) => {}
        (Mode::Read, None) if in_src => {}
        (Mode::Read, _) => {
            return Err(format!(
                "{RULE}: cargo call outside the source and the scratch copies"
            ));
        }
    }
    if let Some(d) = bd
        && build_dir_of(d, &k.scratch).as_deref() != Some(d)
    {
        return Err(format!(
            "{RULE}: {:?} is not a scratch copy",
            truncate(d, 160)
        ));
    }
    if c.mode != Mode::Test && (!c.locks.is_empty() || c.target_tmp) {
        return Err(format!(
            "{RULE}: lock and tmp mounts are for the test phase only"
        ));
    }
    let name = container_name(&k.name, bd.unwrap_or(&k.src));
    let cpus = k.cpus.to_string();
    let mut v: Vec<String> = [
        "run",
        "--rm",
        "--name",
        &name,
        "--label",
        &format!("{LABEL}={}", k.name),
        "--network",
        "none",
        "--init",
        "--user",
        USER,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "4096",
        "--ulimit",
        "nofile=8192:8192",
        "--memory",
        &k.memory,
        "--memory-swap",
        &k.memory,
        "--cpus",
        &cpus,
        // Fresh per container. `exec`: tests run helper scripts they write
        // there (docker's tmpfs default is noexec).
        "--tmpfs",
        "/tmp:rw,exec,nosuid,nodev,size=2g",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut mount = |src: &str, dst: &str, ro: bool| {
        v.push("--mount".into());
        v.push(format!(
            "type=bind,src={src},dst={dst}{}",
            if ro { ",readonly" } else { "" }
        ));
    };
    // Review-final F3: the pristine tree only for reads in it (cargo
    // metadata before any copy exists); a build or test call in a scratch
    // copy never sees it.
    if bd.is_none() {
        mount(&k.src, &k.src, true);
    }
    if let Some(d) = bd {
        mount(d, d, true);
        let t = format!("{d}/target");
        match c.mode {
            Mode::Build => mount(&t, &t, false),
            Mode::Test => {
                mount(&t, &t, true);
                for (host, dst) in c.locks {
                    if !valid_host_path(host)
                        || !crate::sealed::inside(host, &k.state)
                        || !crate::sealed::inside(dst, &t)
                        || !dst.rsplit('/').next().is_some_and(is_cargo_lock_name)
                    {
                        return Err(format!("{RULE}: bad lock mount {:?}", truncate(dst, 160)));
                    }
                    mount(host, dst, false);
                }
            }
            Mode::Read => {}
        }
    }
    mount(&k.registry, &format!("{CARGO_HOME}/registry"), true);
    mount(&k.git, &format!("{CARGO_HOME}/git"), true);
    if c.mode == Mode::Test
        && c.target_tmp
        && let Some(d) = bd
    {
        v.push("--tmpfs".into());
        v.push(format!("{d}/target/tmp:rw,exec,nosuid,nodev,size=1g"));
    }
    v.push("--workdir".into());
    v.push(c.cwd.to_string());
    for (key, val) in container_env(c) {
        v.push("-e".into());
        v.push(format!("{key}={val}"));
    }
    v.extend(["--entrypoint", "cargo", &k.image].map(String::from));
    v.extend(c.args.iter().cloned());
    Ok(v)
}

/// Cargo's lock files in `target` and its direct subdirectories (regular
/// files only; a symlinked directory is not followed).
pub fn lock_files(target: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = vec![];
    let mut dirs = vec![target.to_path_buf()];
    if let Ok(rd) = std::fs::read_dir(target) {
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                dirs.push(e.path());
            }
        }
    }
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name();
            if e.file_type().is_ok_and(|t| t.is_file())
                && name.to_str().is_some_and(is_cargo_lock_name)
            {
                out.push(e.path());
            }
        }
    }
    out.sort();
    if out.len() > MAX_LOCKS {
        return Err(format!(
            "{RULE}: {} cargo lock files in the target",
            out.len()
        ));
    }
    Ok(out)
}

/// The host reads the source tree (cargo-mutants parses and copies it):
/// refuse any symlink, so no host file is read through one.
pub fn no_symlinks(dir: &Path) -> Result<usize, String> {
    no_symlinks_within(dir, MAX_WALK)
}

fn no_symlinks_within(dir: &Path, max: usize) -> Result<usize, String> {
    let mut stack = vec![dir.to_path_buf()];
    let mut n = 0;
    while let Some(d) = stack.pop() {
        let rd = std::fs::read_dir(&d).map_err(|e| format!("{RULE}: {}: {e}", d.display()))?;
        for e in rd {
            let e = e.map_err(|e| format!("{RULE}: {}: {e}", d.display()))?;
            n += 1;
            if n > max {
                return Err(format!("{RULE}: the source tree has too many entries"));
            }
            let t = e
                .file_type()
                .map_err(|err| format!("{RULE}: {}: {err}", e.path().display()))?;
            if t.is_symlink() {
                return Err(format!(
                    "{RULE}: the source tree holds a symlink ({}); the host-side mutation run refuses it",
                    truncate(&e.path().display().to_string(), 160)
                ));
            } else if t.is_dir() {
                stack.push(e.path());
            } else if !t.is_file() {
                return Err(format!(
                    "{RULE}: the source tree holds a special file ({})",
                    truncate(&e.path().display().to_string(), 160)
                ));
            }
        }
    }
    Ok(n)
}

/// The planned runs (name, extra cargo-mutants arguments) from main's
/// `mutants-plan` output, each limited to the plan's shard.
pub fn plan_runs(plan: &Path) -> Result<Vec<(String, Vec<String>)>, String> {
    let rd = |f: &str| -> Result<String, String> {
        match std::fs::read_to_string(plan.join(f)) {
            Ok(t) => Ok(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(format!("{RULE}: plan {f}: {e}")),
        }
    };
    let shard = rd("shard")?.trim().to_string();
    if !valid_shard(&shard) {
        return Err(format!("{RULE}: bad shard {:?}", truncate(&shard, 40)));
    }
    let mut runs = vec![];
    let diff = plan.join("in.diff");
    if !rd("in.diff")?.is_empty() {
        let d = diff
            .to_str()
            .ok_or(format!("{RULE}: non-UTF-8 plan path"))?;
        runs.push((
            "diff".to_string(),
            vec![
                "--shard".into(),
                shard.clone(),
                "--in-diff".into(),
                d.into(),
            ],
        ));
    }
    let pkgs: Vec<String> = rd("packages.txt")?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if !pkgs.is_empty() {
        // D-104: the packages run mutates only what main's plan covers
        // (cover.diff); a planned package without a cover fails closed.
        let cover = plan.join("cover.diff");
        if rd("cover.diff")?.is_empty() {
            return Err(format!("{RULE}: plan has packages but an empty cover.diff"));
        }
        let c = cover
            .to_str()
            .ok_or(format!("{RULE}: non-UTF-8 plan path"))?;
        let mut a = vec![
            "--shard".to_string(),
            shard,
            "--in-diff".to_string(),
            c.to_string(),
        ];
        for p in pkgs {
            if !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                return Err(format!("{RULE}: bad package name {:?}", truncate(&p, 60)));
            }
            a.push("--package".into());
            a.push(p);
        }
        runs.push(("packages".to_string(), a));
    }
    Ok(runs)
}

/// The whole-workspace run of mutants-baseline.yml (run name `full`).
pub fn full_run(shard: &str) -> Result<Vec<(String, Vec<String>)>, String> {
    if !valid_shard(shard) {
        return Err(format!("{RULE}: bad shard {:?}", truncate(shard, 40)));
    }
    Ok(vec![(
        "full".to_string(),
        vec!["--shard".into(), shard.into(), "--workspace".into()],
    )])
}

/// The product run of mutants-product.yml (D-147 section 7, D-150; run name
/// `product`): the whole product workspace, sharded. cargo-mutants starts in
/// the repository root and is given the product manifest (design S4), so
/// the gate's workspace is never mutated here. It reports paths relative to
/// the product workspace; the verdict prefixes them (S3, `mutprod`).
pub fn product_run(shard: &str) -> Result<Vec<(String, Vec<String>)>, String> {
    if !valid_shard(shard) {
        return Err(format!("{RULE}: bad shard {:?}", truncate(shard, 40)));
    }
    Ok(vec![(
        crate::mutprod::RUN.to_string(),
        vec![
            "--shard".into(),
            shard.into(),
            "--manifest-path".into(),
            format!("{}/Cargo.toml", flynn::protected::PRODUCT_ROOT),
            "--workspace".into(),
        ],
    )])
}

/// cargo-mutants' `--jobs` when the caller gives none: half the CPUs, at
/// least one.
pub fn default_jobs(cpus: usize) -> usize {
    (cpus / 2).max(1)
}

/// `k/N` with k < N.
pub fn valid_shard(s: &str) -> bool {
    let Some((k, n)) = s.split_once('/') else {
        return false;
    };
    let ok = |x: &str| !x.is_empty() && x.len() <= 6 && x.bytes().all(|b| b.is_ascii_digit());
    ok(k)
        && ok(n)
        && matches!((k.parse::<u32>(), n.parse::<u32>()), (Ok(k), Ok(n)) if n > 0 && k < n)
}

/// cargo-mutants' arguments for one run: `--no-config` (the PR's
/// .cargo/mutants.toml is not obeyed), lints capped (a deny attribute
/// cannot make a surviving mutant "unviable"), endless builds hit the build
/// timeout, and no VCS directory in the scratch copies (review-final F3: a
/// `git diff --quiet` in a copy would tell each mutant it is one).
pub fn cargo_mutants_argv(extra: &[String], jobs: usize, output: &str) -> Vec<String> {
    let mut v: Vec<String> = [
        "mutants",
        "--no-config",
        "--no-shuffle",
        "--cap-lints=true",
        "--copy-vcs=false",
        "--build-timeout=600",
        "--jobs",
        &jobs.max(1).to_string(),
        "--output",
        output,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    v.extend(extra.iter().cloned());
    v
}

// ---- I/O: the shim (`xtask mutants-cargo`, as `cargo`) and the reader (`xtask mutants-run`).

fn note_error(state: &str, msg: &str) {
    use std::io::Write;
    eprintln!("{msg}");
    let p = Path::new(state).join("errors");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
    {
        let _ = writeln!(f, "{}", truncate(msg, 400));
    }
}

fn docker_rm(name: &str) {
    let _ = Command::new("docker")
        .args(["rm", "--force", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn chmod(p: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{RULE}: {}: {e}", p.display()))
}

/// `cargo ARGS...` as cargo-mutants calls it: one fresh container. Returns
/// the exit code (the container's, or 125 when the shim refused).
pub fn mutants_cargo(args: &[String]) -> u8 {
    let conf = match Conf::from_env(|k| std::env::var(k).ok()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 125;
        }
    };
    match shim(&conf, args) {
        Ok(code) => code,
        Err(e) => {
            note_error(&conf.state, &e);
            125
        }
    }
}

fn shim(conf: &Conf, args: &[String]) -> Result<u8, String> {
    let mode = classify(args)?;
    let canon;
    let args = if matches!(mode, Mode::Build | Mode::Test) {
        canon = run_packages(&conf.state, args)?;
        &canon[..]
    } else {
        args
    };
    let cwd = std::env::current_dir().map_err(|e| format!("{RULE}: working directory: {e}"))?;
    let cwd = cwd
        .to_str()
        .ok_or(format!("{RULE}: non-UTF-8 working directory"))?
        .to_string();
    let bd = build_dir_of(&cwd, &conf.scratch);
    let name = container_name(&conf.name, bd.as_deref().unwrap_or(&conf.src));
    // A call that timed out may have left its container: gone before this one starts.
    docker_rm(&name);
    let mut locks = vec![];
    let mut target_tmp = false;
    if let (Some(d), Mode::Build | Mode::Test) = (&bd, mode) {
        let t = Path::new(d).join("target");
        let meta = std::fs::symlink_metadata(&t);
        match mode {
            Mode::Build => {
                if meta.is_err() {
                    std::fs::create_dir(&t).map_err(|e| format!("{RULE}: {}: {e}", t.display()))?;
                    // The container user writes here; the host user owns it.
                    chmod(&t, 0o777)?;
                } else if !meta.is_ok_and(|m| m.is_dir()) {
                    return Err(format!("{RULE}: {} is not a directory", t.display()));
                }
            }
            _ => {
                if !meta.is_ok_and(|m| m.is_dir()) {
                    return Err(format!("{RULE}: test phase without a built target"));
                }
                let fresh = Path::new(&conf.state).join("locks").join(&name);
                let _ = std::fs::remove_dir_all(&fresh);
                std::fs::create_dir_all(&fresh)
                    .map_err(|e| format!("{RULE}: {}: {e}", fresh.display()))?;
                for (i, l) in lock_files(&t)?.iter().enumerate() {
                    let host = fresh.join(i.to_string());
                    std::fs::write(&host, "")
                        .map_err(|e| format!("{RULE}: {}: {e}", host.display()))?;
                    chmod(&host, 0o666)?;
                    let s = |p: &Path| p.to_str().map(str::to_string);
                    locks.push((
                        s(&host).ok_or(format!("{RULE}: non-UTF-8 path"))?,
                        s(l).ok_or(format!("{RULE}: non-UTF-8 path"))?,
                    ));
                }
                target_tmp = std::fs::symlink_metadata(t.join("tmp")).is_ok_and(|m| m.is_dir());
            }
        }
    }
    let env: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    let argv = docker_argv(&Call {
        conf,
        mode,
        cwd: &cwd,
        build_dir: bd.as_deref(),
        locks: &locks,
        target_tmp,
        env: &env,
        args,
    })?;
    let st = Command::new("docker")
        .args(&argv)
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("{RULE}: cannot run docker: {e}"))?;
    docker_rm(&name);
    match st.code() {
        // docker's own failures (the container did not start): never a verdict.
        Some(c @ 125..=127) => Err(format!(
            "{RULE}: docker run failed (exit {c}) for `cargo {}`",
            truncate(&args.join(" "), 120)
        )),
        Some(c) => Ok(u8::try_from(c).unwrap_or(1)),
        None => {
            use std::os::unix::process::ExitStatusExt;
            Ok(128u8.saturating_add(u8::try_from(st.signal().unwrap_or(9)).unwrap_or(9)))
        }
    }
}

/// What `xtask mutants-run` needs.
pub struct RunOpts {
    /// Main's pinned cargo-mutants binary (host side).
    pub cargo_mutants: PathBuf,
    /// This xtask binary (the shim).
    pub xtask: PathBuf,
    pub conf: Conf,
    /// Host-only: cargo-mutants' output, HOME and the shim symlink.
    pub work: PathBuf,
    /// Where the evidence files go (`mutants-<run>.exit`, `-list.json`, `.json`).
    pub out: PathBuf,
    pub runs: Vec<(String, Vec<String>)>,
    pub jobs: usize,
    pub pass_env: Vec<(String, String)>,
}

/// Copy an untrusted-shape file written by host cargo-mutants (regular
/// file only, size-capped).
fn copy_regular(from: &Path, to: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(from) {
        Ok(m) if m.is_file() && m.len() <= 64 * 1024 * 1024 => std::fs::copy(from, to)
            .map(|_| true)
            .map_err(|e| format!("{RULE}: {}: {e}", from.display())),
        Ok(_) => Err(format!(
            "{RULE}: {} is not a regular file under 64 MiB",
            from.display()
        )),
        Err(_) => Ok(false),
    }
}

fn read_errors(state: &str) -> String {
    std::fs::read_to_string(Path::new(state).join("errors")).unwrap_or_default()
}

/// Remove every container of this run (a timed-out call may have left one),
/// then the scratch copies (their targets are written by the container user:
/// a container of the pinned image empties them first).
fn sweep(conf: &Conf) {
    if let Ok(o) = Command::new("docker")
        .args([
            "ps",
            "--all",
            "--quiet",
            "--filter",
            &format!("label={LABEL}={}", conf.name),
        ])
        .stderr(Stdio::null())
        .output()
    {
        for id in String::from_utf8_lossy(&o.stdout).split_whitespace() {
            docker_rm(id);
        }
    }
    let s = &conf.scratch;
    let _ = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            USER,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--mount",
            &format!("type=bind,src={s},dst={s}"),
            "--entrypoint",
            "find",
            &conf.image,
            s,
            "-mindepth",
            "3",
            "-maxdepth",
            "3",
            "-path",
            &format!("{s}/*/target/*"),
            "-exec",
            "rm",
            "-rf",
            "--",
            "{}",
            "+",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if let Ok(rd) = std::fs::read_dir(s) {
        for e in rd.flatten() {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
    let _ = std::fs::remove_dir_all(Path::new(&conf.state).join("locks"));
}

/// Run every planned cargo-mutants run on the host, each cargo call in a
/// fresh container, and write the evidence files to `out`. Returns notes;
/// an error means some evidence is missing (tests-check fails closed).
pub fn mutants_run(o: &RunOpts) -> Result<Vec<String>, Vec<String>> {
    let one = |e: String| vec![e];
    o.conf.validate().map_err(one)?;
    let s = |p: &Path| -> Result<String, Vec<String>> {
        p.to_str()
            .map(str::to_string)
            .ok_or(one(format!("{RULE}: non-UTF-8 path")))
    };
    for p in [&o.cargo_mutants, &o.xtask, &o.work, &o.out] {
        if !valid_host_path(&s(p)?) {
            return Err(one(format!("{RULE}: bad path {}", truncate(&s(p)?, 160))));
        }
    }
    let n = no_symlinks(Path::new(&o.conf.src)).map_err(one)?;
    let (home, bin) = (o.work.join("home"), o.work.join("bin"));
    for d in [&home, &bin, &o.out].into_iter().chain([
        &PathBuf::from(&o.conf.state),
        &PathBuf::from(&o.conf.scratch),
    ]) {
        std::fs::create_dir_all(d).map_err(|e| one(format!("{RULE}: {}: {e}", d.display())))?;
    }
    let scratch_empty = std::fs::read_dir(&o.conf.scratch)
        .map(|mut r| r.next().is_none())
        .unwrap_or(false);
    if !scratch_empty {
        return Err(one(format!("{RULE}: the scratch directory is not empty")));
    }
    let shim = bin.join("cargo");
    let _ = std::fs::remove_file(&shim);
    std::os::unix::fs::symlink(&o.xtask, &shim)
        .map_err(|e| one(format!("{RULE}: {}: {e}", shim.display())))?;
    let mut notes = vec![format!(
        "mutants-run: {} run(s) over {n} source entries; cargo-mutants on the host, every cargo call in a fresh container ({})",
        o.runs.len(),
        o.conf.name
    )];
    let mut errs = vec![];
    let tok = crate::sealed::stop_token().map_err(one)?;
    for (run, extra) in &o.runs {
        let _ = std::fs::remove_file(Path::new(&o.conf.state).join("errors"));
        // R7: each run's baseline fixes its own package set.
        let _ = std::fs::remove_file(Path::new(&o.conf.state).join(PACKAGES_FILE));
        let output = o.work.join(format!("m-{run}"));
        let _ = std::fs::remove_dir_all(&output);
        let mut c = Command::new(&o.cargo_mutants);
        c.env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", &o.conf.scratch)
            .env("CARGO", &shim)
            .env("CARGO_TERM_COLOR", "never")
            .current_dir(&o.conf.src)
            .stdin(Stdio::null())
            .args(cargo_mutants_argv(extra, o.jobs, &s(&output)?));
        if let Some(h) = std::env::var_os("DOCKER_HOST") {
            c.env("DOCKER_HOST", h);
        }
        c.envs(o.conf.to_env());
        for (k, v) in &o.pass_env {
            c.env(k, v);
        }
        println!("::stop-commands::{tok}");
        let st = c.status();
        println!("::{tok}::");
        let code = match st {
            Ok(st) => st.code(),
            Err(e) => {
                errs.push(format!("{RULE}: cannot run cargo-mutants: {e}"));
                continue;
            }
        };
        let shim_errs = read_errors(&o.conf.state);
        if !shim_errs.is_empty() {
            errs.push(format!(
                "{RULE}: run `{run}`: the shim refused or docker failed; no evidence written: {}",
                truncate(shim_errs.lines().next().unwrap_or(""), 300)
            ));
            continue;
        }
        let Some(code) = code else {
            errs.push(format!(
                "{RULE}: run `{run}`: cargo-mutants was killed by a signal"
            ));
            continue;
        };
        let put = |f: String, text: &str| {
            std::fs::write(o.out.join(&f), text).map_err(|e| format!("{RULE}: {f}: {e}"))
        };
        let mo = output.join("mutants.out");
        let r = put(format!("mutants-{run}.exit"), &format!("{code}\n"))
            .and_then(|_| {
                copy_regular(
                    &mo.join("mutants.json"),
                    &o.out.join(format!("mutants-{run}-list.json")),
                )
            })
            .and_then(|_| {
                copy_regular(
                    &mo.join("outcomes.json"),
                    &o.out.join(format!("mutants-{run}.json")),
                )
            })
            .and_then(|_| {
                // cargo-mutants exits 0 without an output directory when the
                // diff holds no mutants: an empty list says so (the judge
                // requires the list even when it is empty).
                if code == 0 && !mo.exists() {
                    put(format!("mutants-{run}-list.json"), "[]\n")
                } else {
                    Ok(())
                }
            });
        match r {
            Ok(()) => notes.push(format!(
                "mutants-run: run `{run}`: cargo-mutants exit {code}"
            )),
            Err(e) => errs.push(e),
        }
    }
    sweep(&o.conf);
    if errs.is_empty() {
        Ok(notes)
    } else {
        Err(errs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf() -> Conf {
        Conf {
            image: format!("ghcr.io/x/toolbox@sha256:{}", "a".repeat(64)),
            src: "/w/src".into(),
            scratch: "/w/mut-tmp".into(),
            state: "/w/mut-state".into(),
            registry: "/w/registry".into(),
            git: "/w/git".into(),
            name: "judge-mut-1".into(),
            toolchain: "1.97.0".into(),
            memory: "6g".into(),
            cpus: 4,
            pass: vec!["GRID_TEST_SEED".into()],
        }
    }

    fn s(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|x| x.to_string()).collect()
    }

    const BD: &str = "/w/mut-tmp/cargo-mutants-src-Ab12.tmp";

    fn call<'a>(
        c: &'a Conf,
        mode: Mode,
        cwd: &'a str,
        bd: Option<&'a str>,
        env: &'a [(String, String)],
        args: &'a [String],
    ) -> Call<'a> {
        Call {
            conf: c,
            mode,
            cwd,
            build_dir: bd,
            locks: &[],
            target_tmp: false,
            env,
            args,
        }
    }

    fn mounts(v: &[String]) -> Vec<String> {
        v.windows(2)
            .filter(|w| w[0] == "--mount")
            .map(|w| w[1].clone())
            .collect()
    }

    fn envs(v: &[String]) -> Vec<String> {
        v.windows(2)
            .filter(|w| w[0] == "-e")
            .map(|w| w[1].clone())
            .collect()
    }

    #[test]
    fn conf_round_trips_through_the_environment_and_is_validated() {
        let c = conf();
        let env = c.to_env();
        let got = Conf::from_env(|k| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()));
        assert_eq!(got, Ok(c.clone()));
        assert!(env.iter().all(|(k, _)| k.starts_with(ENV_PREFIX)));
        let missing = Conf::from_env(|_| None).unwrap_err();
        assert!(
            missing.starts_with(RULE) && missing.contains("IMAGE"),
            "{missing}"
        );
        let bad = |f: &dyn Fn(&mut Conf)| {
            let mut c = conf();
            f(&mut c);
            c.validate().unwrap_err()
        };
        assert!(bad(&|c| c.image = "toolbox:latest".into()).contains("pinned"));
        assert!(bad(&|c| c.src = "relative".into()).contains("bad path"));
        assert!(bad(&|c| c.scratch = "/w/src/tmp".into()).contains("separate"));
        assert!(bad(&|c| c.state = "/w/mut-tmp".into()).contains("separate"));
        assert!(bad(&|c| c.name = "Has Space".into()).contains("bad name"));
        assert!(bad(&|c| c.name = "a".repeat(41)).contains("bad name"));
        assert!(bad(&|c| c.toolchain = "../x".into()).contains("toolchain"));
        assert!(bad(&|c| c.memory = "6x".into()).contains("limit"));
        assert!(bad(&|c| c.cpus = 0).contains("limit"));
        assert!(bad(&|c| c.pass = vec!["GRID_MUT_SRC".into()]).contains("pass-env"));
        assert!(bad(&|c| c.pass = vec!["INSTA_UPDATE".into()]).contains("pass-env"));
        assert!(bad(&|c| c.pass = vec!["1X".into()]).contains("pass-env"));
        assert!(valid_memory("12g") && valid_memory("512m") && !valid_memory("g"));
        assert!(!valid_toolchain("") && !valid_toolchain(".hidden") && valid_toolchain("stable"));
    }

    #[test]
    fn classify_knows_the_calls_cargo_mutants_makes_and_nothing_else() {
        assert_eq!(
            classify(&s(&["metadata", "--format-version", "1"])),
            Ok(Mode::Read)
        );
        assert_eq!(classify(&s(&["locate-project"])), Ok(Mode::Read));
        assert_eq!(
            classify(&s(&["test", "--no-run", "--verbose"])),
            Ok(Mode::Build)
        );
        assert_eq!(classify(&s(&["check", "--tests"])), Ok(Mode::Build));
        assert_eq!(classify(&s(&["build"])), Ok(Mode::Build));
        assert_eq!(
            classify(&s(&["test", "--verbose", "--package=v"])),
            Ok(Mode::Test)
        );
        for bad in [
            &[][..],
            &["run"][..],
            &["+nightly", "test"][..],
            &["--config", "x", "test"][..],
        ] {
            let e = classify(&s(bad)).unwrap_err();
            assert!(e.starts_with(RULE), "{e}");
        }
    }

    #[test]
    fn build_dirs_are_direct_cargo_mutants_children_of_the_scratch_root() {
        let sc = "/w/mut-tmp";
        assert_eq!(build_dir_of(BD, sc).as_deref(), Some(BD));
        assert_eq!(
            build_dir_of(&format!("{BD}/crates/v"), sc).as_deref(),
            Some(BD)
        );
        assert_eq!(build_dir_of("/w/mut-tmp", sc), None);
        assert_eq!(build_dir_of("/w/mut-tmpx/cargo-mutants-a.tmp", sc), None);
        assert_eq!(build_dir_of("/w/mut-tmp/other.tmp", sc), None);
        assert_eq!(build_dir_of("/w/mut-tmp/cargo-mutants-a", sc), None);
        assert_eq!(build_dir_of("/w/src", sc), None);
        assert_eq!(
            build_dir_of("/w/mut-tmp/cargo-mutants-a.tmp/../x", sc),
            None
        );
    }

    #[test]
    fn container_names_are_fixed_per_directory_and_valid() {
        let a = container_name("judge-mut-1", BD);
        assert_eq!(a, container_name("judge-mut-1", BD));
        assert_ne!(
            a,
            container_name("judge-mut-1", "/w/mut-tmp/cargo-mutants-src-Zz.tmp")
        );
        assert!(valid_room_name(&a) && a.starts_with("judge-mut-1-") && a.len() == 12 + 16);
    }

    #[test]
    fn lock_names() {
        for ok in [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"] {
            assert!(is_cargo_lock_name(ok), "{ok}");
        }
        for bad in [
            "cargo-lock",
            ".cargo-lock.bak",
            ".cargo-Lock",
            ".cargo-a/lock",
            ".package-cache",
            "",
        ] {
            assert!(!is_cargo_lock_name(bad), "{bad}");
        }
    }

    /// R7 (sealed2): every Build and Test call of a run gets the baseline's
    /// package set, so cargo's arguments are the same for the baseline and
    /// every mutant; other selections are refused.
    #[test]
    fn every_build_and_test_call_gets_the_baseline_package_set() {
        // As cargo-mutants 27.1.0 calls cargo for `--package a --package b`.
        let base_build = s(&[
            "test",
            "--no-run",
            "--verbose",
            "--package=b@0.0.0",
            "--package=a@0.0.0",
        ]);
        let (b, set) = canonical_args(&base_build, None).unwrap();
        assert_eq!(set, ["--package=a@0.0.0", "--package=b@0.0.0"]);
        assert_eq!(
            b,
            s(&[
                "test",
                "--no-run",
                "--verbose",
                "--package=a@0.0.0",
                "--package=b@0.0.0"
            ])
        );
        let mutant_build = s(&["test", "--no-run", "--verbose", "--package=a@0.0.0"]);
        assert_eq!(canonical_args(&mutant_build, Some(&set)).unwrap().0, b);
        let mutant_test = s(&["test", "--verbose", "--package=b@0.0.0"]);
        assert_eq!(
            canonical_args(&mutant_test, Some(&set)).unwrap().0,
            s(&[
                "test",
                "--verbose",
                "--package=a@0.0.0",
                "--package=b@0.0.0"
            ])
        );
        // A package outside the set, or `--workspace` after a package set.
        for bad in [
            &["test", "--package=c@0.0.0"][..],
            &["test", "--workspace"][..],
        ] {
            let e = canonical_args(&s(bad), Some(&set)).unwrap_err();
            assert!(e.contains("outside the run's package set"), "{e}");
        }
        // A `--workspace` baseline covers `--workspace` calls; no selection is a subset.
        let w = s(&["--workspace"]);
        assert_eq!(
            canonical_args(&s(&["test"]), Some(&w)).unwrap().0,
            s(&["test", "--workspace"])
        );
        // Selections cargo-mutants never makes are refused outright.
        for bad in [
            "-p",
            "-pa",
            "--package",
            "--package=",
            "--all",
            "--exclude",
            "--exclude=a",
        ] {
            let e = package_selection(&s(&["test", bad, "a"])).unwrap_err();
            assert!(
                e.starts_with(RULE) && e.contains("not one cargo-mutants makes"),
                "{bad}: {e}"
            );
        }
        // Other arguments pass through in order.
        let (rest, sel) = package_selection(&s(&["test", "--verbose", "--", "--x"])).unwrap();
        assert_eq!(
            (rest, sel),
            (s(&["test", "--verbose", "--", "--x"]), vec![])
        );
    }

    /// The state file: the first call records, later calls read it.
    #[test]
    fn the_run_package_set_is_recorded_once_in_the_state_dir() {
        let d = std::env::temp_dir().join(format!("mutrun-pk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let st = d.to_str().unwrap();
        let a = run_packages(
            st,
            &s(&["test", "--no-run", "--package=v@0.0.0", "--package=u@0.0.0"]),
        )
        .unwrap();
        assert_eq!(
            a,
            s(&["test", "--no-run", "--package=u@0.0.0", "--package=v@0.0.0"])
        );
        assert_eq!(
            std::fs::read_to_string(d.join(PACKAGES_FILE)).unwrap(),
            "--package=u@0.0.0\n--package=v@0.0.0"
        );
        let b = run_packages(st, &s(&["test", "--package=v@0.0.0"])).unwrap();
        assert_eq!(b, s(&["test", "--package=u@0.0.0", "--package=v@0.0.0"]));
        assert!(run_packages(st, &s(&["test", "--package=w@0.0.0"])).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_build_phase_writes_only_the_target() {
        let c = conf();
        let args = s(&["test", "--no-run", "--verbose"]);
        let v = docker_argv(&call(&c, Mode::Build, BD, Some(BD), &[], &args)).unwrap();
        assert_eq!(&v[..2], &["run", "--rm"]);
        for w in [
            ["--network", "none"],
            ["--user", USER],
            ["--cap-drop", "ALL"],
            ["--security-opt", "no-new-privileges"],
            ["--memory", "6g"],
            ["--memory-swap", "6g"],
            ["--workdir", BD],
        ] {
            assert!(v.windows(2).any(|x| x == w), "{w:?} in {v:?}");
        }
        assert!(
            v.windows(2)
                .any(|x| x[0] == "--label" && x[1] == format!("{LABEL}=judge-mut-1"))
        );
        // Review-final F3: no mount of the pristine tree (/w/src).
        assert_eq!(
            mounts(&v),
            vec![
                format!("type=bind,src={BD},dst={BD},readonly"),
                format!("type=bind,src={BD}/target,dst={BD}/target"),
                format!("type=bind,src=/w/registry,dst={CARGO_HOME}/registry,readonly"),
                format!("type=bind,src=/w/git,dst={CARGO_HOME}/git,readonly"),
            ]
        );
        let tail = &v[v.len() - 6..];
        assert_eq!(tail[0..3], ["--entrypoint", "cargo", c.image.as_str()]);
        assert_eq!(tail[3..], args[..]);
        assert!(!v.iter().any(|x| x.starts_with(&format!("{BD}/target/tmp"))));
    }

    #[test]
    fn the_test_phase_sees_the_target_read_only_with_fresh_locks_and_tmp() {
        let c = conf();
        let args = s(&["test", "--verbose"]);
        let locks = vec![
            (
                "/w/mut-state/locks/n/0".to_string(),
                format!("{BD}/target/debug/.cargo-lock"),
            ),
            (
                "/w/mut-state/locks/n/1".to_string(),
                format!("{BD}/target/debug/.cargo-build-lock"),
            ),
        ];
        let mut k = call(&c, Mode::Test, BD, Some(BD), &[], &args);
        k.locks = &locks;
        k.target_tmp = true;
        let v = docker_argv(&k).unwrap();
        let m = mounts(&v);
        assert!(m.contains(&format!(
            "type=bind,src={BD}/target,dst={BD}/target,readonly"
        )));
        assert!(m.contains(&format!(
            "type=bind,src=/w/mut-state/locks/n/0,dst={BD}/target/debug/.cargo-lock"
        )));
        assert!(
            m.iter().filter(|x| !x.ends_with(",readonly")).count() == 2,
            "{m:?}"
        );
        // Review-final F3: the test phase never sees the pristine tree.
        assert!(!m.iter().any(|x| x.contains("src=/w/src,")), "{m:?}");
        assert!(v.windows(2).any(|x| x[0] == "--tmpfs"
            && x[1] == format!("{BD}/target/tmp:rw,exec,nosuid,nodev,size=1g")));
        // A lock mount that is not a fresh state file over a cargo lock in the target: refused.
        for bad in [
            (
                "/w/src/x".to_string(),
                format!("{BD}/target/debug/.cargo-lock"),
            ),
            (
                "/w/mut-state/locks/n/0".to_string(),
                format!("{BD}/src/lib.rs"),
            ),
            (
                "/w/mut-state/locks/n/0".to_string(),
                format!("{BD}/target/debug/junit.xml"),
            ),
            (
                "/w/mut-state/x,dst=/".to_string(),
                format!("{BD}/target/.cargo-lock"),
            ),
        ] {
            let l = [bad];
            let mut kb = call(&c, Mode::Test, BD, Some(BD), &[], &args);
            kb.locks = &l;
            assert!(docker_argv(&kb).unwrap_err().contains("lock mount"));
        }
        // Lock and tmp mounts are for the test phase only.
        let mut b = call(&c, Mode::Build, BD, Some(BD), &[], &args);
        b.target_tmp = true;
        assert!(docker_argv(&b).unwrap_err().contains("test phase only"));
    }

    #[test]
    fn read_calls_mount_only_the_source_and_the_caches() {
        let c = conf();
        let args = s(&["metadata", "--format-version", "1"]);
        let v = docker_argv(&call(&c, Mode::Read, "/w/src", None, &[], &args)).unwrap();
        assert_eq!(
            mounts(&v)
                .iter()
                .filter(|m| !m.ends_with(",readonly"))
                .count(),
            0
        );
        assert_eq!(mounts(&v).len(), 3);
        assert!(!envs(&v).iter().any(|e| e.starts_with("CARGO_TARGET_DIR=")));
        assert!(docker_argv(&call(&c, Mode::Read, "/w/src/crates/v", None, &[], &args)).is_ok());
        let v = docker_argv(&call(&c, Mode::Read, BD, Some(BD), &[], &args)).unwrap();
        assert!(mounts(&v).iter().all(|m| m.ends_with(",readonly")));
        assert!(!mounts(&v).iter().any(|m| m.contains("src=/w/src,")));
    }

    #[test]
    fn calls_outside_the_source_and_scratch_copies_are_refused() {
        let c = conf();
        let args = s(&["test"]);
        for (mode, cwd, bd) in [
            (Mode::Build, "/w/src", None),
            (Mode::Test, "/w/src", None),
            (
                Mode::Test,
                "/w/mut-tmp/cargo-mutants-src-Ab12.tmp/crates",
                Some(BD),
            ),
            (Mode::Read, "/w/other", None),
            (Mode::Read, "/", None),
            (
                Mode::Test,
                "/w/other/cargo-mutants-a.tmp",
                Some("/w/other/cargo-mutants-a.tmp"),
            ),
            (Mode::Build, "/w/mut-tmp/x y", Some("/w/mut-tmp/x y")),
        ] {
            let e = docker_argv(&call(&c, mode, cwd, bd, &[], &args)).unwrap_err();
            assert!(e.starts_with(RULE), "{mode:?} {cwd}: {e}");
        }
    }

    #[test]
    fn the_container_gets_cargo_mutants_variables_pass_env_and_fixed_values_only() {
        let c = conf();
        let env: Vec<(String, String)> = [
            ("INSTA_UPDATE", "no"),
            ("CARGO_ENCODED_RUSTFLAGS", "--cap-lints=warn"),
            ("GRID_TEST_SEED", "ab"),
            ("GRID_MUT_STATE", "/w/mut-state"),
            ("HOME", "/home/runner"),
            ("PATH", "/usr/bin"),
            ("GITHUB_TOKEN", "x"),
            ("CARGO_TARGET_DIR", "/elsewhere"),
            ("RUSTC_WRAPPER", "/w/src/evil"),
            ("CARGO_MAKEFLAGS", "-j --jobserver-fds=3,4"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let args = s(&["test"]);
        let e = envs(&docker_argv(&call(&c, Mode::Test, BD, Some(BD), &env, &args)).unwrap());
        let has = |x: &str| e.iter().any(|y| y == x);
        assert!(has("INSTA_UPDATE=no") && has("CARGO_ENCODED_RUSTFLAGS=--cap-lints=warn"));
        assert!(has("GRID_TEST_SEED=ab"));
        assert!(has(&format!("CARGO_TARGET_DIR={BD}/target")));
        assert!(has(&format!("CARGO_BUILD_BUILD_DIR={BD}/target")));
        assert!(
            has("RUSTUP_TOOLCHAIN=1.97.0")
                && has("RUSTC_WRAPPER=")
                && has("CARGO_BUILD_RUSTC=rustc")
        );
        assert!(has("CARGO_NET_OFFLINE=true") && has("TMPDIR=/tmp"));
        for leaked in [
            "GRID_MUT_",
            "HOME=",
            "PATH=",
            "GITHUB_TOKEN",
            "CARGO_MAKEFLAGS",
            "/elsewhere",
            "/w/src/evil",
        ] {
            assert!(
                !e.iter().any(|y| y.contains(leaked)),
                "{leaked} leaked: {e:?}"
            );
        }
        // Each name once.
        let mut names: Vec<&str> = e.iter().map(|x| x.split('=').next().unwrap()).collect();
        let n = names.len();
        names.dedup();
        assert_eq!(names.len(), n);
    }

    #[test]
    fn lock_files_finds_regular_cargo_locks_one_level_deep() {
        let t = flynn_testkit::tempdir("mutrun-locks");
        let target = t.as_path().join("target");
        let debug = target.join("debug");
        std::fs::create_dir_all(debug.join("deps")).unwrap();
        for f in [".cargo-lock", ".cargo-build-lock", "junit.xml"] {
            std::fs::write(debug.join(f), "").unwrap();
        }
        std::fs::write(debug.join("deps").join(".cargo-lock"), "").unwrap();
        std::fs::write(target.join(".cargo-lock"), "").unwrap();
        std::os::unix::fs::symlink("/etc", target.join("evil")).unwrap();
        let got = lock_files(&target).unwrap();
        assert_eq!(
            got,
            vec![
                target.join(".cargo-lock"),
                debug.join(".cargo-build-lock"),
                debug.join(".cargo-lock"),
            ]
        );
        for i in 0..MAX_LOCKS {
            std::fs::create_dir_all(target.join(format!("d{i}"))).unwrap();
            std::fs::write(target.join(format!("d{i}/.cargo-lock")), "").unwrap();
        }
        assert!(lock_files(&target).unwrap_err().contains("lock files"));
    }

    #[test]
    fn the_source_must_hold_no_symlink_or_special_file() {
        let t = flynn_testkit::tempdir("mutrun-links");
        let src = t.as_path().join("src");
        std::fs::create_dir_all(src.join("crates/v/src")).unwrap();
        std::fs::write(src.join("crates/v/src/lib.rs"), "").unwrap();
        assert_eq!(no_symlinks(&src), Ok(4));
        std::os::unix::fs::symlink("/etc/passwd", src.join("crates/v/src/data.rs")).unwrap();
        let e = no_symlinks(&src).unwrap_err();
        assert!(e.contains("symlink") && e.contains("data.rs"), "{e}");
        assert!(no_symlinks(&t.as_path().join("missing")).is_err());
    }

    #[test]
    fn runs_come_from_main_s_plan_with_its_shard() {
        let t = flynn_testkit::tempdir("mutrun-plan");
        let p = t.as_path();
        std::fs::write(p.join("shard"), "1/12\n").unwrap();
        assert_eq!(plan_runs(p), Ok(vec![]));
        std::fs::write(p.join("in.diff"), "diff --git a/x b/x\n").unwrap();
        std::fs::write(p.join("packages.txt"), "xtask\n\nzoo-victim\n").unwrap();
        let d = p.join("in.diff").to_str().unwrap().to_string();
        // D-104: a planned package needs main's cover.diff.
        assert!(plan_runs(p).unwrap_err().contains("cover.diff"));
        std::fs::write(p.join("cover.diff"), "--- a/x\n").unwrap();
        let c = p.join("cover.diff").to_str().unwrap().to_string();
        assert_eq!(
            plan_runs(p).unwrap(),
            vec![
                ("diff".to_string(), s(&["--shard", "1/12", "--in-diff", &d])),
                (
                    "packages".to_string(),
                    s(&[
                        "--shard",
                        "1/12",
                        "--in-diff",
                        &c,
                        "--package",
                        "xtask",
                        "--package",
                        "zoo-victim"
                    ])
                ),
            ]
        );
        std::fs::write(p.join("packages.txt"), "x; rm -rf /\n").unwrap();
        assert!(plan_runs(p).unwrap_err().contains("package name"));
        std::fs::write(p.join("shard"), "12/12\n").unwrap();
        assert!(plan_runs(p).unwrap_err().contains("shard"));
        std::fs::remove_file(p.join("shard")).unwrap();
        assert!(plan_runs(p).unwrap_err().contains("shard"));
        assert_eq!(
            full_run("3/24").unwrap(),
            vec![("full".to_string(), s(&["--shard", "3/24", "--workspace"]))]
        );
        assert!(full_run("24/24").is_err());
        assert_eq!(
            product_run("1/4").unwrap(),
            vec![(
                "product".to_string(),
                s(&[
                    "--shard",
                    "1/4",
                    "--manifest-path",
                    "flynnos/Cargo.toml",
                    "--workspace"
                ])
            )]
        );
        assert!(product_run("4/4").is_err());
        assert!(product_run("x").unwrap_err().contains("bad shard"));
        for (x, ok) in [
            ("0/1", true),
            ("5/6", true),
            ("6/6", false),
            ("0/0", false),
            ("a/2", false),
            ("1", false),
            ("/2", false),
            ("1/2/3", false),
        ] {
            assert_eq!(valid_shard(x), ok, "{x}");
        }
    }

    #[test]
    fn cargo_mutants_argv_is_main_s_policy_then_the_run() {
        let v = cargo_mutants_argv(
            &s(&["--shard", "0/1", "--package", "v"]),
            0,
            "/w/work/m-packages",
        );
        assert_eq!(
            v,
            s(&[
                "mutants",
                "--no-config",
                "--no-shuffle",
                "--cap-lints=true",
                "--copy-vcs=false",
                "--build-timeout=600",
                "--jobs",
                "1",
                "--output",
                "/w/work/m-packages",
                "--shard",
                "0/1",
                "--package",
                "v",
            ])
        );
    }

    #[test]
    fn copy_regular_refuses_links_and_reports_absence() {
        let t = flynn_testkit::tempdir("mutrun-copy");
        let (a, b) = (t.as_path().join("a.json"), t.as_path().join("b.json"));
        assert_eq!(copy_regular(&a, &b), Ok(false));
        std::fs::write(&a, "[]").unwrap();
        assert_eq!(copy_regular(&a, &b), Ok(true));
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "[]");
        let l = t.as_path().join("l.json");
        std::os::unix::fs::symlink(&a, &l).unwrap();
        assert!(copy_regular(&l, &b).unwrap_err().contains("regular file"));
    }

    #[test]
    fn conf_name_and_cpu_bounds_are_inclusive() {
        let mut c = conf();
        c.name = "n".repeat(40);
        assert_eq!(c.validate(), Ok(()));
        c.name = "n".repeat(41);
        assert!(c.validate().unwrap_err().contains("bad name"));
        let mut c = conf();
        c.cpus = 1024;
        assert_eq!(c.validate(), Ok(()));
        c.cpus = 1025;
        assert!(c.validate().unwrap_err().contains("cpu limit"));
        c.cpus = 1;
        assert_eq!(c.validate(), Ok(()));
    }

    #[test]
    fn an_unreadable_package_record_is_an_error_not_a_fresh_run() {
        let t = flynn_testkit::tempdir("mutrun-pkgs");
        let st = t.to_str().unwrap();
        // First call records the set; a later call gets exactly it.
        assert_eq!(
            run_packages(st, &s(&["test", "--package=a@1", "--package=b@1"])).unwrap(),
            s(&["test", "--package=a@1", "--package=b@1"])
        );
        assert_eq!(
            run_packages(st, &s(&["test", "--package=a@1"])).unwrap(),
            s(&["test", "--package=a@1", "--package=b@1"])
        );
        // A record that cannot be read (here a directory) is refused as
        // such, never taken for "no record yet".
        let t = flynn_testkit::tempdir("mutrun-pkgs-dir");
        std::fs::create_dir(t.join(PACKAGES_FILE)).unwrap();
        let e = run_packages(t.to_str().unwrap(), &s(&["test", "--workspace"])).unwrap_err();
        assert!(e.contains("directory") && !e.contains("exists"), "{e}");
    }

    #[test]
    fn an_unreadable_plan_file_is_an_error_not_an_empty_one() {
        let t = flynn_testkit::tempdir("mutrun-plan-dir");
        std::fs::create_dir(t.join("shard")).unwrap();
        let e = plan_runs(&t).unwrap_err();
        assert!(e.contains("plan shard"), "{e}");
    }

    #[test]
    fn a_read_call_with_a_build_dir_must_run_inside_it() {
        let c = conf();
        let (env, args) = (vec![], s(&["metadata"]));
        let inside = format!("{BD}/crates/v");
        assert!(docker_argv(&call(&c, Mode::Read, BD, Some(BD), &env, &args)).is_ok());
        assert!(docker_argv(&call(&c, Mode::Read, &inside, Some(BD), &env, &args)).is_ok());
        let e = docker_argv(&call(&c, Mode::Read, "/w/src", Some(BD), &env, &args)).unwrap_err();
        assert!(e.contains("outside the source"), "{e}");
    }

    #[test]
    fn lock_files_allows_exactly_the_cap() {
        let t = flynn_testkit::tempdir("mutrun-locks-cap");
        let target = t.join("target");
        for i in 0..MAX_LOCKS {
            std::fs::create_dir_all(target.join(format!("d{i}"))).unwrap();
            std::fs::write(target.join(format!("d{i}/.cargo-lock")), "").unwrap();
        }
        assert_eq!(lock_files(&target).unwrap().len(), MAX_LOCKS);
        std::fs::write(target.join(".cargo-lock"), "").unwrap();
        assert!(lock_files(&target).unwrap_err().contains("lock files"));
    }

    #[test]
    fn the_source_walk_allows_exactly_its_cap() {
        let t = flynn_testkit::tempdir("mutrun-walk-cap");
        for f in ["a", "b", "c"] {
            std::fs::write(t.join(f), "").unwrap();
        }
        assert_eq!(no_symlinks_within(&t, 3), Ok(3));
        assert_eq!(no_symlinks_within(&t, 4), Ok(3));
        assert!(no_symlinks_within(&t, 2).unwrap_err().contains("too many"));
    }

    #[test]
    fn a_shard_part_is_one_to_six_plain_digits() {
        for (x, ok) in [
            ("+1/2", false),
            ("1/+2", false),
            ("0000001/0000002", false),
            ("000001/000002", true),
        ] {
            assert_eq!(valid_shard(x), ok, "{x}");
        }
    }

    #[test]
    fn default_jobs_is_half_the_cpus_at_least_one() {
        for (cpus, jobs) in [(1, 1), (2, 1), (3, 1), (4, 2), (5, 2), (8, 4), (16, 8)] {
            assert_eq!(default_jobs(cpus), jobs, "{cpus}");
        }
    }

    #[test]
    fn copy_regular_takes_files_up_to_64_mib() {
        let t = flynn_testkit::tempdir("mutrun-copy-cap");
        let (a, b) = (t.join("a.json"), t.join("b.json"));
        std::fs::write(&a, vec![b'x'; 2 * 1024 * 1024]).unwrap();
        assert_eq!(copy_regular(&a, &b), Ok(true));
        assert_eq!(std::fs::metadata(&b).unwrap().len(), 2 * 1024 * 1024);
        let f = std::fs::OpenOptions::new().write(true).open(&a).unwrap();
        f.set_len(64 * 1024 * 1024 + 1).unwrap();
        assert!(copy_regular(&a, &b).unwrap_err().contains("64 MiB"));
    }
}
