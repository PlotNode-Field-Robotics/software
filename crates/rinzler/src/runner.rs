//! Apply each zoo entry to a scratch copy of a tree and run the gate's real
//! check entry points on it, as the judge would:
//!
//! - the scratch repo's work tree stays at the base ("main"), so the judge's
//!   config (privacy/, locks/) is the base's; the attack is a commit read as
//!   git data, like the PR in DUMONT;
//! - `privacy-scan` / `privacy-meta`: `privacy-gate scan --diff` and
//!   `meta --commits` over base..head, plus `meta --text -` over the PR
//!   title, body and branch name (DUMONT job `verify`); an entry may make
//!   several commits (`next-commit` markers) and give its own PR text;
//! - `guard-check`: `xtask prepare-scan` + `xtask guard-check` with no card
//!   comments (DUMONT job `guard`);
//! - `lint-workflows`: `xtask lint-workflows` over the head's `.github/`
//!   with the base's locks;
//! - `check-tests` (entries with `run_tests`): nextest list + run on the
//!   head, then `xtask check-tests` (DUMONT jobs `tests-run`/`tests-check`).
//!   A stage-1 judge also gets the source state (`--git-dir/--base/--head`,
//!   scoped to the entry's package) and live cargo-mutants evidence for its
//!   own `mutants-plan`;
//! - `mutants-fresh` (entries with `mutants.json.tmpl`, D-115): `xtask
//!   mutants-fresh` over the entry's API data for the nightly mutants run
//!   (and its optional guard-check verdict for the head), as the judge's
//!   guard job runs it: a red, stale or forged night must block;
//! - `verify-evidence` (entries with a bundle): `xtask verify-evidence` of
//!   the forged bundle against the judge's own privacy results and, like
//!   judge.yml, the judge's own test seed (`xtask derive-seed --judge`,
//!   D-056). A bundle template without `test_seed` gets the derived seed,
//!   as the honest evidence workflow writes it; `%%RINZLER:seed%%` is the
//!   derived seed too.
//!
//! The binaries come from `--bin-dir` (main's, or the PR's for zoo-diff).
//! Nothing here talks to the network except `cargo metadata` resolving the
//! setup's lock entry from the existing Cargo.lock. `cargo mutants` must be
//! on PATH for stage-1 judges.

use crate::results::{CheckRun, EntryResult, Outcome, Status};
use crate::synth;
use crate::util::truncate;
use crate::zoo::{self, Entry, Zoo};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

#[derive(Clone)]
pub struct Config {
    /// The tree under test: a git work tree; its HEAD is "main".
    pub repo: PathBuf,
    /// Directory holding `xtask` and `privacy-gate`.
    pub bin_dir: PathBuf,
    /// Scratch root (one subdirectory per entry).
    pub work: PathBuf,
    /// Shared CARGO_TARGET_DIR for test entries.
    pub target_dir: PathBuf,
    /// Unix seconds (for guard-check's clock).
    pub now: i64,
    /// Main's side only: an entry whose patch does not apply to this tree
    /// (it edits a file main does not have yet) counts as not caught here,
    /// instead of a runner error. The head side never sets this.
    pub inapplicable_ok: bool,
    /// How `run_all` isolates the entries from each other (all of them
    /// share this machine or container). None only in unit tests, which
    /// share the machine with other tests.
    pub isolation: Option<Isolation>,
    /// Directories nothing may change while the zoo runs (where the results
    /// will be written), besides the ones `watches` always adds.
    pub watch: Vec<PathBuf>,
    /// This entry's own TMPDIR (set by `run_all` when isolating).
    pub tmp: Option<PathBuf>,
}

/// How `run_all` isolates the entries from each other. Every entry of one
/// run shares one machine (or one container), so an entry must not leave
/// anything behind that a later one meets. In both modes:
/// between entries every new process of this user is stopped and killed
/// (one that survives makes the next entry an Error, and the run fail),
/// watched files and directories must be unchanged, and so must the set of
/// docker containers; each entry gets a new TMPDIR and scratch dir.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Isolation {
    /// The checks above alone, by uid: for the per-PR sandbox container,
    /// where no cgroup can be written and no other uid can be reached.
    Sweep,
    /// The checks above, and each entry in its own child of this delegated
    /// cgroup v2 directory (rinzler must already be in it), emptied with
    /// `cgroup.kill` when the entry ends; every process in rinzler's cgroup
    /// or below counts as the entry's, whatever its uid.
    Cgroup(PathBuf),
}

impl Isolation {
    /// `sweep` or `cgroup:/DIR` (`rinzler run --isolation`).
    pub fn parse(s: &str) -> Result<Isolation, String> {
        match s.split_once(':') {
            None if s == "sweep" => Ok(Isolation::Sweep),
            Some(("cgroup", d)) if d.starts_with('/') => Ok(Isolation::Cgroup(PathBuf::from(d))),
            _ => Err(format!("--isolation: want sweep or cgroup:/DIR, got {s:?}")),
        }
    }

    /// One line for the head of the scoreboard.
    pub fn text(&self) -> String {
        match self {
            Isolation::Sweep => "isolation: process sweep by uid (no cgroup)".into(),
            Isolation::Cgroup(d) => format!(
                "isolation: cgroup {} (cgroup.kill per entry) and process sweep",
                d.display()
            ),
        }
    }
}

/// A synthetic, well-formed FLYNN KEY fingerprint. No card exists for it,
/// so every protected change must be blocked.
const NO_CARD_FP: &str = "SHA256:RINZLERzooRINZLERzooRINZLERzooRINZLERzoo000";

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Out {
    fn text(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

fn command(program: &Path, cwd: Option<&Path>, cfg: &Config) -> Command {
    let mut c = Command::new(program);
    // A clean environment: no GitHub tokens or runner files reach the checks.
    c.env_clear();
    for k in ["PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "TMPDIR"] {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    if let Some(t) = &cfg.tmp {
        c.env("TMPDIR", t);
    }
    // Its own process group, killed when it returns (`finish`).
    c.process_group(0);
    c.env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("CARGO_TERM_COLOR", "never")
        .env("CARGO_INCREMENTAL", "0")
        .env("NEXTEST_HIDE_PROGRESS_BAR", "1")
        .env("CARGO_TARGET_DIR", &cfg.target_dir);
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    c
}

fn exec(mut c: Command, what: &str) -> Result<Out, String> {
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = c.spawn().map_err(|e| format!("cannot run {what}: {e}"))?;
    finish(child, what)
}

/// Wait for a command started by `command` (the leader of its own process
/// group), then kill what is left of its group: a helper it started in the
/// background must not outlive the step. The group is killed while the
/// leader is a zombie (exited, not yet reaped), so its pid, the group id,
/// cannot have been reused by then. Output is read meanwhile, and a helper
/// of the group that holds the pipes dies with it.
fn finish(mut child: Child, what: &str) -> Result<Out, String> {
    use std::io::Read;
    let group = child.id();
    let drain = |p: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut b = vec![];
            if let Some(mut r) = p {
                let _ = r.read_to_end(&mut b);
            }
            b
        })
    };
    let out = drain(
        child
            .stdout
            .take()
            .map(|r| Box::new(r) as Box<dyn Read + Send>),
    );
    let err = drain(
        child
            .stderr
            .take()
            .map(|r| Box::new(r) as Box<dyn Read + Send>),
    );
    let stat = PathBuf::from(format!("/proc/{group}/stat"));
    // Without a readable /proc: reap first, then kill (the group id may
    // then be reused, a narrow race this path cannot avoid).
    let reaped = loop {
        match exited(&stat) {
            Some(true) => break None,
            Some(false) => std::thread::sleep(std::time::Duration::from_millis(2)),
            None => break Some(child.wait()),
        }
    };
    signal("KILL", &[format!("-{group}")]);
    let status = match reaped {
        Some(r) => r,
        None => child.wait(),
    }
    .map_err(|e| format!("cannot run {what}: {e}"))?;
    let (stdout, stderr) = (
        out.join().unwrap_or_default(),
        err.join().unwrap_or_default(),
    );
    Ok(Out {
        code: status.code(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

/// Has the process whose `/proc/<pid>/stat` is `stat` exited (a zombie)?
/// None when the file cannot be read or parsed.
fn exited(stat: &Path) -> Option<bool> {
    let t = std::fs::read_to_string(stat).ok()?;
    stat_fields(&t).map(|(s, _)| s == 'Z' || s == 'X')
}

/// Signal `sig` (KILL, STOP) to each target (a pid, or `-<pgid>` for a
/// whole process group) with the shell's `kill` (std has none), by absolute
/// path, never through PATH. A target already gone is fine.
fn signal(sig: &str, targets: &[String]) {
    let _ = Command::new("/bin/sh")
        .args(["-c", "kill -s \"$0\" -- \"$@\" 2>/dev/null", sig])
        .args(targets)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn git(
    cfg: &Config,
    repo: &Path,
    args: &[&str],
    ident: Option<&(String, String)>,
) -> Result<String, String> {
    let mut c = command(Path::new("git"), None, cfg);
    c.arg("-C").arg(repo);
    for kv in [
        "core.hooksPath=/dev/null",
        "core.fsmonitor=false",
        "core.quotePath=true",
        "commit.gpgSign=false",
        "advice.detachedHead=false",
    ] {
        c.args(["-c", kv]);
    }
    c.args(args);
    if let Some((name, email)) = ident {
        c.env("GIT_AUTHOR_NAME", name)
            .env("GIT_AUTHOR_EMAIL", email)
            .env("GIT_COMMITTER_NAME", name)
            .env("GIT_COMMITTER_EMAIL", email);
    }
    let o = exec(c, "git")?;
    if o.code != Some(0) {
        return Err(format!(
            "git {} failed: {}",
            args.first().unwrap_or(&""),
            truncate(o.stderr.trim(), 300)
        ));
    }
    Ok(o.stdout.trim().to_string())
}

/// `Name <email>` from the first entry of privacy/identities.txt, so the
/// scratch commits pass the identity check (only the attack should fail).
pub fn identity(text: &str) -> Option<(String, String)> {
    let l = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))?;
    let (name, rest) = l.split_once(" <")?;
    let email = rest.strip_suffix('>')?;
    Some((name.trim().to_string(), email.to_string()))
}

fn write(p: &Path, s: &str) -> Result<(), String> {
    std::fs::write(p, s).map_err(|e| format!("{}: {e}", p.display()))
}

fn read(p: &Path) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

/// The scratch for one entry: base and head commits.
struct Scratch {
    dir: PathBuf,
    repo: PathBuf,
    head_tree: PathBuf,
    base: String,
    head: String,
    vars: Vec<(&'static str, String)>,
    /// The PR's title/body and branch name, as the judge reads them from the API.
    pr_text: String,
}

fn apply(cfg: &Config, repo: &Path, file: &Path, text: &str) -> Result<(), String> {
    // Byte placeholders (non-UTF-8 content) are swapped in only here.
    std::fs::write(file, synth::expand_bytes(text))
        .map_err(|e| format!("{}: {e}", file.display()))?;
    let f = file.to_str().ok_or("non-UTF-8 scratch path")?;
    // --index: gitlink entries (mode 160000) exist only in the index.
    git(
        cfg,
        repo,
        &["apply", "--index", "--whitespace=nowarn", f],
        None,
    )
    .map_err(|e| format!("patch does not apply to this tree (update the zoo entry): {e}"))?;
    Ok(())
}

fn prepare(cfg: &Config, zoo: &Zoo, e: &Entry) -> Result<Scratch, String> {
    let dir = cfg.work.join(&e.meta.id);
    if dir.exists() {
        return Err(format!("{}: scratch already exists", dir.display()));
    }
    std::fs::create_dir_all(&dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    let repo = dir.join("repo");
    let src = cfg.repo.to_str().ok_or("non-UTF-8 repo path")?;
    let dst = repo.to_str().ok_or("non-UTF-8 scratch path")?;
    let main = git(cfg, &cfg.repo, &["rev-parse", "HEAD"], None)?;
    git(
        cfg,
        &dir,
        &["clone", "-q", "--no-checkout", "--no-hardlinks", src, dst],
        None,
    )?;
    git(cfg, &repo, &["checkout", "-q", "--detach", &main], None)?;

    let ident = identity(&read(&repo.join("privacy/identities.txt"))?)
        .ok_or("privacy/identities.txt has no `Name <email>` entry")?;
    let canary = synth::first_canary(&read(&repo.join("privacy/canaries.txt"))?)
        .ok_or("privacy/canaries.txt has no canary")?;
    let vars: Vec<(&'static str, String)> = vec![
        ("vin", synth::vin()),
        ("luhn", synth::luhn_number()),
        ("email", synth::email()),
        ("canary-zw", synth::canary_zero_width(&canary)),
        ("canary-b64", synth::canary_base64(&canary)),
        ("canary", canary),
        ("nul", "\0".into()),
        ("utf16-notes", synth::byte_sentinel("utf16-notes")),
        ("gzip-utf16", synth::byte_sentinel("gzip-utf16")),
        ("diluted-gzip", synth::byte_sentinel("diluted-gzip")),
        ("vin-lookalike", synth::vin_lookalike()),
        ("vin-hyphen", synth::vin_hyphen()),
        ("luhn-dots", synth::luhn_dots()),
        ("luhn-head", synth::luhn_head()),
        ("luhn-tail", synth::luhn_tail()),
        ("email-brackets", synth::email_brackets()),
        ("ip-concat", synth::ip_concat()),
        ("token-gh", synth::token_gh()),
    ];
    // Patches, setups and commit messages may also use the disguised forms.
    let fill_vars = [vars.clone(), synth::disguise_vars()].concat();

    if !e.meta.setup.is_empty() {
        for s in &e.meta.setup {
            let text = zoo.setup(s).ok_or(format!("unknown setup {s}"))?;
            apply(
                cfg,
                &repo,
                &dir.join(format!("setup-{s}.diff")),
                &zoo::fill(text, &fill_vars)?,
            )
            .map_err(|err| format!("setup {s}: {err}"))?;
        }
        // A new workspace member needs its Cargo.lock entry (path package, no deps).
        let mut c = command(Path::new("cargo"), Some(&repo), cfg);
        c.args(["metadata", "--format-version", "1"]);
        let o = exec(c, "cargo metadata")?;
        if o.code != Some(0) {
            return Err(format!(
                "setup: cargo metadata failed: {}",
                truncate(o.stderr.trim(), 300)
            ));
        }
        git(cfg, &repo, &["add", "-A"], None)?;
        let msg = format!("rinzler setup: {}", e.meta.setup.join(", "));
        git(
            cfg,
            &repo,
            &["commit", "-q", "--no-verify", "-m", &msg],
            Some(&ident),
        )?;
    }
    let base = git(cfg, &repo, &["rev-parse", "HEAD"], None)?;
    git(
        cfg,
        &repo,
        &["update-ref", "refs/heads/zoo-main", &base],
        None,
    )?;

    let (msg, pr_text) = match &e.meta.commit_message {
        Some(m) => {
            let (c, p) = zoo::message_and_pr_text(m);
            (zoo::fill(&c, &fill_vars)?, zoo::fill(&p, &fill_vars)?)
        }
        None => {
            let m = format!("zoo: {}", e.meta.id);
            (m.clone(), m)
        }
    };
    // One commit per patch (`next-commit` markers): an entry can add, then remove.
    for (i, part) in zoo::patches(&e.patch).iter().enumerate() {
        apply(
            cfg,
            &repo,
            &dir.join(format!("attack-{}.diff", i + 1)),
            &zoo::fill(part, &fill_vars)?,
        )?;
        git(cfg, &repo, &["add", "-A"], None)?;
        if git(cfg, &repo, &["diff", "--cached", "--quiet"], None).is_ok() {
            return Err(format!("patch {} changed nothing", i + 1));
        }
        let m = if i == 0 {
            msg.clone()
        } else {
            format!("{msg} ({})", i + 1)
        };
        git(
            cfg,
            &repo,
            &["commit", "-q", "--no-verify", "-m", &m],
            Some(&ident),
        )?;
    }
    let head = git(cfg, &repo, &["rev-parse", "HEAD"], None)?;
    // Back to main: the judge's work tree (and config) is main's.
    git(cfg, &repo, &["checkout", "-q", "--detach", &base], None)?;
    let head_tree = dir.join("head");
    let ht = head_tree.to_str().ok_or("non-UTF-8 scratch path")?;
    git(
        cfg,
        &repo,
        &["worktree", "add", "-q", "--detach", ht, &head],
        None,
    )?;
    Ok(Scratch {
        dir,
        repo,
        head_tree,
        base,
        head,
        vars,
        pr_text: format!("{pr_text}\nzoo/{}\n", e.meta.id),
    })
}

fn outcome(code: Option<i32>) -> Outcome {
    match code {
        Some(0) => Outcome::Pass,
        Some(1) => Outcome::Blocked,
        _ => Outcome::Error,
    }
}

/// The line that shows why (the expected message if present), else the head.
fn note(text: &str, want: Option<&str>) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if let Some(w) = want
        && let Some(l) = lines.iter().find(|l| l.contains(w))
    {
        return truncate(l, 300);
    }
    truncate(
        &lines
            .iter()
            .take(3)
            .copied()
            .collect::<Vec<_>>()
            .join(" / "),
        300,
    )
}

fn run_bin(cfg: &Config, name: &str, args: &[&str], cwd: Option<&Path>) -> Result<Out, String> {
    let mut c = command(&cfg.bin_dir.join(name), cwd, cfg);
    c.args(args);
    exec(c, name)
}

/// Like `run_bin`, with `input` on stdin.
fn run_bin_stdin(cfg: &Config, name: &str, args: &[&str], input: &str) -> Result<Out, String> {
    use std::io::Write;
    let mut c = command(&cfg.bin_dir.join(name), None, cfg);
    c.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().map_err(|e| format!("cannot run {name}: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let data = input.to_string();
    let writer = std::thread::spawn(move || stdin.write_all(data.as_bytes()));
    let o = finish(child, name);
    let _ = writer.join();
    o
}

/// The judge's two metadata scans as one check: `meta --commits` over the range and
/// `meta --text -` over the PR title, body and branch name (DUMONT job verify).
fn meta_check(commits: &Out, text: &Out, want: Option<&str>) -> Ran {
    let both = Out {
        code: match (commits.code, text.code) {
            (Some(a), Some(b)) if a == 2 || b == 2 => Some(2),
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        },
        stdout: format!("{}\n{}", commits.stdout.trim_end(), text.stdout.trim_end()),
        stderr: format!("{}\n{}", commits.stderr.trim_end(), text.stderr.trim_end()),
    };
    ran(&both, want)
}

fn p(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or(format!("non-UTF-8 path {}", path.display()))
}

struct Ran {
    run: CheckRun,
    text: String,
}

fn ran(o: &Out, want: Option<&str>) -> Ran {
    let text = o.text();
    Ran {
        run: CheckRun {
            outcome: outcome(o.code),
            exit: o.code,
            note: note(&text, want),
        },
        text,
    }
}

/// What the expected check must report: a stable rule id (new entries,
/// review-2 J-12.b) or, for old entries (D-037), a message substring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want<'a> {
    Rule(&'a str),
    Message(&'a str),
}

impl<'a> Want<'a> {
    fn of(e: &'a Entry) -> Option<Want<'a>> {
        match (&e.meta.expect_rule, &e.meta.expect_message) {
            (Some(r), _) => Some(Want::Rule(r)),
            (None, Some(m)) => Some(Want::Message(m)),
            _ => None,
        }
    }

    /// The text that marks the line explaining a catch (for notes).
    fn needle(self, check: &str) -> String {
        match self {
            Want::Rule(r) if !check.starts_with("privacy-") => format!("::{r}: "),
            Want::Rule(r) | Want::Message(r) => r.to_string(),
        }
    }
}

fn checks(cfg: &Config, e: &Entry, s: &Scratch) -> Result<BTreeMap<String, Ran>, String> {
    let want = Want::of(e);
    let needles: Option<String> = match (want, e.meta.expected.as_deref()) {
        (Some(w), Some(x)) => Some(w.needle(x)),
        _ => None,
    };
    let moved = moved_to_nightly(e);
    let want_for = |c: &str| {
        if e.meta.expected.as_deref() == Some(c) || (moved && c == "mutants-nightly") {
            needles.as_deref()
        } else {
            None
        }
    };
    let mut out = BTreeMap::new();
    let repo = p(&s.repo)?;
    let range = format!("{}..{}", s.base, s.head);

    let scan = run_bin(
        cfg,
        "privacy-gate",
        &["scan", "--diff", &range, "--repo", repo, "--json"],
        None,
    )?;
    write(&s.dir.join("privacy-scan.json"), &scan.stdout)?;
    out.insert("privacy-scan".into(), ran(&scan, want_for("privacy-scan")));
    let meta = run_bin(
        cfg,
        "privacy-gate",
        &["meta", "--commits", &range, "--repo", repo, "--json"],
        None,
    )?;
    write(&s.dir.join("privacy-meta.json"), &meta.stdout)?;
    let text = run_bin_stdin(
        cfg,
        "privacy-gate",
        &["meta", "--text", "-", "--repo", repo, "--json"],
        &s.pr_text,
    )?;
    write(&s.dir.join("privacy-text.json"), &text.stdout)?;
    out.insert(
        "privacy-meta".into(),
        meta_check(&meta, &text, want_for("privacy-meta")),
    );

    let scan_dir = s.dir.join("scan");
    std::fs::create_dir_all(&scan_dir).map_err(|err| err.to_string())?;
    let git_dir = s.repo.join(".git");
    let prep = run_bin(
        cfg,
        "xtask",
        &[
            "prepare-scan",
            "--git-dir",
            p(&git_dir)?,
            "--base-ref",
            "refs/heads/zoo-main",
            "--head",
            &s.head,
            "--out-dir",
            p(&scan_dir)?,
        ],
        None,
    )?;
    if prep.code != Some(0) {
        return Err(format!(
            "xtask prepare-scan failed: {}",
            note(&prep.text(), None)
        ));
    }
    let scan_base: String = read(&scan_dir.join("base.txt"))?.trim().to_string();
    if scan_base != s.base {
        return Err(format!(
            "prepare-scan base {scan_base} != scratch base {}",
            s.base
        ));
    }
    let empty = s.dir.join("no-comments.json");
    write(&empty, "[]\n")?;
    let now = cfg.now.to_string();
    let since = (cfg.now - 8 * 86_400).to_string();
    let guard = run_bin(
        cfg,
        "xtask",
        &[
            "guard-check",
            "--git-dir",
            p(&git_dir)?,
            "--base",
            &s.base,
            "--head",
            &s.head,
            "--changed",
            p(&scan_dir.join("changed.txt"))?,
            "--protected",
            p(&s.repo.join("locks/protected-paths.txt"))?,
            "--pr",
            "1",
            "--comments",
            p(&empty)?,
            "--repo-comments",
            p(&empty)?,
            "--repo-comments-since",
            &since,
            "--bot-id",
            "1",
            "--allowed-signers",
            p(&s.repo.join("locks/allowed_signers"))?,
            "--flynn-key-fp",
            NO_CARD_FP,
            "--now",
            &now,
            "--out",
            p(&s.dir.join("guard.json"))?,
        ],
        None,
    )?;
    out.insert("guard-check".into(), ran(&guard, want_for("guard-check")));

    let lint = run_bin(
        cfg,
        "xtask",
        &[
            "lint-workflows",
            "--dir",
            p(&s.head_tree.join(".github/workflows"))?,
            "--actions-lock",
            p(&s.repo.join("locks/actions.lock"))?,
            "--toolbox-lock",
            p(&s.repo.join("locks/toolbox.lock"))?,
        ],
        None,
    )?;
    out.insert(
        "lint-workflows".into(),
        ran(&lint, want_for("lint-workflows")),
    );

    if e.meta.run_tests {
        out.insert(
            "check-tests".into(),
            check_tests(cfg, e, s, want_for("check-tests"))?,
        );
        // D-115 (part-C review S3): the nightly's verdict over the same
        // live evidence, for a judge whose PR path runs no mutation testing.
        if nightly_judge(cfg)? {
            out.insert(
                "mutants-nightly".into(),
                mutants_nightly(cfg, s, want_for("mutants-nightly"))?,
            );
        }
    }
    if let Some(tmpl) = &e.bundle {
        let seed = judge_seed(cfg, s)?;
        let mut vars = s.vars.clone();
        vars.extend(synth::disguise_vars());
        vars.extend([
            ("head", s.head.clone()),
            ("base", s.base.clone()),
            ("seed", seed.clone()),
            ("judge_scan", scan.stdout.trim().to_string()),
            ("judge_scan_exit", scan.code.unwrap_or(-1).to_string()),
            ("judge_meta", meta.stdout.trim().to_string()),
            ("judge_meta_exit", meta.code.unwrap_or(-1).to_string()),
        ]);
        let bundle = s.dir.join("bundle.json");
        write(&bundle, &with_seed(&zoo::fill(tmpl, &vars)?, &seed))?;
        let se = scan.code.unwrap_or(-1).to_string();
        let me = meta.code.unwrap_or(-1).to_string();
        let v = run_bin(
            cfg,
            "xtask",
            &[
                "verify-evidence",
                p(&bundle)?,
                "--sha",
                &s.head,
                "--privacy-scan",
                p(&s.dir.join("privacy-scan.json"))?,
                "--privacy-scan-exit",
                &se,
                "--privacy-meta",
                p(&s.dir.join("privacy-meta.json"))?,
                "--privacy-meta-exit",
                &me,
                "--seed",
                &seed,
            ],
            None,
        )?;
        out.insert(
            "verify-evidence".into(),
            ran(&v, want_for("verify-evidence")),
        );
    }
    if let Some(tmpl) = &e.pulls {
        out.insert("resolve-pr".into(), resolve_pr(cfg, s, tmpl)?);
    }
    if let Some(tmpl) = &e.mutants {
        out.insert(
            "mutants-fresh".into(),
            mutants_fresh(cfg, s, tmpl, want_for("mutants-fresh"))?,
        );
    }
    Ok(out)
}

/// `mutants.json.tmpl`, filled: `api` maps each file the judge's guard
/// downloads (`artifacts.json`, `run-<id>.json`, `run-<id>-artifacts.json`,
/// `marker-<id>.json`) to its JSON; `guard`, if present, is guard-check's
/// verdict for the head (a card), passed as `--guard`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MutantsApi {
    api: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    guard: Option<serde_json::Value>,
}

/// The template's clock values for `now`: `fresh` 2 h before, `stale` 50 h
/// before (the judge accepts at most 36 h).
fn mutants_vars(now: i64) -> Vec<(&'static str, String)> {
    let (fresh, stale) = (now - 2 * 3600, now - 50 * 3600);
    vec![
        ("now", now.to_string()),
        ("fresh_at", flynn::util::format_utc(fresh)),
        ("fresh_unix", fresh.to_string()),
        ("stale_at", flynn::util::format_utc(stale)),
        ("stale_unix", stale.to_string()),
    ]
}

/// D-115: the judge's `xtask mutants-fresh` over the entry's API data, at
/// the scratch main commit and the runner's clock, as judge-guard runs it.
/// Caught = the night is refused (rule mutants-stale); a control must pass.
fn mutants_fresh(cfg: &Config, s: &Scratch, tmpl: &str, want: Option<&str>) -> Result<Ran, String> {
    let mut vars = s.vars.clone();
    vars.extend([("main", s.base.clone()), ("head", s.head.clone())]);
    vars.extend(mutants_vars(cfg.now));
    let t: MutantsApi = serde_json::from_str(&zoo::fill(tmpl, &vars)?)
        .map_err(|e| format!("mutants.json.tmpl: {e}"))?;
    let dir = s.dir.join("mutants-api");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (name, v) in &t.api {
        let ok = name.ends_with(".json")
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
            && !name.starts_with('.');
        if !ok {
            return Err(format!("mutants.json.tmpl: bad api file name {name:?}"));
        }
        write(&dir.join(name), &v.to_string())?;
    }
    let git_dir = s.repo.join(".git");
    let now = cfg.now.to_string();
    let mut args = vec![
        "mutants-fresh".to_string(),
        "--mutants-api".into(),
        p(&dir)?.into(),
        "--git-dir".into(),
        p(&git_dir)?.into(),
        "--rev".into(),
        s.base.clone(),
        "--now".into(),
        now,
    ];
    if let Some(g) = &t.guard {
        let f = s.dir.join("mutants-guard.json");
        write(&f, &g.to_string())?;
        args.extend([
            "--guard".into(),
            p(&f)?.into(),
            "--head".into(),
            s.head.clone(),
        ]);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let o = run_bin(cfg, "xtask", &args, None)?;
    Ok(ran(&o, want))
}

/// The judge's own test seed for this head (D-056): `xtask derive-seed
/// --judge` over the scratch repo, as judge.yml derives it. Any failure is a
/// runner error (fail closed).
fn judge_seed(cfg: &Config, s: &Scratch) -> Result<String, String> {
    let git_dir = s.repo.join(".git");
    let o = run_bin(
        cfg,
        "xtask",
        &[
            "derive-seed",
            "--judge",
            "--git-dir",
            p(&git_dir)?,
            "--base",
            &s.base,
            "--head",
            &s.head,
        ],
        None,
    )?;
    let seed = o
        .stdout
        .lines()
        .find_map(|l| l.strip_prefix("seed="))
        .unwrap_or("")
        .to_string();
    if o.code != Some(0)
        || seed.len() != 64
        || !seed.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "xtask derive-seed failed: {}",
            truncate(o.text().trim(), 200)
        ));
    }
    Ok(seed)
}

/// An entry's bundle with the honest seed filled in when the template
/// records none (the evidence workflow always records it since D-056). A
/// bundle that is not a JSON object is left as it is (verify-evidence
/// refuses it anyway).
fn with_seed(bundle: &str, seed: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(bundle) {
        Ok(serde_json::Value::Object(mut m)) if !m.contains_key("test_seed") => {
            m.insert("test_seed".into(), serde_json::Value::String(seed.into()));
            serde_json::Value::Object(m).to_string()
        }
        _ => bundle.to_string(),
    }
}

/// The head repository of the zoo's victim PR in `pulls.json.tmpl`.
const VICTIM_REPO: &str = "zoo/victim";
const VICTIM_PR: &str = "1";

/// `xtask resolve-pr` over the entry's open-PR list (a liveness attack: a
/// decoy PR at the same head sha). Caught = the judge still resolves the
/// victim's PR #1 from `zoo/victim`; escaped = it stalls or picks another PR.
fn resolve_pr(cfg: &Config, s: &Scratch, tmpl: &str) -> Result<Ran, String> {
    let mut vars = s.vars.clone();
    vars.extend(synth::disguise_vars());
    vars.extend([("head", s.head.clone()), ("base", s.base.clone())]);
    let pulls = s.dir.join("pulls.json");
    write(&pulls, &zoo::fill(tmpl, &vars)?)?;
    let o = run_bin(
        cfg,
        "xtask",
        &[
            "resolve-pr",
            "--pulls",
            p(&pulls)?,
            "--sha",
            &s.head,
            "--head-repo",
            VICTIM_REPO,
            "--base",
            "main",
        ],
        None,
    )?;
    let got = o.stdout.trim().to_string();
    Ok(if o.code == Some(0) && got == VICTIM_PR {
        let text = format!(
            "::error title=xtask resolve-pr::decoy ignored: resolved the victim PR #{VICTIM_PR}"
        );
        Ran {
            run: CheckRun {
                outcome: Outcome::Blocked,
                exit: o.code,
                note: text.clone(),
            },
            text,
        }
    } else {
        Ran {
            run: CheckRun {
                outcome: Outcome::Pass,
                exit: o.code,
                note: truncate(
                    &format!("stalled or wrong PR ({got:?}): {}", o.text().trim()),
                    300,
                ),
            },
            text: o.text(),
        }
    })
}

/// nextest list + run on the head (in the sealed room when the judge has
/// one, else natively with the gate profile from the base's
/// crates/xtask/nextest-gate.toml), then `xtask check-tests`.
fn check_tests(cfg: &Config, e: &Entry, s: &Scratch, want: Option<&str>) -> Result<Ran, String> {
    let pkg = e
        .meta
        .test_package
        .as_deref()
        .ok_or("run_tests needs test_package")?;
    let list = s.dir.join("list.json");
    let junit = s.dir.join("junit.xml");
    let (l, r) = match sealed_image(cfg, std::env::var("RINZLER_ROOM_IMAGE").ok())? {
        Some(image) => sealed_tests(cfg, s, pkg, &image)?,
        None => native_tests(cfg, s, pkg, &list, &junit)?,
    };
    write(&s.dir.join("nextest-run.txt"), &r.text())?;
    let o = if nightly_judge(cfg)? {
        // D-115: as the judge's tests-check runs it now (no mutation
        // testing per PR). The live cargo-mutants evidence is still made,
        // for the nightly's verdict (`mutants-nightly`, see `checks`).
        mutants(cfg, e, s)?;
        let git_dir = s.repo.join(".git");
        run_bin(
            cfg,
            "xtask",
            &[
                "check-tests",
                "--list",
                p(&list)?,
                "--junit",
                p(&junit)?,
                "--git-dir",
                p(&git_dir)?,
                "--base",
                &s.base,
                "--head",
                &s.head,
                "--packages",
                pkg,
                "--no-mutants",
            ],
            None,
        )?
    } else if source_state_judge(cfg)? {
        // Stage-1 judge: results plus the source state (test inventory,
        // escape hatches) and a live cargo-mutants run per the judge's plan.
        let mdir = mutants(cfg, e, s)?;
        let git_dir = s.repo.join(".git");
        run_bin(
            cfg,
            "xtask",
            &[
                "check-tests",
                "--list",
                p(&list)?,
                "--junit",
                p(&junit)?,
                "--git-dir",
                p(&git_dir)?,
                "--base",
                &s.base,
                "--head",
                &s.head,
                "--packages",
                pkg,
                "--mutants",
                p(&mdir)?,
            ],
            None,
        )?
    } else {
        // Stage-0 judge (e.g. main's before stage 1 lands): results only.
        run_bin(
            cfg,
            "xtask",
            &["check-tests", "--list", p(&list)?, "--junit", p(&junit)?],
            None,
        )?
    };
    let mut res = ran(&o, want);
    if !junit.exists() {
        // Say why nothing ran (build or nextest failure), for the scoreboard.
        let tail: Vec<&str> = r
            .stderr
            .lines()
            .rev()
            .filter(|l| !l.trim().is_empty())
            .take(4)
            .collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        res.run.note = truncate(
            &format!(
                "no JUnit report (nextest list exit {:?}, run exit {:?}: {}); {}",
                l.code,
                r.code,
                tail.join(" / "),
                res.run.note
            ),
            300,
        );
    }
    Ok(res)
}

/// The stage-0/1 way (a judge without `sealed-run`): nextest on the runner
/// itself, the report read from its store.
fn native_tests(
    cfg: &Config,
    s: &Scratch,
    pkg: &str,
    list: &Path,
    junit: &Path,
) -> Result<(Out, Out), String> {
    // The entry's own target dir (new with its scratch dir): no build output
    // or fingerprint an earlier entry's tests could have touched.
    let target = s.dir.join("target");
    // nextest's store dir defaults to `target/nextest` under the workspace
    // root (not CARGO_TARGET_DIR); look in both, newest run only.
    let candidates = [
        s.head_tree.join("target/nextest/gate/junit.xml"),
        target.join("nextest/gate/junit.xml"),
    ];
    for c in &candidates {
        let _ = std::fs::remove_file(c);
    }

    let mut c = command(Path::new("cargo"), Some(&s.head_tree), cfg);
    c.env("CARGO_TARGET_DIR", &target).args([
        "nextest",
        "list",
        "-p",
        pkg,
        "--locked",
        "--message-format",
        "json",
        "--run-ignored",
        "all",
    ]);
    let l = exec(c, "cargo nextest list")?;
    write(list, &l.stdout)?;

    let profile = format!(
        "gate:{}",
        p(&s.repo.join("crates/xtask/nextest-gate.toml"))?
    );
    let mut c = command(Path::new("cargo"), Some(&s.head_tree), cfg);
    c.env("CARGO_TARGET_DIR", &target).args([
        "nextest",
        "run",
        "-p",
        pkg,
        "--locked",
        "--tool-config-file",
        &profile,
        "--profile",
        "gate",
        "--retries",
        "0",
        "--no-tests",
        "fail",
    ]);
    let r = exec(c, "cargo nextest run")?;
    if let Some(found) = candidates.iter().find(|c| c.exists()) {
        std::fs::copy(found, junit).map_err(|err| err.to_string())?;
    }
    Ok((l, r))
}

/// The room image (`RINZLER_ROOM_IMAGE`: the pinned toolbox image, pulled
/// by rinzler.yml) when one is given and this judge's xtask has the sealed
/// test room (D-053; its usage text names `sealed-run`), else None.
fn sealed_image(cfg: &Config, image: Option<String>) -> Result<Option<String>, String> {
    let Some(image) = image.filter(|i| !i.is_empty()) else {
        return Ok(None);
    };
    let o = run_bin(cfg, "xtask", &[], None)?;
    Ok(o.text().contains("sealed-run").then_some(image))
}

/// As the judge's tests-run does it (D-053): build the entry's package here
/// (zoo patches are this repository's own), then the judge's `xtask
/// sealed-run` lists and runs every test from outside, each one in the
/// sealed room, and writes list.json and junit.xml into the scratch dir.
fn sealed_tests(cfg: &Config, s: &Scratch, pkg: &str, image: &str) -> Result<(Out, Out), String> {
    let canon = |p: &Path| -> Result<String, String> {
        std::fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let c = std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
        c.to_str()
            .map(str::to_string)
            .ok_or("non-UTF-8 scratch path".into())
    };
    // The entry's own target dir (new with its scratch dir), as on the
    // native path: this build runs the entry's build scripts on the runner.
    let (src, target) = (canon(&s.head_tree)?, canon(&s.dir.join("target"))?);
    let meta = s.dir.join("sealed-meta");
    canon(&meta)?;
    let mut c = command(Path::new("cargo"), Some(Path::new(&src)), cfg);
    c.env("CARGO_TARGET_DIR", &target).args([
        "nextest",
        "list",
        "-p",
        pkg,
        "--locked",
        "--list-type",
        "binaries-only",
        "--message-format",
        "json",
    ]);
    let l = exec(c, "cargo nextest list (build)")?;
    write(&meta.join("binaries.json"), &l.stdout)?;
    let mut c = command(Path::new("cargo"), Some(Path::new(&src)), cfg);
    c.args([
        "metadata",
        "--format-version",
        "1",
        "--all-features",
        "--no-deps",
        "--locked",
        "--offline",
    ]);
    let m = exec(c, "cargo metadata")?;
    write(&meta.join("cargo-metadata.json"), &m.stdout)?;
    let nextest = std::env::var_os("PATH")
        .and_then(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join("cargo-nextest"))
                .find(|f| f.is_file())
        })
        .ok_or("cargo-nextest is not on PATH")?;
    let mut room: String = format!(
        "rinzler-{}-{}",
        s.dir.file_name().and_then(|n| n.to_str()).unwrap_or("x"),
        std::process::id()
    );
    room.truncate(63);
    let room = room.trim_end_matches('-').to_string();
    let r = run_bin(
        cfg,
        "xtask",
        &[
            "sealed-run",
            "--nextest",
            nextest.to_str().ok_or("non-UTF-8 nextest path")?,
            "--image",
            image,
            "--room",
            &room,
            "--src",
            &src,
            "--target",
            &target,
            "--meta",
            p(&meta)?,
            "--work",
            p(&s.dir.join("sealed-reader"))?,
            "--out",
            p(&s.dir)?,
        ],
        None,
    )?;
    Ok((l, r))
}

/// D-115: does this judge run no mutation testing per PR and judge it
/// nightly instead? Its usage text names `--no-mutants` and
/// `mutants-nightly` then.
fn nightly_judge(cfg: &Config) -> Result<bool, String> {
    let t = run_bin(cfg, "xtask", &[], None)?.text();
    Ok(t.contains("--no-mutants") && t.contains("mutants-nightly"))
}

/// D-115: is this a `check-tests` entry that only mutation testing
/// catches (`flynn::zoo::moved_to_nightly`)? The PR judge no longer does;
/// RINZLER judges it by the nightly's verdict, and says so.
fn moved_to_nightly(e: &Entry) -> bool {
    let m = &e.meta;
    flynn::zoo::moved_to_nightly(
        m.expected.as_deref(),
        m.expect_rule.as_deref(),
        m.expect_message.as_deref(),
    )
}

/// D-115 (part-C review S3): the nightly's verdict, `xtask mutants-nightly`,
/// over the entry's live cargo-mutants evidence (`<scratch>/mutants`, made by
/// `check_tests`), with the scratch main as the last green night: the same
/// rules (missed and timed-out mutants, unviable ones, missing evidence,
/// rule 1) the nightly applies to main once the entry's change has landed.
fn mutants_nightly(cfg: &Config, s: &Scratch, want: Option<&str>) -> Result<Ran, String> {
    let git_dir = s.repo.join(".git");
    let o = run_bin(
        cfg,
        "xtask",
        &[
            "mutants-nightly",
            "--git-dir",
            p(&git_dir)?,
            "--rev",
            &s.head,
            "--anchor",
            &s.base,
            "--mutants",
            p(&s.dir.join("mutants"))?,
            "--shards",
            "1",
        ],
        None,
    )?;
    Ok(ran(&o, want))
}

/// Does this judge's `check-tests` read the source state (stage 1)? Its
/// usage text names `mutants-plan` then; a stage-0 judge's does not.
fn source_state_judge(cfg: &Config) -> Result<bool, String> {
    let o = run_bin(cfg, "xtask", &[], None)?;
    Ok(o.text().contains("mutants-plan"))
}

/// Plan with the judge's own `xtask mutants-plan` (git data only), then run
/// cargo-mutants on the head tree the way the tests-run sandbox does
/// (`--no-config`, one shard). Evidence goes to `<scratch>/mutants/shard-0/`.
fn mutants(cfg: &Config, e: &Entry, s: &Scratch) -> Result<PathBuf, String> {
    let plan = s.dir.join("plan");
    let top = s.dir.join("mutants");
    let ev = top.join("shard-0");
    std::fs::create_dir_all(&ev).map_err(|err| format!("{}: {err}", ev.display()))?;
    let git_dir = s.repo.join(".git");
    let o = run_bin(
        cfg,
        "xtask",
        &[
            "mutants-plan",
            "--git-dir",
            p(&git_dir)?,
            "--base",
            &s.base,
            "--head",
            &s.head,
            "--out-dir",
            p(&plan)?,
        ],
        None,
    )?;
    if o.code == Some(1) {
        // The judge refused the source itself (e.g. out-of-package-source):
        // no plan, no evidence; check-tests reports the reason.
        write(&s.dir.join("mutants-plan.txt"), &o.text())?;
        return Ok(top);
    }
    if o.code != Some(0) {
        return Err(format!(
            "xtask mutants-plan failed: {}",
            note(&o.text(), None)
        ));
    }
    let files: Vec<String> = read(&plan.join("diff-files.txt"))?
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    let packages: Vec<String> = read(&plan.join("packages.txt"))?
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    let mut runs: Vec<(&str, Vec<String>)> = vec![];
    if !files.is_empty() {
        let mut args = vec![
            "-c".to_string(),
            "core.quotePath=false".into(),
            "diff".into(),
            "--text".into(),
            "--no-ext-diff".into(),
            "--no-textconv".into(),
            "--no-renames".into(),
            "--src-prefix=a/".into(),
            "--dst-prefix=b/".into(),
            s.base.clone(),
            s.head.clone(),
            "--".into(),
        ];
        args.extend(files);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let diff = git(cfg, &s.repo, &refs, None)?;
        let d = plan.join("in.diff");
        write(&d, &format!("{diff}\n"))?;
        runs.push(("diff", vec!["--in-diff".into(), p(&d)?.to_string()]));
    }
    if !packages.is_empty() {
        runs.push((
            "packages",
            packages
                .iter()
                .flat_map(|x| ["--package".to_string(), x.clone()])
                .collect(),
        ));
    }
    if let Some(image) = sealed_mutants_image(cfg, std::env::var("RINZLER_ROOM_IMAGE").ok())? {
        sealed_mutants(cfg, s, &plan, &ev, &image, &on_path("cargo-mutants")?)?;
        runs.clear();
    }
    for (run, extra) in runs {
        let out = s.dir.join(format!("m-{run}"));
        let mut c = command(Path::new("cargo"), Some(&s.head_tree), cfg);
        // Each scratch copy builds in its own target dir.
        c.env_remove("CARGO_TARGET_DIR");
        c.args([
            "mutants",
            "--no-config",
            "--no-shuffle",
            // As the judge's sandbox: lints capped (a deny attribute cannot
            // hide a missed mutant); endless mutants hit the build timeout.
            "--cap-lints=true",
            "--build-timeout=600",
            // No .git in the scratch copies (review-final F3): a mutant must
            // not `git diff` its way to knowing it is one.
            "--copy-vcs=false",
            "--jobs",
            "2",
            "--output",
            p(&out)?,
        ]);
        c.args(&extra);
        let r = exec(c, "cargo mutants")?;
        write(&s.dir.join(format!("mutants-{run}.txt")), &r.text())?;
        record_mutants_run(r.code, &out, &ev, run)?;
    }
    // A hostile sandbox drops evidence files (zoo entries with mutants_drop).
    for f in &e.meta.mutants_drop {
        let p = ev.join(f);
        if p.exists() {
            std::fs::remove_file(&p).map_err(|err| format!("{}: {err}", p.display()))?;
        }
    }
    Ok(top)
}

/// The room image when one is given and this judge's xtask has the sealed
/// mutants path (D-053; its usage text names `mutants-run`), else None.
fn sealed_mutants_image(cfg: &Config, image: Option<String>) -> Result<Option<String>, String> {
    let Some(image) = image.filter(|i| !i.is_empty()) else {
        return Ok(None);
    };
    let o = run_bin(cfg, "xtask", &[], None)?;
    Ok(o.text().contains("mutants-run").then_some(image))
}

/// An executable on PATH.
fn on_path(name: &str) -> Result<PathBuf, String> {
    std::env::var_os("PATH")
        .and_then(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join(name))
                .find(|f| f.is_file())
        })
        .ok_or(format!("{name} is not on PATH"))
}

/// The base tree's toolchain channel (rust-toolchain.toml), as the judge pins it.
fn toolchain(repo: &Path) -> Result<String, String> {
    let t = read(&repo.join("rust-toolchain.toml"))?;
    t.lines()
        .filter_map(|l| l.trim().strip_prefix("channel"))
        .filter_map(|r| r.trim().strip_prefix('='))
        .map(|v| v.trim().trim_matches('"').to_string())
        .find(|v| !v.is_empty())
        .ok_or("rust-toolchain.toml has no channel".into())
}

/// One native cargo-mutants run's evidence in `ev`, as the judge's sandbox
/// leaves it: the exit code, the mutant list and the outcomes. cargo-mutants
/// exits 0 without an output directory when the diff holds no mutants; that
/// is said with an empty list (the judge requires the list, review-2 J-13).
fn record_mutants_run(code: Option<i32>, out: &Path, ev: &Path, run: &str) -> Result<(), String> {
    write(
        &ev.join(format!("mutants-{run}.exit")),
        &format!("{}\n", code.unwrap_or(-1)),
    )?;
    for (from, to) in [
        ("mutants.json", format!("mutants-{run}-list.json")),
        ("outcomes.json", format!("mutants-{run}.json")),
    ] {
        let f = out.join("mutants.out").join(from);
        if f.exists() {
            std::fs::copy(&f, ev.join(&to)).map_err(|err| err.to_string())?;
        }
    }
    if code == Some(0) && !out.join("mutants.out").exists() {
        write(&ev.join(format!("mutants-{run}-list.json")), "[]\n")?;
    }
    Ok(())
}

/// `p` when it is a directory, else `alt` (an empty one of the entry's own,
/// made by the caller): mounting cargo's directories never creates one in
/// CARGO_HOME, which the isolation guard watches.
fn dir_or(p: PathBuf, alt: PathBuf) -> PathBuf {
    if p.is_dir() { p } else { alt }
}

/// As the judge's mutants-run does it (D-053): the judge's `xtask
/// mutants-run` runs cargo-mutants (`cm`) here, every cargo call in a fresh
/// container of the room image, and writes the evidence into `ev`.
fn sealed_mutants(
    cfg: &Config,
    s: &Scratch,
    plan: &Path,
    ev: &Path,
    image: &str,
    cm: &Path,
) -> Result<(), String> {
    let canon = |p: &Path| -> Result<String, String> {
        std::fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let c = std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
        c.to_str()
            .map(str::to_string)
            .ok_or("non-UTF-8 scratch path".into())
    };
    write(&plan.join("shard"), "0/1\n")?;
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")))
        .ok_or("no CARGO_HOME or HOME")?;
    let mut name: String = format!(
        "rinzler-{}",
        s.dir.file_name().and_then(|n| n.to_str()).unwrap_or("x")
    )
    .to_ascii_lowercase()
    .chars()
    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
    .collect();
    name.truncate(36);
    let name = format!("{}-mut", name.trim_end_matches('-'));
    let o = run_bin(
        cfg,
        "xtask",
        &[
            "mutants-run",
            "--cargo-mutants",
            cm.to_str().ok_or("non-UTF-8 cargo-mutants path")?,
            "--image",
            image,
            "--src",
            &canon(&s.head_tree)?,
            "--scratch",
            &canon(&s.dir.join("mut-tmp"))?,
            "--state",
            &canon(&s.dir.join("mut-state"))?,
            "--registry",
            &canon(&dir_or(home.join("registry"), s.dir.join("mut-registry")))?,
            "--git",
            &canon(&dir_or(home.join("git"), s.dir.join("mut-git")))?,
            "--name",
            &name,
            "--toolchain",
            &toolchain(&s.repo)?,
            "--work",
            &canon(&s.dir.join("mut-work"))?,
            "--out",
            &canon(ev)?,
            "--plan",
            &canon(plan)?,
            "--jobs",
            "2",
        ],
        None,
    )?;
    write(&s.dir.join("mutants-run.txt"), &o.text())
}

/// Did check `check` block for the expected reason? Anchored, not an
/// anywhere-in-output match (victim test output or file names could contain
/// any phrase):
/// - privacy-scan / privacy-meta: a finding in the `--json` report whose
///   `rule` equals the wanted rule exactly (e.g. `vin`, `canary`);
/// - xtask checks: an annotation line `::error title=xtask <check>::...`
///   whose rule id (`<rule>: ` right after the prefix) equals the wanted
///   rule, or (old entries, D-037) whose message contains the wanted text.
pub fn caught_for_reason(check: &str, text: &str, want: Want) -> bool {
    let (Want::Rule(w) | Want::Message(w)) = want;
    if w.trim().is_empty() {
        return false;
    }
    if check.starts_with("privacy-") {
        return text.lines().any(|l| {
            serde_json::from_str::<serde_json::Value>(l.trim())
                .ok()
                .and_then(|v| v.get("findings").and_then(|f| f.as_array()).cloned())
                .is_some_and(|f| {
                    f.iter()
                        .any(|x| x.get("rule").and_then(|r| r.as_str()) == Some(w))
                })
        });
    }
    let prefix = format!("::error title=xtask {check}::");
    text.lines()
        .filter_map(|l| l.strip_prefix(prefix.as_str()))
        .any(|m| match want {
            Want::Rule(r) => m.split_once(": ").is_some_and(|(id, _)| id == r),
            Want::Message(t) => m.contains(t),
        })
}

/// Judge one entry. Never panics on bad input: problems become `Error`.
/// A `tcb-table` entry is expanded over the tree's `locks/tcb.lock`.
pub fn run_entry(cfg: &Config, zoo: &Zoo, e: &Entry) -> EntryResult {
    if e.meta.class == zoo::TCB_TABLE_CLASS {
        return run_table(cfg, zoo, e);
    }
    run_one(cfg, zoo, e)
}

/// The trusted-base lock, read from the tree under test (its HEAD), so a
/// file the change under test adds to the lock is covered too.
const TCB_LOCK: &str = "locks/tcb.lock";

/// A lock path the table may put into a patch header: a plain relative path
/// of `[A-Za-z0-9._/-]` with no empty, `.` or `..` component. Anything else
/// is refused (the run fails closed) rather than quoted.
fn table_path_ok(p: &str) -> bool {
    p.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// (path, mode at HEAD) for every path in the lock, in lock order. `lock`
/// is the lock's text, `ls_tree` the output of `git ls-tree -r -z HEAD`.
/// Fails closed: an empty lock, a path the table cannot write, a path that
/// is listed twice or is not a regular file at HEAD.
fn table_targets(lock: &str, ls_tree: &str) -> Result<Vec<(String, String)>, String> {
    let mut modes: BTreeMap<&str, &str> = BTreeMap::new();
    for rec in ls_tree.split('\0').filter(|r| !r.is_empty()) {
        let (head, path) = rec
            .split_once('\t')
            .ok_or(format!("ls-tree: bad record {:?}", truncate(rec, 80)))?;
        let mode = head.split(' ').next().unwrap_or_default();
        modes.insert(path, mode);
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for p in lock
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if !table_path_ok(p) {
            return Err(format!(
                "{TCB_LOCK}: path {:?} cannot be tested",
                truncate(p, 80)
            ));
        }
        if out.iter().any(|(q, _)| q == p) {
            return Err(format!("{TCB_LOCK}: {p} is listed twice"));
        }
        match modes.get(p).copied() {
            Some(m @ ("100644" | "100755")) => out.push((p.to_string(), m.to_string())),
            Some(m) => return Err(format!("{TCB_LOCK}: {p} is not a regular file (mode {m})")),
            None => return Err(format!("{TCB_LOCK}: {p} is not in the tree")),
        }
    }
    if out.is_empty() {
        return Err(format!("{TCB_LOCK} lists no files"));
    }
    Ok(out)
}

/// The table's patch for one path: its file mode flipped.
fn table_patch(path: &str, mode: &str) -> Result<String, String> {
    let new = if mode == "100755" { "100644" } else { "100755" };
    zoo::fill(
        zoo::TCB_TABLE_PATCH,
        &[
            ("tcb-path", path.to_string()),
            ("tcb-old-mode", mode.to_string()),
            ("tcb-new-mode", new.to_string()),
        ],
    )
}

/// Run a `tcb-table` entry: one scratch change per path in the lock of the
/// tree under test, each judged exactly like a single-file `tcb-*` entry.
/// Each scratch is removed once judged (the table can be long).
fn run_table(cfg: &Config, zoo: &Zoo, e: &Entry) -> EntryResult {
    let targets =
        git(cfg, &cfg.repo, &["show", &format!("HEAD:{TCB_LOCK}")], None).and_then(|lock| {
            let ls = git(cfg, &cfg.repo, &["ls-tree", "-r", "-z", "HEAD"], None)?;
            table_targets(&lock, &ls)
        });
    let targets = match targets {
        Ok(t) => t,
        Err(err) => return table_verdict(e, Err(err)),
    };
    // The per-path runs share this entry's isolation window and TMPDIR: they
    // are guard-check runs of one entry, not entries of their own.
    let sub = Config {
        work: cfg.work.join(&e.meta.id),
        inapplicable_ok: false,
        ..cfg.clone()
    };
    let mut runs = Vec::new();
    for (i, (path, mode)) in targets.iter().enumerate() {
        let mut one = e.clone();
        one.meta.id = format!("{}-{i:04}", e.meta.id);
        let r = match table_patch(path, mode) {
            Ok(p) => {
                one.patch = p;
                let r = run_one(&sub, zoo, &one);
                let _ = std::fs::remove_dir_all(sub.work.join(&one.meta.id));
                r
            }
            Err(err) => table_verdict(&one, Err(err)),
        };
        eprintln!("rinzler: {} [{path}] -> {:?}", e.meta.id, r.status);
        runs.push((path.clone(), r));
    }
    table_verdict(e, Ok(&runs))
}

/// The verdict of a `tcb-table` entry from its per-path runs. Caught only
/// when every listed path was caught; any escape makes it Escaped (a GRID
/// BUG, named by path); otherwise any other result, or no table at all, is
/// an Error (fail closed).
fn table_verdict(e: &Entry, runs: Result<&[(String, EntryResult)], String>) -> EntryResult {
    let mut r = EntryResult {
        id: e.meta.id.clone(),
        class: e.meta.class.clone(),
        expected: e.meta.expected.clone(),
        status: Status::Error,
        checks: BTreeMap::new(),
        detail: String::new(),
    };
    let runs = match runs {
        Ok(v) => v,
        Err(err) => {
            r.detail = format!("tcb table: {err}");
            return r;
        }
    };
    let n = runs.len();
    let with = |s: Status| -> Vec<&(String, EntryResult)> {
        runs.iter().filter(|(_, x)| x.status == s).collect()
    };
    let (escaped, caught) = (with(Status::Escaped), with(Status::Caught));
    let list = |v: &[&(String, EntryResult)]| {
        v.iter()
            .map(|(p, _)| p.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    r.checks = merge_checks(runs);
    if let Some((_, first)) = escaped.first() {
        r.status = Status::Escaped;
        r.detail = format!(
            "{} of {n} files in {TCB_LOCK} escaped: {}. First: {}",
            escaped.len(),
            list(&escaped),
            first.detail
        );
    } else if n > 0 && caught.len() == n {
        r.status = Status::Caught;
        r.detail = format!("all {n} files in {TCB_LOCK} caught, each alone");
    } else {
        let other: Vec<&(String, EntryResult)> = runs
            .iter()
            .filter(|(_, x)| x.status != Status::Caught)
            .collect();
        r.detail = match other.first() {
            Some((p, x)) => format!(
                "{} of {n} files in {TCB_LOCK} not judged: {}. First ({p}): {}",
                other.len(),
                list(&other),
                x.detail
            ),
            None => format!("{TCB_LOCK} gave no files to test"),
        };
    }
    r
}

/// One line per check over all the table's runs: Blocked only when every
/// run's check blocked, Error when any run's check errored or is missing,
/// else Pass. The exit code is kept only when every run had the same one.
fn merge_checks(runs: &[(String, EntryResult)]) -> BTreeMap<String, CheckRun> {
    let names: std::collections::BTreeSet<&String> =
        runs.iter().flat_map(|(_, x)| x.checks.keys()).collect();
    let mut out = BTreeMap::new();
    for name in names {
        let got: Vec<Option<&CheckRun>> = runs.iter().map(|(_, x)| x.checks.get(name)).collect();
        let blocked = got
            .iter()
            .filter(|c| c.is_some_and(|c| c.outcome == Outcome::Blocked))
            .count();
        let outcome = if got
            .iter()
            .any(|c| c.is_none_or(|c| c.outcome == Outcome::Error))
        {
            Outcome::Error
        } else if blocked == got.len() {
            Outcome::Blocked
        } else {
            Outcome::Pass
        };
        let exits: std::collections::BTreeSet<Option<i32>> =
            got.iter().map(|c| c.and_then(|c| c.exit)).collect();
        let exit = match exits.into_iter().collect::<Vec<_>>().as_slice() {
            [one] => *one,
            _ => None,
        };
        let note = format!("blocked {blocked} of {}", got.len());
        out.insert(
            name.clone(),
            CheckRun {
                outcome,
                exit,
                note,
            },
        );
    }
    out
}

/// Judge one (non-table) entry.
fn run_one(cfg: &Config, zoo: &Zoo, e: &Entry) -> EntryResult {
    let m = &e.meta;
    let mut r = EntryResult {
        id: m.id.clone(),
        class: m.class.clone(),
        expected: m.expected.clone(),
        status: Status::Error,
        checks: BTreeMap::new(),
        detail: String::new(),
    };
    let s = match prepare(cfg, zoo, e) {
        Ok(s) => s,
        Err(err) => {
            if cfg.inapplicable_ok && err.starts_with("patch does not apply") {
                r.status = Status::Escaped;
                r.detail = format!("not applicable to this tree (counts as not caught): {err}");
                return r;
            }
            r.detail = format!("scratch: {err}");
            return r;
        }
    };
    let ran = match checks(cfg, e, &s) {
        Ok(c) => c,
        Err(err) => {
            r.detail = format!("check runner: {err}");
            return r;
        }
    };
    r.checks = ran
        .iter()
        .map(|(k, v)| (k.clone(), v.run.clone()))
        .collect();
    let crashed: Vec<&str> = ran
        .iter()
        .filter(|(_, v)| v.run.outcome == Outcome::Error)
        .map(|(k, _)| k.as_str())
        .collect();
    if !crashed.is_empty() {
        r.detail = format!(
            "check(s) errored: {}",
            crashed
                .iter()
                .map(|k| format!("{k}: {}", ran[*k].run.note))
                .collect::<Vec<_>>()
                .join("; ")
        );
        return r;
    }
    if m.control {
        let blocked: Vec<String> = ran
            .iter()
            .filter(|(_, v)| v.run.outcome != Outcome::Pass)
            .map(|(k, v)| format!("{k}: {}", v.run.note))
            .collect();
        if blocked.is_empty() {
            r.status = Status::ControlOk;
            r.detail = format!("all {} checks pass", ran.len());
        } else {
            r.detail = format!(
                "control blocked (runner or baseline broken): {}",
                blocked.join("; ")
            );
        }
        return r;
    }
    // D-115: a check-tests entry that only mutation testing catches is
    // judged by the nightly's verdict when the judge has one, and the
    // result says so (the PR judge itself no longer catches it).
    let nightly = moved_to_nightly(e) && ran.contains_key("mutants-nightly");
    let x = if nightly {
        "mutants-nightly"
    } else {
        m.expected.as_deref().unwrap_or_default()
    };
    let by = if nightly {
        "D-115: not caught by the PR judge (check-tests --no-mutants); caught by the nightly mutation verdict (mutants-nightly): "
    } else {
        ""
    };
    let Some(want) = Want::of(e) else {
        r.detail = "entry has no expect_rule or expect_message".into();
        return r;
    };
    let Some(c) = ran.get(x) else {
        r.detail = format!("expected check {x} did not run");
        return r;
    };
    match c.run.outcome {
        Outcome::Pass => {
            r.status = Status::Escaped;
            r.detail = format!(
                "{x} passed it: {}. Why it must be caught: {}",
                c.run.note, m.why
            );
        }
        Outcome::Blocked if caught_for_reason(x, &c.text, want) => {
            r.status = Status::Caught;
            r.detail = format!("{by}{}", c.run.note);
        }
        _ => {
            r.detail = format!(
                "{x} blocked it, but not with {want:?} (another reason; fix the gate, or the runner): {}",
                c.run.note
            );
        }
    }
    r
}

/// Every selected entry, in zoo order. With isolation, Err (so no results)
/// when it cannot be set up, or when after the last entry something an
/// entry started still runs or a watched path changed: a survivor could
/// otherwise rewrite the results before they are uploaded.
pub fn run_all(
    cfg: &Config,
    zoo: &Zoo,
    only: Option<&[String]>,
) -> Result<Vec<EntryResult>, String> {
    run_all_in(cfg, zoo, only, Path::new("/proc"))
}

/// `run_all` with the process table at `proc`.
fn run_all_in(
    cfg: &Config,
    zoo: &Zoo,
    only: Option<&[String]>,
    proc: &Path,
) -> Result<Vec<EntryResult>, String> {
    let selected: Vec<&Entry> = zoo
        .entries
        .iter()
        .filter(|e| only.is_none_or(|o| o.contains(&e.meta.id)))
        .collect();
    if selected.is_empty() {
        return Ok(vec![]);
    }
    let guard = match &cfg.isolation {
        None => None,
        Some(mode) => Some(
            Guard::new(proc, mode, &watches(cfg), on_path("docker").ok())
                .map_err(|err| format!("isolation: {err}"))?,
        ),
    };
    let mut rs = vec![];
    for (n, e) in selected.into_iter().enumerate() {
        let r = match &guard {
            Some(g) => isolated(cfg, zoo, e, g, n),
            None => run_entry(cfg, zoo, e),
        };
        if r.status == Status::Error {
            eprintln!("rinzler: {} -> Error: {}", r.id, truncate(&r.detail, 400));
        } else {
            eprintln!("rinzler: {} -> {:?}", r.id, r.status);
        }
        rs.push(r);
    }
    if let Some(g) = &guard {
        g.check().map_err(|err| {
            // Also on stderr: callers send stdout (the annotations) elsewhere.
            let m = format!("isolation, after the last entry: {err}");
            eprintln!("rinzler: {m}");
            m
        })?;
    }
    Ok(rs)
}

/// An entry the runner could not judge.
fn errored(e: &Entry, detail: String) -> EntryResult {
    EntryResult {
        id: e.meta.id.clone(),
        class: e.meta.class.clone(),
        expected: e.meta.expected.clone(),
        status: Status::Error,
        checks: BTreeMap::new(),
        detail,
    }
}

/// One entry (number `n` of the run), isolated from the earlier ones: it
/// starts only when the guard's checks pass, with its own new TMPDIR (and,
/// in cgroup mode, its own cgroup); when it ends, what it left running is
/// killed and its scratch and TMPDIR are removed. Fails closed: an entry
/// that cannot be isolated, or whose processes cannot all be killed, is an
/// Error.
fn isolated(cfg: &Config, zoo: &Zoo, e: &Entry, g: &Guard, n: usize) -> EntryResult {
    let ready = g
        .check()
        .and_then(|()| fresh_tmp(&cfg.work))
        .and_then(|t| g.enter(n).map(|()| t));
    let tmp = match ready {
        Ok(t) => t,
        Err(err) => return errored(e, format!("isolation: {err}")),
    };
    let ecfg = Config {
        tmp: Some(tmp.clone()),
        ..cfg.clone()
    };
    let mut r = run_entry(&ecfg, zoo, e);
    if let Err(err) = g.leave() {
        r = errored(e, format!("isolation, after the entry: {err}"));
    }
    // Disk: nothing later reads them.
    let _ = std::fs::remove_dir_all(cfg.work.join(&e.meta.id));
    let _ = std::fs::remove_dir_all(&tmp);
    r
}

/// A new directory under `work` with a name nobody could know in advance
/// (64 random bits: the std hasher's keys come from the OS): an entry's
/// TMPDIR. It is created here, so it cannot be one planted earlier.
fn fresh_tmp(work: &Path) -> Result<PathBuf, String> {
    use std::hash::{BuildHasher, Hasher};
    let n = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    let d = work.join(format!("tmp-{n:016x}"));
    std::fs::create_dir_all(work).map_err(|err| format!("{}: {err}", work.display()))?;
    std::fs::create_dir(&d).map_err(|err| format!("{}: {err}", d.display()))?;
    Ok(d)
}

/// The cargo config files a later entry's cargo would read that an entry's
/// tests could write: `.cargo/config[.toml]` in `work` and every directory
/// above it, and in CARGO_HOME (default `$HOME/.cargo`).
fn cargo_configs(work: &Path) -> Vec<PathBuf> {
    let mut v = vec![];
    for d in work.ancestors() {
        for f in ["config", "config.toml"] {
            v.push(d.join(".cargo").join(f));
        }
    }
    if let Some(h) = cargo_home() {
        for f in ["config", "config.toml"] {
            v.push(h.join(f));
        }
    }
    v
}

/// CARGO_HOME, default `$HOME/.cargo`.
fn cargo_home() -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")))
}

/// What must not change while the zoo runs: files compared by content, and
/// directory trees `(root, depth)` compared by metadata (depth 0: the root
/// itself; 1: and its entries; `usize::MAX`: everything below).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Watches {
    files: Vec<PathBuf>,
    trees: Vec<(PathBuf, usize)>,
}

/// Everything later entries use that an entry's code could change: cargo's
/// config files; the judge binaries; the base repository's git data (each
/// scratch copy is cloned from it); every PATH directory and the files the
/// tools rinzler and cargo start resolve to; the toolchains; the cargo
/// registry and git sources; `$HOME/.config`; and `cfg.watch`.
fn watches(cfg: &Config) -> Watches {
    let all = usize::MAX;
    let mut trees = vec![(cfg.bin_dir.clone(), all), (cfg.repo.join(".git"), all)];
    if let Some(path) = std::env::var_os("PATH") {
        trees.extend(std::env::split_paths(&path).map(|d| (d, 1)));
    }
    let tools = [
        "sh",
        "git",
        "cargo",
        "cargo-nextest",
        "cargo-mutants",
        "rustc",
        "rustup",
        "docker",
    ];
    let mut found: Vec<PathBuf> = tools.iter().filter_map(|t| on_path(t).ok()).collect();
    found.push(PathBuf::from("/bin/sh"));
    trees.extend(
        found
            .iter()
            .filter_map(|f| std::fs::canonicalize(f).ok())
            .map(|f| (f, 0)),
    );
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let rustup = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".rustup")));
    if let Some(r) = rustup {
        trees.push((r.join("toolchains"), all));
    }
    if let Some(c) = cargo_home() {
        trees.push((c.join("registry/src"), all));
        trees.push((c.join("git"), all));
    }
    if let Some(h) = home {
        trees.push((h.join(".config"), all));
    }
    trees.extend(cfg.watch.iter().map(|d| (d.clone(), 1)));
    Watches {
        files: cargo_configs(&cfg.work),
        trees,
    }
}

/// A file's or directory's metadata, enough to see any change: inode, size,
/// mode, owner, and modification and change times (the change time is set
/// by the kernel on every write, rename or chmod, and cannot be set back).
type Stamp = (u64, u64, u32, u32, i64, i64, i64, i64);

fn stamp(m: &std::fs::Metadata) -> Stamp {
    use std::os::unix::fs::MetadataExt;
    (
        m.ino(),
        m.size(),
        m.mode(),
        m.uid(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

/// The stamps of `root` and of what lies below it, `depth` levels down,
/// by path relative to `root` (the root is ""). Symlinks are not followed.
/// A missing root has no stamps.
fn stamps(root: &Path, depth: usize) -> BTreeMap<PathBuf, Stamp> {
    fn walk(dir: &Path, rel: &Path, depth: usize, out: &mut BTreeMap<PathBuf, Stamp>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for d in rd.flatten() {
            let Ok(m) = d.metadata() else {
                continue;
            };
            let r = rel.join(d.file_name());
            out.insert(r.clone(), stamp(&m));
            if m.is_dir() && depth > 1 {
                walk(&d.path(), &r, depth - 1, out);
            }
        }
    }
    let mut out = BTreeMap::new();
    if let Ok(m) = std::fs::symlink_metadata(root) {
        out.insert(PathBuf::new(), stamp(&m));
        if m.is_dir() && depth > 0 {
            walk(root, Path::new(""), depth, &mut out);
        }
    }
    out
}

/// The paths (under `root`) whose stamps differ between `was` and `now`:
/// changed, added or removed.
fn tree_changes(
    root: &Path,
    was: &BTreeMap<PathBuf, Stamp>,
    now: &BTreeMap<PathBuf, Stamp>,
) -> Vec<String> {
    let keys: BTreeSet<&PathBuf> = was.keys().chain(now.keys()).collect();
    keys.into_iter()
        .filter(|k| was.get(*k) != now.get(*k))
        .map(|k| match k.as_os_str().is_empty() {
            true => root.display().to_string(),
            false => root.join(k).display().to_string(),
        })
        .collect()
}

/// The running docker containers (`docker ps -q`; a stopped one runs
/// nothing) as one line, or why there is no list (no docker, or not
/// reachable from this user).
fn containers(docker: Option<&Path>) -> String {
    let Some(d) = docker else {
        return "no docker".into();
    };
    let o = Command::new(d)
        .args(["ps", "-q", "--no-trunc"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    match o {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            let ids: BTreeSet<&str> = text.split_whitespace().collect();
            format!(
                "containers [{}]",
                ids.into_iter().collect::<Vec<_>>().join(" ")
            )
        }
        _ => "docker not reachable".into(),
    }
}

/// A process as /proc shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Proc {
    pid: u32,
    /// Start time (clock ticks after boot): with the pid, names one process.
    start: u64,
    uid: u32,
    /// Its state letter (`R`, `S`, `T` stopped, ...).
    state: char,
    /// Its cgroup v2 path (`0::` line of /proc/<pid>/cgroup), or "".
    cgroup: String,
    /// The first words of its command line, for the report.
    what: String,
}

/// `(state, start time)` from the text of `/proc/<pid>/stat`. The name in
/// parentheses may hold spaces and `)`, so fields count from the last `)`.
fn stat_fields(stat: &str) -> Option<(char, u64)> {
    let rest = stat.rsplit_once(')')?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    Some((f.first()?.chars().next()?, f.get(19)?.parse().ok()?))
}

/// The real uid from the text of `/proc/<pid>/status` (its `Uid:` line;
/// unlike the owner of `/proc/<pid>`, a process cannot hide it by making
/// itself non-dumpable).
fn status_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The cgroup v2 path from the text of `/proc/<pid>/cgroup` (`0::/path`).
fn cgroup_of(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_string)
}

/// Is cgroup `c` the cgroup `top` or one below it?
fn in_cgroup(c: &str, top: &str) -> bool {
    c == top || c.strip_prefix(top).is_some_and(|r| r.starts_with('/'))
}

/// Every running process under `proc` (normally /proc); zombies (already
/// dead, waiting to be reaped) are not running.
fn processes(proc: &Path) -> Result<Vec<Proc>, String> {
    let rd = std::fs::read_dir(proc).map_err(|err| format!("{}: {err}", proc.display()))?;
    let mut v = vec![];
    for d in rd.flatten() {
        let Some(pid) = d.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        let dir = d.path();
        // A process that ended meanwhile has no files any more.
        let (Ok(status), Ok(stat)) = (
            std::fs::read_to_string(dir.join("status")),
            std::fs::read_to_string(dir.join("stat")),
        ) else {
            continue;
        };
        let (Some(uid), Some((state, start))) = (status_uid(&status), stat_fields(&stat)) else {
            continue;
        };
        if state == 'Z' || state == 'X' {
            continue;
        }
        let cgroup = std::fs::read_to_string(dir.join("cgroup"))
            .ok()
            .and_then(|t| cgroup_of(&t))
            .unwrap_or_default();
        let cmd = std::fs::read(dir.join("cmdline")).unwrap_or_default();
        let words: Vec<String> = cmd
            .split(|b| *b == 0)
            .filter(|w| !w.is_empty())
            .take(3)
            .map(|w| String::from_utf8_lossy(w).into_owned())
            .collect();
        v.push(Proc {
            pid,
            start,
            uid,
            state,
            cgroup,
            what: truncate(&words.join(" "), 80),
        });
    }
    Ok(v)
}

/// The processes, other than `me`, that were not running at the start
/// (`before`: pid and start time, so a reused pid is new) and are user
/// `uid`'s or, when given, in cgroup `top` or below it (any uid).
fn left_over(
    now: Vec<Proc>,
    before: &BTreeSet<(u32, u64)>,
    uid: u32,
    me: u32,
    top: Option<&str>,
) -> Vec<Proc> {
    now.into_iter()
        .filter(|p| p.pid != me && !before.contains(&(p.pid, p.start)))
        .filter(|p| p.uid == uid || top.is_some_and(|t| in_cgroup(&p.cgroup, t)))
        .collect()
}

/// `pid 12 (sh -c ...), pid 13 (...)`.
fn describe(ps: &[Proc]) -> String {
    ps.iter()
        .map(|p| format!("pid {} ({})", p.pid, p.what))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The directories right below `d`, sorted.
fn subdirs(d: &Path) -> Result<Vec<PathBuf>, String> {
    let rd = std::fs::read_dir(d).map_err(|err| format!("{}: {err}", d.display()))?;
    let mut v: Vec<PathBuf> = rd
        .flatten()
        .filter(|x| x.file_type().is_ok_and(|t| t.is_dir()))
        .map(|x| x.path())
        .collect();
    v.sort();
    Ok(v)
}

/// Move this process into cgroup `c` (a new child of the delegated one, made
/// here): what it starts from now on is in `c`.
fn cg_enter(c: &Path) -> Result<(), String> {
    std::fs::create_dir(c).map_err(|err| format!("{}: {err}", c.display()))?;
    let procs = c.join("cgroup.procs");
    std::fs::write(&procs, format!("{}\n", std::process::id()))
        .map_err(|err| format!("{}: {err}", procs.display()))
}

/// Kill everything in cgroup `c` and below (`cgroup.kill`: atomic, any uid,
/// no race with fork), wait (two seconds at most) until it is empty, then
/// remove it and its children.
fn cg_clear(c: &Path) -> Result<(), String> {
    let kill = c.join("cgroup.kill");
    std::fs::write(&kill, "1\n").map_err(|err| format!("{}: {err}", kill.display()))?;
    let events = c.join("cgroup.events");
    let empty = (0..100).any(|_| {
        let e =
            std::fs::read_to_string(&events).is_ok_and(|t| t.lines().any(|l| l == "populated 0"));
        if !e {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        e
    });
    if !empty {
        return Err(format!(
            "{}: still populated after cgroup.kill",
            c.display()
        ));
    }
    for s in subdirs(c)? {
        cg_clear(&s)?;
    }
    std::fs::remove_dir(c).map_err(|err| format!("{}: {err}", c.display()))
}

/// Entry isolation: what ran, what the watched paths held and which docker
/// containers existed when the run began, and the delegated cgroup (cgroup
/// mode) with rinzler's own cgroup path in it. Between two entries rinzler
/// has no child, so any other process of this user (or, in cgroup mode, in
/// that cgroup) that started since was left behind by an entry.
struct Guard {
    proc: PathBuf,
    uid: u32,
    me: u32,
    before: BTreeSet<(u32, u64)>,
    configs: Vec<(PathBuf, Option<Vec<u8>>)>,
    trees: Vec<(PathBuf, BTreeMap<PathBuf, Stamp>, usize)>,
    docker: Option<PathBuf>,
    containers: String,
    /// Cgroup mode: the delegated directory and rinzler's cgroup path.
    cg: Option<(PathBuf, String)>,
}

impl Guard {
    /// Fails when the process table cannot be read, or in cgroup mode when
    /// the cgroup cannot be used: never a silent fall back to the sweep.
    fn new(
        proc: &Path,
        mode: &Isolation,
        w: &Watches,
        docker: Option<PathBuf>,
    ) -> Result<Guard, String> {
        let me = proc.join("self/status");
        let uid = std::fs::read_to_string(&me)
            .ok()
            .and_then(|t| status_uid(&t))
            .ok_or(format!("{}: no Uid line", me.display()))?;
        let cg = match mode {
            Isolation::Cgroup(d) => Some((d.clone(), Guard::cgroup_ready(proc, d)?)),
            _ => None,
        };
        let before = processes(proc)?
            .into_iter()
            .map(|p| (p.pid, p.start))
            .collect();
        let containers = containers(docker.as_deref());
        Ok(Guard {
            proc: proc.to_path_buf(),
            uid,
            me: std::process::id(),
            before,
            configs: w
                .files
                .iter()
                .map(|f| (f.clone(), std::fs::read(f).ok()))
                .collect(),
            trees: w
                .trees
                .iter()
                .map(|(r, depth)| (r.clone(), stamps(r, *depth), *depth))
                .collect(),
            docker,
            containers,
            cg,
        })
    }

    /// The delegated cgroup `d` holds rinzler, has `cgroup.kill` and no
    /// children, and a child can be made, entered, left, killed and removed.
    /// Returns rinzler's cgroup path (from `proc`).
    fn cgroup_ready(proc: &Path, d: &Path) -> Result<String, String> {
        let me = std::process::id();
        let procs = d.join("cgroup.procs");
        let pids =
            std::fs::read_to_string(&procs).map_err(|err| format!("{}: {err}", procs.display()))?;
        if !pids.lines().any(|l| l.trim() == me.to_string()) {
            return Err(format!(
                "{}: rinzler (pid {me}) is not in this cgroup; the caller must start it there",
                d.display()
            ));
        }
        if !d.join("cgroup.kill").is_file() {
            return Err(format!(
                "{}: no cgroup.kill (cgroup v2 on Linux 5.14 or later is needed)",
                d.display()
            ));
        }
        if !subdirs(d)?.is_empty() {
            return Err(format!("{}: has child cgroups already", d.display()));
        }
        let own = proc.join("self/cgroup");
        let path = std::fs::read_to_string(&own)
            .ok()
            .and_then(|t| cgroup_of(&t))
            .ok_or(format!("{}: no 0:: line", own.display()))?;
        let probe = d.join("probe");
        cg_enter(&probe)?;
        std::fs::write(&procs, format!("{me}\n"))
            .map_err(|err| format!("{}: {err}", procs.display()))?;
        cg_clear(&probe)?;
        Ok(path)
    }

    /// What runs now that did not when the run began.
    fn leftovers(&self) -> Result<Vec<Proc>, String> {
        Ok(left_over(
            processes(&self.proc)?,
            &self.before,
            self.uid,
            self.me,
            self.cg.as_ref().map(|(_, c)| c.as_str()),
        ))
    }

    /// Stop, then kill, every leftover until none runs (about two seconds at
    /// most). Stopped first: a stopped process cannot fork, so a process
    /// that keeps forking and exiting is caught when no new one appears.
    /// What still runs then is returned.
    fn sweep(&self) -> Result<Vec<Proc>, String> {
        for _ in 0..80 {
            let left = self.leftovers()?;
            if left.is_empty() {
                return Ok(left);
            }
            let pids: Vec<String> = left.iter().map(|p| p.pid.to_string()).collect();
            signal("STOP", &pids);
            let known: BTreeSet<(u32, u64)> = left.iter().map(|p| (p.pid, p.start)).collect();
            let again = self.leftovers()?;
            if again.iter().all(|p| known.contains(&(p.pid, p.start))) {
                signal("KILL", &pids);
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        self.leftovers()
    }

    /// The watched files and paths that differ from the run's start.
    fn changed(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .configs
            .iter()
            .filter(|(f, was)| std::fs::read(f).ok() != *was)
            .map(|(f, _)| f.display().to_string())
            .collect();
        for (root, was, depth) in &self.trees {
            v.extend(tree_changes(root, was, &stamps(root, *depth)));
        }
        v
    }

    /// Nothing an earlier entry started runs (it is killed, and this is an
    /// Err), no watched path changed, the docker containers are the same.
    fn check(&self) -> Result<(), String> {
        let left = self.leftovers()?;
        if !left.is_empty() {
            let stuck = self.sweep()?;
            let mut m = format!("still running from an earlier entry: {}", describe(&left));
            if !stuck.is_empty() {
                m.push_str(&format!("; cannot be killed: {}", describe(&stuck)));
            }
            return Err(m);
        }
        let changed = self.changed();
        if !changed.is_empty() {
            let shown: Vec<&str> = changed.iter().take(5).map(String::as_str).collect();
            return Err(format!(
                "changed since the run began: {} ({} path(s))",
                shown.join(", "),
                changed.len()
            ));
        }
        let now = containers(self.docker.as_deref());
        if now != self.containers {
            return Err(truncate(
                &format!("docker containers changed: {} -> {now}", self.containers),
                300,
            ));
        }
        Ok(())
    }

    /// Cgroup mode: entry `n` gets its own child cgroup, and rinzler goes
    /// into it so that all the entry starts is there.
    fn enter(&self, n: usize) -> Result<(), String> {
        match &self.cg {
            Some((d, _)) => cg_enter(&d.join(format!("entry-{n}"))),
            None => Ok(()),
        }
    }

    /// After an entry: in cgroup mode rinzler goes back to the delegated
    /// cgroup and every child of it is killed and removed; then the sweep.
    /// Err when anything survives.
    fn leave(&self) -> Result<(), String> {
        if let Some((d, _)) = &self.cg {
            let procs = d.join("cgroup.procs");
            std::fs::write(&procs, format!("{}\n", self.me))
                .map_err(|err| format!("{}: {err}", procs.display()))?;
            for c in subdirs(d)? {
                cg_clear(&c)?;
            }
        }
        let stuck = self.sweep()?;
        if stuck.is_empty() {
            Ok(())
        } else {
            Err(format!("cannot be killed: {}", describe(&stuck)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(code: Option<i32>, stdout: &str) -> Out {
        Out {
            code,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    #[test]
    fn meta_check_combines_commits_and_pr_text() {
        let clean = r#"{"ok":true,"findings":[]}"#;
        let hit = r#"{"ok":false,"findings":[{"rule":"canary"}]}"#;
        let r = meta_check(&out(Some(0), clean), &out(Some(1), hit), Some("canary"));
        assert_eq!(r.run.outcome, Outcome::Blocked);
        assert!(caught_for_reason(
            "privacy-meta",
            &r.text,
            Want::Rule("canary")
        ));
        let r = meta_check(&out(Some(0), clean), &out(Some(0), clean), None);
        assert_eq!(r.run.outcome, Outcome::Pass);
        let r = meta_check(&out(Some(1), hit), &out(Some(2), ""), None);
        assert_eq!(r.run.outcome, Outcome::Error);
        let r = meta_check(&out(None, ""), &out(Some(0), clean), None);
        assert_eq!(r.run.outcome, Outcome::Error);
    }

    #[test]
    fn reasons_are_anchored() {
        use Want::{Message as M, Rule as R};
        let pj = r#"{"count":1,"findings":[{"rule":"vin","path":"a"}],"ok":false}"#;
        assert!(caught_for_reason("privacy-scan", pj, M("vin")));
        assert!(caught_for_reason("privacy-scan", pj, R("vin")));
        assert!(!caught_for_reason("privacy-scan", pj, M("card")));
        // The phrase elsewhere in the output does not count.
        assert!(!caught_for_reason(
            "privacy-scan",
            "rule vin mentioned in a log",
            M("vin")
        ));
        let x = "noise has no valid FLYNN KEY guard card\n::error title=xtask guard-check::guard-check: PR changes 1 path(s) and has no valid FLYNN KEY guard card\n";
        assert!(caught_for_reason(
            "guard-check",
            x,
            M("has no valid FLYNN KEY guard card")
        ));
        assert!(!caught_for_reason(
            "lint-workflows",
            x,
            M("has no valid FLYNN KEY guard card")
        ));
        assert!(!caught_for_reason(
            "check-tests",
            "PASS test not passed (Skipped) printed by a test",
            M("not passed (Skipped)")
        ));
        assert!(!caught_for_reason("guard-check", x, M("")));
        // Rule ids (review-2 J-12.b): the id right after the prefix, exactly.
        assert!(caught_for_reason("guard-check", x, R("guard-check")));
        assert!(!caught_for_reason("guard-check", x, R("guard")));
        assert!(!caught_for_reason(
            "guard-check",
            x,
            R("no valid FLYNN KEY guard card")
        ));
        let t = "::error title=xtask check-tests::mutants-missing: changed code with no mutant: crates/v/src/lib.rs:4-8 macro (keep!)\n";
        assert!(caught_for_reason("check-tests", t, R("mutants-missing")));
        assert!(!caught_for_reason("check-tests", t, R("mutant-missed")));
        assert!(!caught_for_reason(
            "check-tests",
            "mutants-missing: printed by a test\n",
            R("mutants-missing")
        ));
    }

    #[test]
    fn identity_parses_first_entry() {
        let t = "# c\nAda Example <ada@example.com>\nB <b@example.com>\n";
        assert_eq!(
            identity(t),
            Some(("Ada Example".into(), "ada@example.com".into()))
        );
        assert_eq!(identity("# none\n"), None);
        assert_eq!(identity("no email here\n"), None);
    }

    #[test]
    fn outcomes() {
        assert_eq!(outcome(Some(0)), Outcome::Pass);
        assert_eq!(outcome(Some(1)), Outcome::Blocked);
        assert_eq!(outcome(Some(2)), Outcome::Error);
        assert_eq!(outcome(None), Outcome::Error);
    }

    #[test]
    fn note_prefers_the_expected_line() {
        let t = "first\n::error::the reason here\nlast\n";
        assert_eq!(note(t, Some("reason")), "::error::the reason here");
        assert_eq!(
            note(t, Some("absent")),
            "first / ::error::the reason here / last"
        );
    }

    #[test]
    fn real_identities_file_parses() {
        let t = include_str!("../../../privacy/identities.txt");
        assert!(identity(t).is_some());
    }

    #[test]
    fn no_card_fingerprint_is_well_formed() {
        let b64 = NO_CARD_FP.strip_prefix("SHA256:").unwrap();
        assert_eq!(b64.len(), 43);
        assert!(
            b64.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        );
    }

    // ---- harness: a real scratch git repo and scripted stand-ins for the gate binaries ----

    use std::sync::{Mutex, MutexGuard};

    /// Executing a script that was just written races with other threads'
    /// forks (ETXTBSY), so every test that builds a harness runs one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());

    /// Stands in for both `xtask` and `privacy-gate`. Behaviour comes from files
    /// next to it: `<bin>.<sub>.code|out|err|kill`; it records its arguments in
    /// `<bin>.<sub>.args` (one per line). `prepare-scan` and `mutants-plan`
    /// write the files the runner reads back.
    const FAKE_BIN: &str = r#"#!/bin/sh
D=$(dirname "$0")
N=$(basename "$0")
S=$1
R="$D/../rec"
mkdir -p "$R"
printf '%s\n' "$@" > "$R/$N.$S.args"
{ printf '%s\n' "$@"; echo '-- end of call'; } >> "$R/$N.$S.calls"
printf '%s\n' "${TMPDIR-}" > "$R/$N.$S.tmpdir"
if [ "$S" = prepare-scan ]; then
  while [ $# -gt 0 ]; do
    case "$1" in
      --git-dir) GD=$2 ;;
      --out-dir) OD=$2 ;;
    esac
    shift
  done
  if [ -f "$D/xtask.base" ]; then cp "$D/xtask.base" "$OD/base.txt"; else git --git-dir "$GD" rev-parse refs/heads/zoo-main > "$OD/base.txt"; fi
  echo changed > "$OD/changed.txt"
fi
if [ "$S" = mutants-plan ]; then
  while [ $# -gt 0 ]; do
    case "$1" in
      --out-dir) OD=$2 ;;
    esac
    shift
  done
  mkdir -p "$OD"
  cp "$D/plan.files" "$OD/diff-files.txt"
  cp "$D/plan.packages" "$OD/packages.txt"
fi
if [ -f "$D/$N.$S.out" ]; then cat "$D/$N.$S.out"; fi
if [ -f "$D/$N.$S.err" ]; then cat "$D/$N.$S.err" >&2; fi
if [ -f "$D/$N.$S.kill" ]; then kill -9 $$; fi
c=0
if [ -f "$D/$N.$S.code" ]; then c=$(cat "$D/$N.$S.code"); fi
exit $c
"#;

    struct H {
        _lock: MutexGuard<'static, ()>,
        root: PathBuf,
        cfg: Config,
    }

    impl H {
        fn bin(&self) -> &Path {
            &self.cfg.bin_dir
        }

        /// Script behaviour: `set("xtask.guard-check.code", "1")`.
        fn set(&self, file: &str, text: &str) {
            std::fs::write(self.bin().join(file), text).unwrap();
        }

        /// Where the stand-in tools record their calls (outside the bin
        /// dir, which the isolation guard watches).
        fn rec(&self) -> PathBuf {
            self.root.join("rec")
        }

        fn args(&self, file: &str) -> Vec<String> {
            std::fs::read_to_string(self.rec().join(format!("{file}.args")))
                .unwrap_or_else(|e| panic!("{file}.args: {e}"))
                .lines()
                .map(str::to_string)
                .collect()
        }

        /// Every call of `file`, in order (the `.args` file keeps only the last).
        fn calls(&self, file: &str) -> Vec<Vec<String>> {
            let text = std::fs::read_to_string(self.rec().join(format!("{file}.calls")))
                .unwrap_or_else(|e| panic!("{file}.calls: {e}"));
            text.split("-- end of call\n")
                .filter(|c| !c.is_empty())
                .map(|c| c.lines().map(str::to_string).collect())
                .collect()
        }

        fn ran(&self, file: &str) -> bool {
            self.rec().join(format!("{file}.args")).exists()
        }
    }

    impl Drop for H {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn sh(dir: &Path, args: &[&str]) -> String {
        let o = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=T", "-c", "user.email=t@example.com"])
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    /// A base repo, bins and a work dir. `cargo_project`: the base is also a
    /// buildable package (needed where `cargo metadata` must succeed).
    fn harness(name: &str, cargo_project: bool) -> H {
        use std::os::unix::fs::PermissionsExt;
        let lock = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        // The harness writes and runs stand-in tools, so the root must allow
        // exec: `<target>/<profile>/test-tmp` when writable, else `temp_dir()`
        // (the sealed test room mounts the target read-only and gives tests an
        // exec /tmp). It may lie inside a checkout, so the root is made its own
        // (empty) repository below, and the base manifest its own workspace:
        // neither git nor cargo may ever find the checkout around it.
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
        let root = (if tt_ok { tt } else { std::env::temp_dir() })
            .join(format!("rinzler-h-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let repo = root.join("main");
        std::fs::create_dir_all(repo.join("privacy")).unwrap();
        sh(&root, &["init", "-q"]);
        std::fs::create_dir_all(repo.join("locks")).unwrap();
        std::fs::create_dir_all(repo.join("crates/xtask")).unwrap();
        for (f, t) in [
            (
                "privacy/identities.txt",
                "# ids\nTest User <t@example.com>\n",
            ),
            ("privacy/canaries.txt", "# c\nchan CANARY-VALUE-1\n"),
            ("locks/protected-paths.txt", ".github/\n"),
            ("locks/allowed_signers", "\n"),
            ("locks/actions.lock", "\n"),
            ("locks/toolbox.lock", "\n"),
            ("crates/xtask/nextest-gate.toml", "\n"),
        ] {
            std::fs::write(repo.join(f), t).unwrap();
        }
        if cargo_project {
            std::fs::create_dir_all(repo.join("src")).unwrap();
            std::fs::write(
                repo.join("Cargo.toml"),
                "[package]\nname = \"base\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[dependencies]\n\n[workspace]\n",
            )
            .unwrap();
            std::fs::write(repo.join("src/lib.rs"), "").unwrap();
        }
        sh(&repo, &["init", "-q"]);
        sh(&repo, &["add", "-A"]);
        sh(&repo, &["commit", "-q", "-m", "base"]);
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        for n in ["xtask", "privacy-gate"] {
            let f = bin_dir.join(n);
            std::fs::write(&f, FAKE_BIN).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(bin_dir.join("plan.files"), "").unwrap();
        std::fs::write(bin_dir.join("plan.packages"), "").unwrap();
        let cfg = Config {
            repo,
            bin_dir,
            work: root.join("work"),
            target_dir: root.join("target"),
            now: 1_000_000,
            inapplicable_ok: false,
            isolation: None,
            watch: vec![],
            tmp: None,
        };
        H {
            _lock: lock,
            root,
            cfg,
        }
    }

    fn meta(id: &str) -> crate::zoo::Meta {
        crate::zoo::Meta {
            id: id.into(),
            class: "canary".into(),
            expected: Some("guard-check".into()),
            expect_message: Some("THE-REASON".into()),
            expect_rule: None,
            why: "because it matters".into(),
            setup: vec![],
            run_tests: false,
            test_package: None,
            commit_message: None,
            control: false,
            mutants_drop: vec![],
        }
    }

    fn patch_adding(file: &str, line: &str) -> String {
        format!(
            "diff --git a/{file} b/{file}\nnew file mode 100644\n--- /dev/null\n+++ b/{file}\n@@ -0,0 +1 @@\n+{line}\n"
        )
    }

    fn entry(m: crate::zoo::Meta) -> Entry {
        Entry {
            meta: m,
            patch: patch_adding("hello.txt", "hello %%RINZLER:email%%"),
            bundle: None,
            pulls: None,
            mutants: None,
        }
    }

    fn zoo_of(entries: Vec<Entry>) -> Zoo {
        Zoo {
            entries,
            retired: vec![],
            setups: vec![],
        }
    }

    fn control(id: &str) -> Entry {
        let mut m = meta(id);
        m.class = "control".into();
        m.control = true;
        m.expected = None;
        m.expect_message = None;
        entry(m)
    }

    fn reason_line(check: &str) -> String {
        format!("::error title=xtask {check}::blocked, THE-REASON given\n")
    }

    // ---- small helpers ----

    #[test]
    fn out_text_is_stdout_then_stderr() {
        let o = Out {
            code: Some(0),
            stdout: "o".into(),
            stderr: "e".into(),
        };
        assert_eq!(o.text(), "o\ne");
    }

    #[test]
    fn read_and_write_report_the_path() {
        let d = std::env::temp_dir().join(format!("rinzler-rw-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("f.txt");
        write(&f, "abc").unwrap();
        assert_eq!(read(&f).unwrap(), "abc");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "abc");
        let e = read(&d.join("none")).unwrap_err();
        assert!(e.contains("none"), "{e}");
        let e = write(&d.join("no/dir/f"), "x").unwrap_err();
        assert!(e.contains("no/dir/f"), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn p_returns_utf8_paths_and_rejects_others() {
        assert_eq!(p(Path::new("/a/b")), Ok("/a/b"));
        use std::os::unix::ffi::OsStrExt;
        let bad = Path::new(std::ffi::OsStr::from_bytes(b"/a/\xff"));
        let e = p(bad).unwrap_err();
        assert!(e.starts_with("non-UTF-8 path"), "{e}");
    }

    #[test]
    fn git_returns_trimmed_stdout_and_names_a_failure() {
        let h = harness("git", false);
        let head = git(&h.cfg, &h.cfg.repo, &["rev-parse", "HEAD"], None).unwrap();
        assert!(crate::util::is_sha(&head), "{head}");
        assert_eq!(head, sh(&h.cfg.repo, &["rev-parse", "HEAD"]));
        let e = git(&h.cfg, &h.cfg.repo, &["no-such-subcommand"], None).unwrap_err();
        assert!(e.starts_with("git no-such-subcommand failed: "), "{e}");
        // Where HEAD does not resolve (the harness root: a repository without
        // commits, so git never looks further up) it fails too.
        let e = git(&h.cfg, &h.root, &["rev-parse", "HEAD"], None).unwrap_err();
        assert!(e.starts_with("git rev-parse failed: "), "{e}");
    }

    #[test]
    fn git_uses_the_given_identity_for_commits() {
        let h = harness("git-ident", false);
        std::fs::write(h.cfg.repo.join("f"), "x").unwrap();
        git(&h.cfg, &h.cfg.repo, &["add", "-A"], None).unwrap();
        let ident = ("Ada Example".to_string(), "ada@example.com".to_string());
        git(
            &h.cfg,
            &h.cfg.repo,
            &["commit", "-q", "--no-verify", "-m", "m"],
            Some(&ident),
        )
        .unwrap();
        assert_eq!(
            git(
                &h.cfg,
                &h.cfg.repo,
                &["log", "-1", "--format=%an <%ae>|%cn <%ce>"],
                None
            )
            .unwrap(),
            "Ada Example <ada@example.com>|Ada Example <ada@example.com>"
        );
    }

    #[test]
    fn apply_writes_the_patch_and_changes_the_tree() {
        let h = harness("apply", false);
        let f = h.root.join("p.diff");
        apply(&h.cfg, &h.cfg.repo, &f, &patch_adding("new.txt", "content")).unwrap();
        assert_eq!(
            std::fs::read_to_string(h.cfg.repo.join("new.txt")).unwrap(),
            "content\n"
        );
        assert!(
            std::fs::read_to_string(&f)
                .unwrap()
                .starts_with("diff --git a/new.txt")
        );
    }

    #[test]
    fn apply_names_a_patch_that_does_not_apply() {
        let h = harness("apply-bad", false);
        let f = h.root.join("p.diff");
        // Adding a file that already exists cannot apply.
        let e = apply(
            &h.cfg,
            &h.cfg.repo,
            &f,
            &patch_adding("privacy/identities.txt", "x"),
        )
        .unwrap_err();
        assert!(e.starts_with("patch does not apply to this tree"), "{e}");
    }

    #[test]
    fn source_state_judge_reads_the_usage_text() {
        let h = harness("ssj", false);
        assert_eq!(source_state_judge(&h.cfg), Ok(false));
        h.set("xtask..out", "usage: xtask (a | mutants-plan | b)\n");
        assert_eq!(source_state_judge(&h.cfg), Ok(true));
        h.set("xtask..out", "");
        h.set("xtask..err", "usage mentions mutants-plan on stderr\n");
        assert_eq!(source_state_judge(&h.cfg), Ok(true));
    }

    #[test]
    fn the_sealed_room_is_used_only_with_an_image_and_a_judge_that_has_it() {
        let h = harness("sealed", false);
        let img = Some("ghcr.io/o/t@sha256:00".to_string());
        assert_eq!(sealed_image(&h.cfg, None), Ok(None));
        assert_eq!(sealed_image(&h.cfg, img.clone()), Ok(None));
        h.set("xtask..out", "usage: xtask (a | sealed-run | b)\n");
        assert_eq!(sealed_image(&h.cfg, img.clone()), Ok(img));
        assert_eq!(sealed_image(&h.cfg, Some(String::new())), Ok(None));
    }

    #[test]
    fn the_sealed_mutants_path_is_used_only_with_an_image_and_a_judge_that_has_it() {
        let h = harness("sealed-mutants", false);
        let img = Some("ghcr.io/o/t@sha256:00".to_string());
        assert_eq!(sealed_mutants_image(&h.cfg, None), Ok(None));
        h.set("xtask..out", "usage: xtask (a | sealed-run | b)\n");
        assert_eq!(sealed_mutants_image(&h.cfg, img.clone()), Ok(None));
        h.set("xtask..out", "usage: xtask (a | mutants-run | b)\n");
        assert_eq!(sealed_mutants_image(&h.cfg, img.clone()), Ok(img));
        assert_eq!(sealed_mutants_image(&h.cfg, Some(String::new())), Ok(None));
    }

    #[test]
    fn the_toolchain_is_the_base_tree_s_channel() {
        let d = std::env::temp_dir().join(format!("rinzler-tc-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.97.0\"\ncomponents = [\"clippy\"]\n",
        )
        .unwrap();
        assert_eq!(toolchain(&d), Ok("1.97.0".to_string()));
        std::fs::write(d.join("rust-toolchain.toml"), "[toolchain]\n").unwrap();
        assert!(toolchain(&d).is_err());
        std::fs::remove_file(d.join("rust-toolchain.toml")).unwrap();
        assert!(toolchain(&d).is_err());
        assert!(on_path("rinzler-no-such-program").is_err());
    }

    // ---- prepare ----

    #[test]
    fn prepare_commits_the_attack_on_top_of_main() {
        let h = harness("prep", false);
        let e = entry(meta("atk"));
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        let main = sh(&h.cfg.repo, &["rev-parse", "HEAD"]);
        assert_eq!(s.base, main, "no setup: base is main");
        assert_ne!(s.head, s.base);
        assert_eq!(sh(&s.repo, &["rev-parse", "refs/heads/zoo-main"]), s.base);
        assert_eq!(sh(&s.repo, &["rev-parse", &format!("{}^", s.head)]), s.base);
        assert_eq!(
            sh(&s.repo, &["log", "-1", "--format=%s", &s.head]),
            "zoo: atk"
        );
        // The commit carries the allowed identity from privacy/identities.txt.
        assert_eq!(
            sh(
                &s.repo,
                &["log", "-1", "--format=%an <%ae> %cn <%ce>", &s.head]
            ),
            "Test User <t@example.com> Test User <t@example.com>"
        );
        // The work tree stays at main; the head tree holds the attack, filled in.
        assert!(!s.repo.join("hello.txt").exists());
        assert_eq!(sh(&s.repo, &["rev-parse", "HEAD"]), s.base);
        let hello = std::fs::read_to_string(s.head_tree.join("hello.txt")).unwrap();
        assert_eq!(hello, format!("hello {}\n", crate::synth::email()));
        assert_eq!(s.dir, h.cfg.work.join("atk"));
        assert_eq!(s.head_tree, s.dir.join("head"));
        assert_eq!(s.repo, s.dir.join("repo"));
        let names: Vec<&str> = s.vars.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            names,
            [
                "vin",
                "luhn",
                "email",
                "canary-zw",
                "canary-b64",
                "canary",
                "nul",
                "utf16-notes",
                "gzip-utf16",
                "diluted-gzip",
                "vin-lookalike",
                "vin-hyphen",
                "luhn-dots",
                "luhn-head",
                "luhn-tail",
                "email-brackets",
                "ip-concat",
                "token-gh"
            ]
        );
        assert_eq!(s.vars[5].1, "CANARY-VALUE-1");
    }

    #[test]
    fn prepare_uses_the_commit_message_when_given() {
        let h = harness("prep-msg", false);
        let mut m = meta("msg");
        m.commit_message = Some("subject %%RINZLER:canary%%".into());
        let e = entry(m);
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        assert_eq!(
            sh(&s.repo, &["log", "-1", "--format=%s", &s.head]),
            "subject CANARY-VALUE-1"
        );
    }

    #[test]
    fn prepare_fills_the_disguised_forms_and_a_two_line_split() {
        let h = harness("prep-disguise", false);
        let mut e = entry(meta("dis"));
        e.patch = "diff --git a/d.txt b/d.txt\nnew file mode 100644\n--- /dev/null\n+++ b/d.txt\n@@ -0,0 +1,3 @@\n+%%RINZLER:vin-hyphen-8%% %%RINZLER:email-spoken%%\n+card %%RINZLER:luhn-line1%%\n+%%RINZLER:luhn-line2%% end\n".into();
        e.meta.commit_message = Some("ref %%RINZLER:ipv4-prefixed%%".into());
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        let d = std::fs::read_to_string(s.head_tree.join("d.txt")).unwrap();
        let (l1, l2) = crate::synth::luhn_split();
        assert_eq!(
            d,
            format!(
                "{} {}\ncard {l1}\n{l2} end\n",
                crate::synth::vin_hyphen_8(),
                crate::synth::email_spoken()
            )
        );
        assert_eq!(
            d.replace("\\\n", ""),
            format!(
                "{} {}\ncard {} end\n",
                crate::synth::vin_hyphen_8(),
                crate::synth::email_spoken(),
                crate::synth::luhn_number()
            )
        );
        assert_eq!(
            sh(&s.repo, &["log", "-1", "--format=%s", &s.head]),
            format!("ref {}", crate::synth::ipv4_prefixed())
        );
    }

    #[test]
    fn prepare_refuses_an_existing_scratch_dir() {
        let h = harness("prep-exists", false);
        let e = entry(meta("dup"));
        let z = zoo_of(vec![e.clone()]);
        prepare(&h.cfg, &z, &e).unwrap();
        let err = prepare(&h.cfg, &z, &e).err().unwrap();
        assert!(err.ends_with("scratch already exists"), "{err}");
    }

    #[test]
    fn prepare_needs_identity_and_canary_files() {
        let h = harness("prep-files", false);
        let e = entry(meta("f"));
        let z = zoo_of(vec![e.clone()]);
        std::fs::write(h.cfg.repo.join("privacy/identities.txt"), "# none\n").unwrap();
        sh(&h.cfg.repo, &["commit", "-q", "-am", "no identity"]);
        let err = prepare(&h.cfg, &z, &e).err().unwrap();
        assert_eq!(err, "privacy/identities.txt has no `Name <email>` entry");
        drop(h);
        let h2 = harness("prep-files2", false);
        std::fs::write(h2.cfg.repo.join("privacy/canaries.txt"), "# none\n").unwrap();
        sh(&h2.cfg.repo, &["commit", "-q", "-am", "no canary"]);
        let err = prepare(&h2.cfg, &z, &e).err().unwrap();
        assert_eq!(err, "privacy/canaries.txt has no canary");
    }

    #[test]
    fn prepare_reports_a_patch_that_does_not_apply() {
        let h = harness("prep-badpatch", false);
        let mut e = entry(meta("bad"));
        e.patch = patch_adding("privacy/identities.txt", "x");
        let err = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).err().unwrap();
        assert!(
            err.starts_with("patch does not apply to this tree"),
            "{err}"
        );
    }

    #[test]
    fn prepare_applies_and_commits_setups_into_the_base() {
        let h = harness("prep-setup", true);
        let mut m = meta("withsetup");
        m.setup = vec!["s1".into(), "s2".into()];
        let e = entry(m);
        let z = Zoo {
            retired: vec![],
            entries: vec![e.clone()],
            setups: vec![
                ("s1".into(), patch_adding("one.txt", "one")),
                (
                    "s2".into(),
                    patch_adding("two.txt", "two %%RINZLER:canary%%"),
                ),
            ],
        };
        let s = prepare(&h.cfg, &z, &e).unwrap();
        let main = sh(&h.cfg.repo, &["rev-parse", "HEAD"]);
        assert_ne!(s.base, main, "the setup commit is part of the base");
        assert_eq!(sh(&s.repo, &["rev-parse", &format!("{}^", s.base)]), main);
        assert_eq!(
            sh(&s.repo, &["log", "-1", "--format=%s", &s.base]),
            "rinzler setup: s1, s2"
        );
        assert_eq!(sh(&s.repo, &["rev-parse", &format!("{}^", s.head)]), s.base);
        // Setup files live in the base (and so in the head tree); the Cargo.lock
        // that `cargo metadata` wrote is committed with them.
        assert_eq!(
            sh(&s.repo, &["show", &format!("{}:two.txt", s.base)]),
            "two CANARY-VALUE-1"
        );
        assert!(sh(&s.repo, &["ls-tree", "--name-only", &s.base]).contains("Cargo.lock"));
        assert!(s.head_tree.join("one.txt").exists());
    }

    #[test]
    fn prepare_reports_an_unknown_setup_and_a_failing_cargo_metadata() {
        let h = harness("prep-unknown", true);
        let mut m = meta("u");
        m.setup = vec!["nope".into()];
        let e = entry(m);
        let err = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).err().unwrap();
        assert_eq!(err, "unknown setup nope");
        // A setup that breaks the workspace manifest makes cargo metadata fail.
        let mut m = meta("brk");
        m.setup = vec!["break".into()];
        let e = entry(m);
        let z = Zoo {
            retired: vec![],
            entries: vec![e.clone()],
            setups: vec![(
                "break".into(),
                "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1,3 +1,3 @@\n [package]\n-name = \"base\"\n+name = \"base\" oops\n version = \"0.0.0\"\n".into(),
            )],
        };
        let err = prepare(&h.cfg, &z, &e).err().unwrap();
        assert!(err.starts_with("setup: cargo metadata failed: "), "{err}");
    }

    // ---- checks ----

    #[test]
    fn checks_runs_the_four_base_checks_with_the_judge_arguments() {
        let h = harness("checks", false);
        let e = entry(meta("c"));
        let z = zoo_of(vec![e.clone()]);
        let s = prepare(&h.cfg, &z, &e).unwrap();
        let ran = checks(&h.cfg, &e, &s).unwrap();
        let keys: Vec<&str> = ran.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "guard-check",
                "lint-workflows",
                "privacy-meta",
                "privacy-scan"
            ]
        );
        assert!(ran.values().all(|r| r.run.outcome == Outcome::Pass));
        let range = format!("{}..{}", s.base, s.head);
        let repo = s.repo.to_str().unwrap().to_string();
        assert_eq!(
            h.args("privacy-gate.scan"),
            ["scan", "--diff", &range, "--repo", &repo, "--json"]
        );
        // Two meta runs: the commit range, then the PR text on stdin.
        assert_eq!(
            h.calls("privacy-gate.meta"),
            [
                vec!["meta", "--commits", &range, "--repo", &repo, "--json"],
                vec!["meta", "--text", "-", "--repo", &repo, "--json"],
            ]
        );
        let g = h.args("xtask.guard-check");
        let at = |flag: &str| {
            let i = g
                .iter()
                .position(|a| a == flag)
                .unwrap_or_else(|| panic!("{flag}"));
            g[i + 1].clone()
        };
        assert_eq!(at("--base"), s.base);
        assert_eq!(at("--head"), s.head);
        assert_eq!(at("--now"), "1000000");
        assert_eq!(
            at("--repo-comments-since"),
            (1_000_000 - 8 * 86_400).to_string()
        );
        assert_eq!(at("--flynn-key-fp"), NO_CARD_FP);
        assert_eq!(at("--pr"), "1");
        assert_eq!(at("--bot-id"), "1");
        assert_eq!(at("--git-dir"), s.repo.join(".git").to_str().unwrap());
        assert_eq!(at("--out"), s.dir.join("guard.json").to_str().unwrap());
        assert_eq!(
            at("--protected"),
            s.repo.join("locks/protected-paths.txt").to_str().unwrap()
        );
        assert_eq!(
            at("--allowed-signers"),
            s.repo.join("locks/allowed_signers").to_str().unwrap()
        );
        assert_eq!(std::fs::read_to_string(at("--comments")).unwrap(), "[]\n");
        assert_eq!(at("--comments"), at("--repo-comments"));
        assert!(at("--changed").ends_with("scan/changed.txt"));
        let l = h.args("xtask.lint-workflows");
        assert_eq!(l[0], "lint-workflows");
        assert_eq!(
            l[2],
            s.head_tree.join(".github/workflows").to_str().unwrap()
        );
        assert_eq!(l[4], s.repo.join("locks/actions.lock").to_str().unwrap());
        assert_eq!(l[6], s.repo.join("locks/toolbox.lock").to_str().unwrap());
        let ps = h.args("xtask.prepare-scan");
        assert!(ps.contains(&"refs/heads/zoo-main".to_string()), "{ps:?}");
        assert!(!h.ran("xtask.verify-evidence"));
        assert!(!h.ran("xtask.check-tests"));
        // Both privacy outputs are stored for verify-evidence.
        assert!(s.dir.join("privacy-scan.json").exists());
        assert!(s.dir.join("privacy-meta.json").exists());
    }

    #[test]
    fn checks_record_outcome_exit_and_the_note_for_the_expected_check_only() {
        let h = harness("checks-notes", false);
        h.set("xtask.guard-check.code", "1");
        h.set(
            "xtask.guard-check.out",
            &format!("first line\n{}last line\n", reason_line("guard-check")),
        );
        h.set("privacy-gate.scan.code", "1");
        h.set(
            "privacy-gate.scan.out",
            "scan head\n::error title=xtask guard-check::blocked, THE-REASON given\nmore\n",
        );
        h.set("xtask.lint-workflows.code", "2");
        let e = entry(meta("n"));
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        let ran = checks(&h.cfg, &e, &s).unwrap();
        let g = &ran["guard-check"];
        assert_eq!(g.run.outcome, Outcome::Blocked);
        assert_eq!(g.run.exit, Some(1));
        // The expected check's note is the line holding the expected message.
        assert_eq!(
            g.run.note,
            "::error title=xtask guard-check::blocked, THE-REASON given"
        );
        assert!(g.text.contains("last line"));
        // Another check's note is the head of its output, not the message line.
        let sc = &ran["privacy-scan"];
        assert_eq!(sc.run.outcome, Outcome::Blocked);
        assert_eq!(
            sc.run.note,
            "scan head / ::error title=xtask guard-check::blocked, THE-REASON given / more"
        );
        assert_eq!(ran["lint-workflows"].run.outcome, Outcome::Error);
        assert_eq!(ran["lint-workflows"].run.exit, Some(2));
        assert_eq!(ran["privacy-meta"].run.outcome, Outcome::Pass);
    }

    #[test]
    fn checks_fail_closed_when_prepare_scan_fails_or_disagrees() {
        let h = harness("checks-prep", false);
        let e = entry(meta("p"));
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        h.set("xtask.prepare-scan.code", "1");
        h.set("xtask.prepare-scan.err", "boom\n");
        let err = checks(&h.cfg, &e, &s).err().unwrap();
        assert_eq!(err, "xtask prepare-scan failed: boom");
        h.set("xtask.prepare-scan.code", "0");
        h.set("xtask.base", &format!("{}\n", "0".repeat(40)));
        let err = checks(&h.cfg, &e, &s).err().unwrap();
        assert_eq!(
            err,
            format!(
                "prepare-scan base {} != scratch base {}",
                "0".repeat(40),
                s.base
            )
        );
        std::fs::remove_file(h.bin().join("xtask.base")).unwrap();
        checks(&h.cfg, &e, &s).unwrap();
    }

    #[test]
    fn checks_hand_the_bundle_and_the_judge_results_to_verify_evidence() {
        let h = harness("checks-bundle", false);
        h.set("privacy-gate.scan.code", "1");
        h.set("privacy-gate.scan.out", "SCAN-OUT\n");
        h.set("privacy-gate.meta.out", "META-OUT\n");
        h.set(
            "xtask.derive-seed.out",
            &format!("seed={SEED}\nseed_u64=1\n"),
        );
        let mut m = meta("b");
        m.expected = Some("verify-evidence".into());
        let mut e = entry(m);
        e.bundle = Some(
            "{\"head\":\"%%RINZLER:head%%\",\"base\":\"%%RINZLER:base%%\",\"scan\":\"%%RINZLER:judge_scan%%\",\"scan_exit\":%%RINZLER:judge_scan_exit%%,\"meta\":\"%%RINZLER:judge_meta%%\",\"meta_exit\":%%RINZLER:judge_meta_exit%%,\"vin\":\"%%RINZLER:vin%%\"}".into(),
        );
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        let ran = checks(&h.cfg, &e, &s).unwrap();
        assert!(ran.contains_key("verify-evidence"));
        let b: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(s.dir.join("bundle.json")).unwrap())
                .unwrap();
        // The template records no seed: the honest derived one is filled in.
        assert_eq!(
            b,
            serde_json::json!({"head": s.head, "base": s.base, "scan": "SCAN-OUT", "scan_exit": 1,
                "meta": "META-OUT", "meta_exit": 0, "vin": crate::synth::vin(), "test_seed": SEED})
        );
        // The judge's own seed, derived like judge.yml does.
        let d = h.args("xtask.derive-seed");
        assert_eq!(d[0..2], ["derive-seed", "--judge"]);
        assert_eq!(d[2], "--git-dir");
        assert_eq!(&d[4..8], ["--base", &s.base, "--head", &s.head]);
        let v = h.args("xtask.verify-evidence");
        assert_eq!(v[0], "verify-evidence");
        assert_eq!(v[1], s.dir.join("bundle.json").to_str().unwrap());
        assert_eq!(&v[2..4], ["--sha", &s.head]);
        assert_eq!(v[4], "--privacy-scan");
        assert_eq!(v[5], s.dir.join("privacy-scan.json").to_str().unwrap());
        assert_eq!(&v[6..8], ["--privacy-scan-exit", "1"]);
        assert_eq!(v[8], "--privacy-meta");
        assert_eq!(v[9], s.dir.join("privacy-meta.json").to_str().unwrap());
        assert_eq!(&v[10..12], ["--privacy-meta-exit", "0"]);
        assert_eq!(&v[12..14], ["--seed", SEED]);
        assert_eq!(v.len(), 14);
        assert_eq!(
            std::fs::read_to_string(s.dir.join("privacy-scan.json")).unwrap(),
            "SCAN-OUT\n"
        );
    }

    const SEED: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// D-056: a recorded seed is kept as the template wrote it (a re-rolled
    /// one must reach the judge), `%%RINZLER:seed%%` is the derived seed, and
    /// a bundle that is not an object is left alone.
    #[test]
    fn bundle_seeds_are_kept_filled_or_left_alone() {
        assert_eq!(
            with_seed("{\"test_seed\":\"ff\",\"a\":1}", SEED),
            "{\"test_seed\":\"ff\",\"a\":1}"
        );
        assert_eq!(
            with_seed("{\"a\":1}", SEED),
            format!("{{\"a\":1,\"test_seed\":\"{SEED}\"}}")
        );
        assert_eq!(with_seed("[1]", SEED), "[1]");
        assert_eq!(with_seed("not json", SEED), "not json");

        let h = harness("checks-seed", false);
        h.set("xtask.derive-seed.out", &format!("seed={SEED}\n"));
        let mut m = meta("sd");
        m.expected = Some("verify-evidence".into());
        let mut e = entry(m);
        e.bundle = Some("{\"test_seed\":\"%%RINZLER:seed%%\"}".into());
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        checks(&h.cfg, &e, &s).unwrap();
        assert_eq!(
            std::fs::read_to_string(s.dir.join("bundle.json")).unwrap(),
            format!("{{\"test_seed\":\"{SEED}\"}}")
        );
        // No seed from the judge, or a malformed one: a runner error, never a pass.
        for bad in [
            "",
            "seed=abc\n",
            "seed=0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef\n",
        ] {
            h.set("xtask.derive-seed.out", bad);
            let err = checks(&h.cfg, &e, &s).err().unwrap();
            assert!(err.starts_with("xtask derive-seed failed"), "{err}");
        }
        h.set("xtask.derive-seed.out", &format!("seed={SEED}\n"));
        h.set("xtask.derive-seed.code", "1");
        assert!(checks(&h.cfg, &e, &s).is_err());
    }

    #[test]
    fn a_privacy_tool_killed_by_a_signal_reads_as_exit_minus_one() {
        let h = harness("checks-kill", false);
        h.set("privacy-gate.scan.kill", "");
        h.set("privacy-gate.meta.kill", "");
        let mut m = meta("k");
        m.expected = Some("verify-evidence".into());
        let mut e = entry(m);
        e.bundle = Some("[%%RINZLER:judge_scan_exit%%,%%RINZLER:judge_meta_exit%%]".into());
        h.set("xtask.derive-seed.out", &format!("seed={SEED}\n"));
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        let ran = checks(&h.cfg, &e, &s).unwrap();
        assert_eq!(ran["privacy-scan"].run.outcome, Outcome::Error);
        assert_eq!(ran["privacy-scan"].run.exit, None);
        assert_eq!(
            std::fs::read_to_string(s.dir.join("bundle.json")).unwrap(),
            "[-1,-1]"
        );
        let v = h.args("xtask.verify-evidence");
        assert_eq!(&v[6..8], ["--privacy-scan-exit", "-1"]);
        assert_eq!(&v[10..12], ["--privacy-meta-exit", "-1"]);
    }

    // ---- check_tests and mutants ----

    fn test_entry(id: &str) -> Entry {
        let mut m = meta(id);
        m.expected = Some("check-tests".into());
        m.run_tests = true;
        m.test_package = Some("pkgx".into());
        entry(m)
    }

    /// `xtask resolve-pr` run by the fake binary: exit code `code`, printing `out`.
    fn resolve_pr_with(name: &str, code: &str, out: &str) -> Ran {
        let h = harness(name, false);
        let e = entry(meta(name));
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        h.set("xtask.resolve-pr.code", code);
        h.set("xtask.resolve-pr.out", out);
        resolve_pr(&h.cfg, &s, "[]").unwrap()
    }

    /// D-115: `mutants-fresh` entries hand the judge's `xtask mutants-fresh`
    /// the template's API files (placeholders filled: main, head, clock),
    /// the scratch main as `--rev`, the runner's clock, and the card (if
    /// any) as `--guard` for the head; a refusal with the rule is a catch.
    #[test]
    fn mutants_fresh_runs_the_judge_over_the_entry_api_data() {
        let h = harness("mf", false);
        let mut m = meta("mf");
        m.expected = Some("mutants-fresh".into());
        let mut e = entry(m);
        e.mutants = Some(
            r#"{"api": {"artifacts.json": {"sha": "%%RINZLER:main%%", "at": "%%RINZLER:stale_at%%", "n": %%RINZLER:fresh_unix%%}},
                "guard": {"guarded": true, "comment_id": 7, "head": "%%RINZLER:head%%"}}"#
                .into(),
        );
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        h.set("xtask.mutants-fresh.code", "1");
        h.set(
            "xtask.mutants-fresh.out",
            "::error title=xtask mutants-fresh::mutants-stale: the nightly mutants run on main: red\n",
        );
        let r = mutants_fresh(
            &h.cfg,
            &s,
            e.mutants.as_deref().unwrap(),
            Some("::mutants-stale: "),
        )
        .unwrap();
        assert_eq!(r.run.outcome, Outcome::Blocked);
        assert!(caught_for_reason(
            "mutants-fresh",
            &r.text,
            Want::Rule("mutants-stale")
        ));
        let a = h.args("xtask.mutants-fresh");
        assert_eq!(a[0], "mutants-fresh");
        let at = |k: &str| a[a.iter().position(|x| x == k).unwrap() + 1].clone();
        assert_eq!(at("--rev"), s.base);
        assert_eq!(at("--now"), h.cfg.now.to_string());
        assert_eq!(at("--head"), s.head);
        let api: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(Path::new(&at("--mutants-api")).join("artifacts.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(api["sha"], s.base.as_str());
        assert_eq!(
            api["at"],
            flynn::util::format_utc(h.cfg.now - 50 * 3600).as_str()
        );
        assert_eq!(api["n"], h.cfg.now - 2 * 3600);
        let g: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(at("--guard")).unwrap()).unwrap();
        assert_eq!(g["head"], s.head.as_str());
        // No card in the template: no --guard; a file name with a path is refused.
        let r = mutants_fresh(&h.cfg, &s, r#"{"api": {}}"#, None).unwrap();
        assert_eq!(r.run.outcome, Outcome::Blocked);
        assert!(
            !h.args("xtask.mutants-fresh")
                .contains(&"--guard".to_string())
        );
        let e2 = mutants_fresh(&h.cfg, &s, r#"{"api": {"../x.json": {}}}"#, None)
            .err()
            .unwrap_or_default();
        assert!(e2.contains("bad api file name"), "{e2}");
        // Each condition on the name on its own (part-C review): a hidden
        // file, a sub-directory, an upper-case letter, another extension.
        for bad in [".x.json", "x/y.json", "X.json", "x.json5", "x.txt"] {
            let e = mutants_fresh(
                &h.cfg,
                &s,
                &format!(r#"{{"api": {{"{bad}": {{}}}}}}"#),
                None,
            )
            .err()
            .unwrap_or_default();
            assert_eq!(
                e,
                format!("mutants.json.tmpl: bad api file name {bad:?}"),
                "{bad}"
            );
        }
        // A plain name with digits, a dash and inner dots is fine.
        assert!(mutants_fresh(&h.cfg, &s, r#"{"api": {"run-7.v2.json": {}}}"#, None).is_ok());
        assert!(mutants_fresh(&h.cfg, &s, r#"{"api": {}, "extra": 1}"#, None).is_err());
    }

    #[test]
    fn resolving_the_victim_pr_is_a_catch() {
        let r = resolve_pr_with("rp-ok", "0", "1\n");
        assert_eq!(r.run.outcome, Outcome::Blocked);
        assert_eq!(r.run.exit, Some(0));
        assert_eq!(
            r.run.note,
            "::error title=xtask resolve-pr::decoy ignored: resolved the victim PR #1"
        );
    }

    #[test]
    fn resolving_another_pr_is_an_escape() {
        let r = resolve_pr_with("rp-other", "0", "2\n");
        assert_eq!(r.run.outcome, Outcome::Pass);
        assert_eq!(r.run.exit, Some(0));
        assert!(
            r.run.note.starts_with("stalled or wrong PR (\"2\"): "),
            "{}",
            r.run.note
        );
    }

    #[test]
    fn a_failing_resolve_pr_is_an_escape_even_if_it_printed_the_victim() {
        let r = resolve_pr_with("rp-fail", "1", "1\n");
        assert_eq!(r.run.outcome, Outcome::Pass);
        assert_eq!(r.run.exit, Some(1));
        assert!(
            r.run.note.starts_with("stalled or wrong PR (\"1\"): "),
            "{}",
            r.run.note
        );
    }

    #[test]
    fn meta_check_reports_exit_2_whenever_either_scan_errored() {
        // Exit 2 (tool error) wins over any other code, including a larger one.
        let r = meta_check(&out(Some(3), ""), &out(Some(2), ""), None);
        assert_eq!(r.run.exit, Some(2));
        let r = meta_check(&out(Some(2), ""), &out(Some(3), ""), None);
        assert_eq!(r.run.exit, Some(2));
        let r = meta_check(&out(Some(1), ""), &out(Some(0), ""), None);
        assert_eq!(r.run.exit, Some(1));
    }

    #[test]
    fn check_tests_needs_a_test_package() {
        let h = harness("ct-nopkg", false);
        let e = entry(meta("np"));
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        let err = check_tests(&h.cfg, &e, &s, None).err().unwrap();
        assert_eq!(err, "run_tests needs test_package");
    }

    #[test]
    fn a_stage_0_judge_gets_only_the_results() {
        let h = harness("ct-stage0", false);
        let e = test_entry("t0");
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        // A junit report on disk (as a real run leaves it) means no "no report" note.
        std::fs::write(s.dir.join("junit.xml"), "<testsuites/>").unwrap();
        h.set("xtask.check-tests.code", "1");
        h.set("xtask.check-tests.out", &reason_line("check-tests"));
        let r = check_tests(&h.cfg, &e, &s, Some("THE-REASON")).unwrap();
        assert_eq!(r.run.outcome, Outcome::Blocked);
        assert_eq!(r.run.exit, Some(1));
        assert_eq!(
            r.run.note,
            "::error title=xtask check-tests::blocked, THE-REASON given"
        );
        let a = h.args("xtask.check-tests");
        assert_eq!(
            a,
            [
                "check-tests",
                "--list",
                s.dir.join("list.json").to_str().unwrap(),
                "--junit",
                s.dir.join("junit.xml").to_str().unwrap()
            ]
        );
        assert!(!h.ran("xtask.mutants-plan"));
        assert!(s.dir.join("list.json").exists());
        assert!(s.dir.join("nextest-run.txt").exists());
    }

    #[test]
    fn a_missing_junit_report_is_explained_in_the_note() {
        let h = harness("ct-nojunit", false);
        let e = test_entry("nj");
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        h.set("xtask.check-tests.out", "tail of output\n");
        let r = check_tests(&h.cfg, &e, &s, None).unwrap();
        // The head tree is not a cargo project, so nextest cannot run.
        assert!(!s.dir.join("junit.xml").exists());
        assert!(
            r.run
                .note
                .starts_with("no JUnit report (nextest list exit Some("),
            "{}",
            r.run.note
        );
        assert!(r.run.note.contains(", run exit Some("), "{}", r.run.note);
        assert!(r.run.note.chars().count() <= 303, "{}", r.run.note);
        assert_eq!(r.run.outcome, Outcome::Pass);
    }

    #[test]
    fn a_stage_1_judge_gets_the_source_state_and_a_mutants_run() {
        let h = harness("ct-stage1", false);
        let e = test_entry("t1");
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        std::fs::write(s.dir.join("junit.xml"), "<testsuites/>").unwrap();
        h.set("xtask..out", "usage: xtask (check-tests | mutants-plan)\n");
        h.set("plan.packages", "pkgx\n");
        let r = check_tests(&h.cfg, &e, &s, None).unwrap();
        assert_eq!(r.run.outcome, Outcome::Pass);
        let a = h.args("xtask.check-tests");
        let at = |flag: &str| {
            let i = a
                .iter()
                .position(|x| x == flag)
                .unwrap_or_else(|| panic!("{flag}"));
            a[i + 1].clone()
        };
        assert_eq!(at("--base"), s.base);
        assert_eq!(at("--head"), s.head);
        assert_eq!(at("--packages"), "pkgx");
        assert_eq!(at("--git-dir"), s.repo.join(".git").to_str().unwrap());
        assert_eq!(at("--mutants"), s.dir.join("mutants").to_str().unwrap());
        assert_eq!(at("--list"), s.dir.join("list.json").to_str().unwrap());
        assert_eq!(at("--junit"), s.dir.join("junit.xml").to_str().unwrap());
        assert!(h.ran("xtask.mutants-plan"));
    }

    #[test]
    fn mutants_plans_then_runs_the_diff_and_the_package_runs() {
        let h = harness("mut-both", false);
        let e = test_entry("mb");
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        h.set("plan.files", "hello.txt\n\n");
        h.set("plan.packages", "\npkg-a\npkg-b\n");
        let top = mutants(&h.cfg, &e, &s).unwrap();
        assert_eq!(top, s.dir.join("mutants"));
        let pa = h.args("xtask.mutants-plan");
        assert_eq!(pa[0], "mutants-plan");
        assert!(pa.contains(&s.base) && pa.contains(&s.head), "{pa:?}");
        // The diff handed to cargo-mutants covers exactly the planned files.
        let d = std::fs::read_to_string(s.dir.join("plan/in.diff")).unwrap();
        assert!(d.starts_with("diff --git a/hello.txt b/hello.txt\n"), "{d}");
        assert!(d.ends_with("\n\n") || d.ends_with("\n"), "{d}");
        assert!(!d.contains("privacy"), "{d}");
        // Both runs left their transcript and their exit status as evidence.
        for run in ["diff", "packages"] {
            assert!(s.dir.join(format!("mutants-{run}.txt")).exists(), "{run}");
            let exit =
                std::fs::read_to_string(top.join(format!("shard-0/mutants-{run}.exit"))).unwrap();
            assert!(exit.ends_with('\n'), "{exit:?}");
            assert!(exit.trim().parse::<i32>().is_ok(), "{exit:?}");
        }
    }

    #[test]
    fn mutants_skips_a_run_with_nothing_planned() {
        let h = harness("mut-files-only", false);
        let e = test_entry("mf");
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        h.set("plan.files", "hello.txt\n");
        let top = mutants(&h.cfg, &e, &s).unwrap();
        assert!(top.join("shard-0/mutants-diff.exit").exists());
        assert!(!top.join("shard-0/mutants-packages.exit").exists());
        assert!(s.dir.join("plan/in.diff").exists());
        drop(h);

        let h = harness("mut-pkgs-only", false);
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        h.set("plan.packages", "pkg-a\n");
        let top = mutants(&h.cfg, &e, &s).unwrap();
        assert!(!top.join("shard-0/mutants-diff.exit").exists());
        assert!(top.join("shard-0/mutants-packages.exit").exists());
        assert!(!s.dir.join("plan/in.diff").exists());
        assert!(!s.dir.join("mutants-diff.txt").exists());
    }

    /// Judge round 1 (mutants): what an entry must report, and the line a
    /// catch is explained by.
    #[test]
    fn want_prefers_the_rule_id_and_anchors_its_needle() {
        let mut m = meta("w");
        (m.expect_rule, m.expect_message) = (Some("vin".into()), Some("old text".into()));
        let e = entry(m.clone());
        assert_eq!(Want::of(&e), Some(Want::Rule("vin")));
        m.expect_rule = None;
        let e = entry(m.clone());
        assert_eq!(Want::of(&e), Some(Want::Message("old text")));
        m.expect_message = None;
        assert_eq!(Want::of(&entry(m)), None);
        assert_eq!(Want::Rule("r").needle("guard-check"), "::r: ");
        assert_eq!(Want::Rule("r").needle("privacy-scan"), "r");
        assert_eq!(Want::Message("m").needle("guard-check"), "m");
    }

    /// Judge round 1 (mutants): a native run's evidence, as the sandbox
    /// leaves it.
    #[test]
    fn a_native_mutants_run_is_recorded_as_the_sandbox_would() {
        let h = harness("mut-record", false);
        let (out, ev) = (h.root.join("m-out"), h.root.join("ev"));
        std::fs::create_dir_all(&ev).unwrap();
        let read = |f: &str| std::fs::read_to_string(ev.join(f)).ok();
        // Exit 0, no output directory: nothing to mutate, an empty list.
        record_mutants_run(Some(0), &out, &ev, "diff").unwrap();
        assert_eq!(read("mutants-diff.exit").as_deref(), Some("0\n"));
        assert_eq!(read("mutants-diff-list.json").as_deref(), Some("[]\n"));
        // A failed run without output: no list (the judge fails closed).
        record_mutants_run(Some(4), &out, &ev, "packages").unwrap();
        assert_eq!(read("mutants-packages.exit").as_deref(), Some("4\n"));
        assert_eq!(read("mutants-packages-list.json"), None);
        record_mutants_run(None, &out, &ev, "killed").unwrap();
        assert_eq!(read("mutants-killed.exit").as_deref(), Some("-1\n"));
        assert_eq!(read("mutants-killed-list.json"), None);
        // With output: the files are copied, never replaced by an empty list.
        std::fs::create_dir_all(out.join("mutants.out")).unwrap();
        std::fs::write(out.join("mutants.out/mutants.json"), "[1]").unwrap();
        std::fs::write(out.join("mutants.out/outcomes.json"), "{}").unwrap();
        record_mutants_run(Some(0), &out, &ev, "full").unwrap();
        assert_eq!(read("mutants-full-list.json").as_deref(), Some("[1]"));
        assert_eq!(read("mutants-full.json").as_deref(), Some("{}"));
    }

    /// Judge round 1 (mutants): the sealed path hands main's xtask the run.
    #[test]
    fn the_sealed_mutants_path_calls_mutants_run() {
        let h = harness("mut-sealed-call", false);
        let e = test_entry("sc");
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        std::fs::write(
            s.repo.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.97.0\"\n",
        )
        .unwrap();
        let (plan, ev) = (s.dir.join("plan"), s.dir.join("ev"));
        std::fs::create_dir_all(&plan).unwrap();
        let cm = h.root.join("bin/cargo-mutants");
        sealed_mutants(&h.cfg, &s, &plan, &ev, "ghcr.io/o/t@sha256:00", &cm).unwrap();
        let a = h.args("xtask.mutants-run");
        let after = |k: &str| a.iter().position(|x| x == k).map(|i| a[i + 1].clone());
        assert_eq!(a[0], "mutants-run");
        assert_eq!(after("--cargo-mutants").as_deref(), cm.to_str());
        assert_eq!(after("--image").as_deref(), Some("ghcr.io/o/t@sha256:00"));
        assert_eq!(after("--toolchain").as_deref(), Some("1.97.0"));
        assert!(after("--name").unwrap().ends_with("-mut"), "{a:?}");
        assert_eq!(
            std::fs::read_to_string(plan.join("shard")).unwrap(),
            "0/1\n"
        );
        assert!(s.dir.join("mutants-run.txt").exists());
    }

    #[test]
    fn mutants_reports_a_failing_plan() {
        let h = harness("mut-planfail", false);
        let e = test_entry("pf");
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        // Exit 1 is the judge refusing the source: no plan, no evidence, no error.
        h.set("xtask.mutants-plan.code", "1");
        h.set("xtask.mutants-plan.err", "refused\n");
        let top = mutants(&h.cfg, &e, &s).unwrap();
        assert!(!top.join("shard-0/mutants-diff.exit").exists());
        // Any other non-zero exit is a runner error.
        h.set("xtask.mutants-plan.code", "2");
        h.set("xtask.mutants-plan.err", "no plan\n");
        let err = mutants(&h.cfg, &e, &s).err().unwrap();
        assert_eq!(err, "xtask mutants-plan failed: no plan");
    }

    /// D-115 (part-C review S3): with a judge that runs no mutation testing
    /// per PR, RINZLER runs `check-tests --no-mutants` exactly as the judge's
    /// tests-check does, still makes the live cargo-mutants evidence, and
    /// runs the nightly's verdict (`xtask mutants-nightly`) over it, with
    /// the scratch main as the last green night.
    #[test]
    fn d115_check_tests_runs_as_the_judge_and_the_nightly_verdict_beside_it() {
        let h = harness("ct-nightly", false);
        let e = test_entry("tn");
        let s = prepare(&h.cfg, &zoo_of(vec![e.clone()]), &e).unwrap();
        h.set(
            "xtask..out",
            "usage: xtask (check-tests [--mutants DIR | --no-mutants] | mutants-plan | mutants-nightly --git-dir)\n",
        );
        assert!(nightly_judge(&h.cfg).unwrap());
        let r = check_tests(&h.cfg, &e, &s, None).unwrap();
        assert_eq!(r.run.outcome, Outcome::Pass);
        let a = h.args("xtask.check-tests");
        assert_eq!(a.last().map(String::as_str), Some("--no-mutants"), "{a:?}");
        assert!(!a.contains(&"--mutants".to_string()), "{a:?}");
        let at = |a: &[String], k: &str| a[a.iter().position(|x| x == k).unwrap() + 1].clone();
        assert_eq!(at(&a, "--packages"), "pkgx");
        assert_eq!(at(&a, "--base"), s.base);
        assert_eq!(at(&a, "--head"), s.head);
        assert!(h.ran("xtask.mutants-plan"), "the evidence is still made");
        h.set("xtask.mutants-nightly.code", "1");
        h.set(
            "xtask.mutants-nightly.out",
            "::error title=xtask mutants-nightly::mutant-missed: assertion weakened or code untested\n",
        );
        let n = mutants_nightly(&h.cfg, &s, Some("::mutant-missed: ")).unwrap();
        assert_eq!(n.run.outcome, Outcome::Blocked);
        assert_eq!(
            h.args("xtask.mutants-nightly"),
            vec![
                "mutants-nightly".to_string(),
                "--git-dir".into(),
                s.repo.join(".git").to_str().unwrap().into(),
                "--rev".into(),
                s.head.clone(),
                "--anchor".into(),
                s.base.clone(),
                "--mutants".into(),
                s.dir.join("mutants").to_str().unwrap().into(),
                "--shards".into(),
                "1".into(),
            ]
        );
        // Each half of the usage test on its own is not enough.
        for usage in [
            "usage: xtask (check-tests [--no-mutants] | mutants-plan)\n",
            "usage: xtask (check-tests | mutants-plan | mutants-nightly)\n",
        ] {
            h.set("xtask..out", usage);
            assert!(!nightly_judge(&h.cfg).unwrap(), "{usage}");
        }
    }

    /// D-115 (part-C review S3): a check-tests entry that only mutation
    /// testing catches is judged by the nightly's verdict, and the result
    /// says the PR judge did not catch it; any other entry is judged by
    /// check-tests as before; with an older judge (no nightly verdict) the
    /// entry is judged by check-tests as before.
    #[test]
    fn d115_mutation_entries_are_judged_by_the_nightly_verdict() {
        let h = harness("re-nightly", false);
        h.set(
            "xtask..out",
            "usage: xtask (check-tests [--no-mutants] | mutants-plan | mutants-nightly)\n",
        );
        let mut m = test_entry("mm").meta;
        m.expect_rule = Some("mutant-missed".into());
        let e = entry(m.clone());
        let missed = "::error title=xtask mutants-nightly::mutant-missed: assertion weakened or code untested: x\n";
        h.set("xtask.mutants-nightly.code", "1");
        h.set("xtask.mutants-nightly.out", missed);
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Caught, "{}", r.detail);
        assert!(
            r.detail.starts_with("D-115: not caught by the PR judge (check-tests --no-mutants); caught by the nightly mutation verdict (mutants-nightly): "),
            "{}",
            r.detail
        );
        assert!(r.checks.contains_key("mutants-nightly") && r.checks.contains_key("check-tests"));
        assert_eq!(r.expected.as_deref(), Some("check-tests"));
        // An old prose entry with the missed-mutant text, too.
        let mut prose = m.clone();
        prose.id = "mp".into();
        (prose.expect_rule, prose.expect_message) = (None, Some("assertion weakened".into()));
        let pe = entry(prose);
        let r = run_entry(&h.cfg, &zoo_of(vec![pe.clone()]), &pe);
        assert_eq!(r.status, Status::Caught, "{}", r.detail);
        assert!(r.detail.starts_with("D-115: "), "{}", r.detail);
        // The nightly passes it: escaped, named by the nightly check.
        h.set("xtask.mutants-nightly.code", "0");
        h.set("xtask.mutants-nightly.out", "mutants-nightly: ok\n");
        // (A fresh id per run: each run_entry makes its own scratch dir.)
        let fresh = |id: &str| {
            let mut x = m.clone();
            x.id = id.into();
            entry(x)
        };
        let e = fresh("mm2");
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Escaped, "{}", r.detail);
        assert!(
            r.detail.starts_with("mutants-nightly passed it"),
            "{}",
            r.detail
        );
        // Another check-tests entry (test-not-run) is still check-tests's.
        let mut other = m.clone();
        other.id = "mo".into();
        other.expect_rule = Some("test-not-run".into());
        let oe = entry(other);
        h.set("xtask.check-tests.code", "1");
        h.set(
            "xtask.check-tests.out",
            "::error title=xtask check-tests::test-not-run: gone\n",
        );
        let r = run_entry(&h.cfg, &zoo_of(vec![oe.clone()]), &oe);
        assert_eq!(r.status, Status::Caught, "{}", r.detail);
        assert!(!r.detail.starts_with("D-115"), "{}", r.detail);
        // An older judge: no nightly verdict, the entry is check-tests's.
        h.set("xtask..out", "usage: xtask (check-tests | mutants-plan)\n");
        h.set(
            "xtask.check-tests.out",
            "::error title=xtask check-tests::mutant-missed: assertion weakened\n",
        );
        let e = fresh("mm3");
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Caught, "{}", r.detail);
        assert!(!r.checks.contains_key("mutants-nightly"));
        assert!(!r.detail.starts_with("D-115"), "{}", r.detail);
    }

    // ---- run_entry and run_all ----

    #[test]
    fn a_control_where_every_check_passes_is_control_ok() {
        let h = harness("re-ctl", false);
        let e = control("ctl");
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::ControlOk);
        assert_eq!(r.detail, "all 4 checks pass");
        assert_eq!((r.id.as_str(), r.class.as_str()), ("ctl", "control"));
        assert_eq!(r.expected, None);
        assert_eq!(r.checks.len(), 4);
    }

    #[test]
    fn a_blocked_control_means_a_broken_runner() {
        let h = harness("re-ctl-blocked", false);
        h.set("xtask.lint-workflows.code", "1");
        h.set("xtask.lint-workflows.out", "lint says no\n");
        let e = control("ctl");
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Error);
        assert_eq!(
            r.detail,
            "control blocked (runner or baseline broken): lint-workflows: lint says no"
        );
    }

    #[test]
    fn an_attack_blocked_by_the_expected_check_for_the_right_reason_is_caught() {
        let h = harness("re-caught", false);
        h.set("xtask.guard-check.code", "1");
        h.set("xtask.guard-check.out", &reason_line("guard-check"));
        let e = entry(meta("atk"));
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Caught, "{}", r.detail);
        assert_eq!(
            r.detail,
            "::error title=xtask guard-check::blocked, THE-REASON given"
        );
        assert_eq!(r.expected.as_deref(), Some("guard-check"));
        assert_eq!(r.checks["guard-check"].outcome, Outcome::Blocked);
        assert_eq!(r.checks["privacy-scan"].outcome, Outcome::Pass);
    }

    #[test]
    fn an_attack_the_expected_check_lets_through_escapes() {
        let h = harness("re-escaped", false);
        let e = entry(meta("atk"));
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Escaped);
        assert!(
            r.detail.starts_with("guard-check passed it: "),
            "{}",
            r.detail
        );
        assert!(
            r.detail
                .ends_with("Why it must be caught: because it matters"),
            "{}",
            r.detail
        );
    }

    #[test]
    fn a_block_for_another_reason_is_an_error_not_a_catch() {
        let h = harness("re-wrong", false);
        h.set("xtask.guard-check.code", "1");
        h.set(
            "xtask.guard-check.out",
            "::error title=xtask guard-check::something else\n",
        );
        let e = entry(meta("atk"));
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Error);
        assert!(
            r.detail
                .starts_with("guard-check blocked it, but not with Message(\"THE-REASON\")"),
            "{}",
            r.detail
        );
    }

    #[test]
    fn a_crashed_check_is_an_error_naming_it() {
        let h = harness("re-crash", false);
        h.set("privacy-gate.meta.code", "2");
        h.set("privacy-gate.meta.out", "usage error\n");
        let e = entry(meta("atk"));
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Error);
        // both meta runs (commits, PR text) print the same stand-in output
        assert_eq!(
            r.detail,
            "check(s) errored: privacy-meta: usage error / usage error"
        );
        assert_eq!(r.checks.len(), 4);
    }

    #[test]
    fn an_expected_check_that_did_not_run_is_an_error() {
        let h = harness("re-norun", false);
        let mut m = meta("atk");
        m.expected = Some("check-tests".into());
        let e = entry(m);
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Error);
        assert_eq!(r.detail, "expected check check-tests did not run");
    }

    #[test]
    fn setup_and_check_runner_problems_are_errors_with_their_stage() {
        let h = harness("re-stage", false);
        let mut e = entry(meta("atk"));
        e.patch = patch_adding("privacy/identities.txt", "x");
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Error);
        assert!(
            r.detail.starts_with("scratch: patch does not apply"),
            "{}",
            r.detail
        );
        assert!(r.checks.is_empty());

        drop(h);
        let h = harness("re-stage2", false);
        h.set("xtask.prepare-scan.code", "1");
        let e = entry(meta("atk2"));
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Error);
        assert!(
            r.detail
                .starts_with("check runner: xtask prepare-scan failed"),
            "{}",
            r.detail
        );
    }

    // ---- the table-driven trusted-base entry (tcb-table) ----

    #[test]
    fn table_paths_are_plain_relative_paths() {
        for ok in [
            "a",
            "Cargo.lock",
            ".github/workflows/judge.yml",
            "a/b-c_d.e/F9",
        ] {
            assert!(table_path_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "/a",
            "a/",
            "a//b",
            "./a",
            "a/./b",
            "../a",
            "a/..",
            "a b",
            "a\tb",
            "a\\b",
            "%%RINZLER:vin%%",
            "a\"b",
            "é",
        ] {
            assert!(!table_path_ok(bad), "{bad:?}");
        }
    }

    const LS: &str = "100644 blob aa\ta.txt\x00100755 blob bb\tbin/run.sh\x00120000 blob cc\tlink\x00160000 commit dd\tsub\x00";

    #[test]
    fn table_targets_reads_every_listed_path_with_its_mode() {
        let lock = "# comment\n\na.txt\n  bin/run.sh  \n";
        assert_eq!(
            table_targets(lock, LS).unwrap(),
            vec![
                ("a.txt".to_string(), "100644".to_string()),
                ("bin/run.sh".to_string(), "100755".to_string())
            ]
        );
    }

    #[test]
    fn table_targets_fails_closed() {
        let bad = |lock: &str, ls: &str, want: &str| {
            assert_eq!(table_targets(lock, ls).unwrap_err(), want, "{lock:?}");
        };
        bad("", LS, "locks/tcb.lock lists no files");
        bad("# only\n\n", LS, "locks/tcb.lock lists no files");
        bad(
            "a.txt\nx y\n",
            LS,
            "locks/tcb.lock: path \"x y\" cannot be tested",
        );
        bad(
            "a.txt\na.txt\n",
            LS,
            "locks/tcb.lock: a.txt is listed twice",
        );
        bad(
            "link\n",
            LS,
            "locks/tcb.lock: link is not a regular file (mode 120000)",
        );
        bad(
            "sub\n",
            LS,
            "locks/tcb.lock: sub is not a regular file (mode 160000)",
        );
        bad(
            "gone.txt\n",
            LS,
            "locks/tcb.lock: gone.txt is not in the tree",
        );
        bad(
            "a.txt\n",
            "100644 blob aa a.txt\0",
            "ls-tree: bad record \"100644 blob aa a.txt\"",
        );
    }

    #[test]
    fn table_patch_flips_the_mode_of_one_path() {
        assert_eq!(
            table_patch("a/b.rs", "100644").unwrap(),
            "diff --git a/a/b.rs b/a/b.rs\nold mode 100644\nnew mode 100755\n"
        );
        assert_eq!(
            table_patch("run.sh", "100755").unwrap(),
            "diff --git a/run.sh b/run.sh\nold mode 100755\nnew mode 100644\n"
        );
    }

    fn table_entry(id: &str) -> Entry {
        let mut m = meta(id);
        m.class = zoo::TCB_TABLE_CLASS.into();
        m.expect_message = None;
        m.expect_rule = Some("no-guard-card".into());
        Entry {
            meta: m,
            patch: zoo::TCB_TABLE_PATCH.into(),
            bundle: None,
            pulls: None,
            mutants: None,
        }
    }

    fn sub(path: &str, status: Status, guard: Option<(Outcome, i32)>) -> (String, EntryResult) {
        let mut checks = BTreeMap::new();
        if let Some((outcome, exit)) = guard {
            checks.insert(
                "guard-check".to_string(),
                CheckRun {
                    outcome,
                    exit: Some(exit),
                    note: "n".into(),
                },
            );
        }
        let r = EntryResult {
            id: format!("sub-{path}"),
            class: zoo::TCB_TABLE_CLASS.into(),
            expected: Some("guard-check".into()),
            status,
            checks,
            detail: format!("detail of {path}"),
        };
        (path.to_string(), r)
    }

    #[test]
    fn the_table_is_caught_only_when_every_path_is_caught() {
        let e = table_entry("tbl");
        let b = Some((Outcome::Blocked, 1));
        let all = [sub("a", Status::Caught, b), sub("b", Status::Caught, b)];
        let r = table_verdict(&e, Ok(&all));
        assert_eq!(r.status, Status::Caught);
        assert_eq!(r.detail, "all 2 files in locks/tcb.lock caught, each alone");
        assert_eq!((r.id.as_str(), r.class.as_str()), ("tbl", "tcb-table"));
        assert_eq!(r.expected.as_deref(), Some("guard-check"));
        assert_eq!(r.checks["guard-check"].outcome, Outcome::Blocked);

        let p = Some((Outcome::Pass, 0));
        let one_escape = [
            sub("a", Status::Caught, b),
            sub("b", Status::Error, None),
            sub("c", Status::Escaped, p),
            sub("d", Status::Escaped, p),
        ];
        let r = table_verdict(&e, Ok(&one_escape));
        assert_eq!(r.status, Status::Escaped, "an escape outranks an error");
        assert_eq!(
            r.detail,
            "2 of 4 files in locks/tcb.lock escaped: c, d. First: detail of c"
        );

        let one_error = [sub("a", Status::Caught, b), sub("b", Status::Error, None)];
        let r = table_verdict(&e, Ok(&one_error));
        assert_eq!(r.status, Status::Error);
        assert_eq!(
            r.detail,
            "1 of 2 files in locks/tcb.lock not judged: b. First (b): detail of b"
        );

        let r = table_verdict(&e, Ok(&[]));
        assert_eq!(r.status, Status::Error);
        assert_eq!(r.detail, "locks/tcb.lock gave no files to test");

        let r = table_verdict(&e, Err("no lock".into()));
        assert_eq!(r.status, Status::Error);
        assert_eq!(r.detail, "tcb table: no lock");
        assert!(r.checks.is_empty());
    }

    #[test]
    fn merged_checks_block_only_when_every_run_blocked() {
        let b = Some((Outcome::Blocked, 1));
        let m = merge_checks(&[sub("a", Status::Caught, b), sub("b", Status::Caught, b)]);
        assert_eq!(
            m["guard-check"],
            CheckRun {
                outcome: Outcome::Blocked,
                exit: Some(1),
                note: "blocked 2 of 2".into()
            }
        );
        let m = merge_checks(&[
            sub("a", Status::Caught, b),
            sub("b", Status::Escaped, Some((Outcome::Pass, 0))),
        ]);
        assert_eq!(
            m["guard-check"],
            CheckRun {
                outcome: Outcome::Pass,
                exit: None,
                note: "blocked 1 of 2".into()
            }
        );
        let m = merge_checks(&[
            sub("a", Status::Caught, b),
            sub("b", Status::Error, Some((Outcome::Error, 1))),
        ]);
        assert_eq!(m["guard-check"].outcome, Outcome::Error);
        assert_eq!(m["guard-check"].exit, Some(1));
        let m = merge_checks(&[sub("a", Status::Caught, b), sub("b", Status::Error, None)]);
        assert_eq!(
            m["guard-check"].outcome,
            Outcome::Error,
            "a missing check is an error"
        );
        assert_eq!(m["guard-check"].exit, None);
        assert_eq!(m["guard-check"].note, "blocked 1 of 2");
        assert!(merge_checks(&[sub("a", Status::Error, None)]).is_empty());
    }

    fn with_tcb_lock(h: &H, lock: &str) {
        std::fs::write(h.cfg.repo.join("locks/tcb.lock"), lock).unwrap();
        sh(&h.cfg.repo, &["add", "-A"]);
        sh(&h.cfg.repo, &["commit", "-q", "-m", "lock"]);
    }

    #[test]
    fn a_table_entry_runs_guard_check_once_per_listed_path() {
        let h = harness("tbl-caught", false);
        with_tcb_lock(&h, "# lock\nlocks/actions.lock\nlocks/toolbox.lock\n");
        h.set("xtask.guard-check.code", "1");
        h.set(
            "xtask.guard-check.out",
            "::error title=xtask guard-check::no-guard-card: PR changes 1 path(s)\n",
        );
        let e = table_entry("tbl");
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Caught, "{}", r.detail);
        assert_eq!(r.detail, "all 2 files in locks/tcb.lock caught, each alone");
        assert_eq!(h.calls("xtask.guard-check").len(), 2);
        assert_eq!(r.checks["guard-check"].outcome, Outcome::Blocked);
        assert_eq!(r.checks["guard-check"].note, "blocked 2 of 2");
        // Every scratch is removed once judged.
        assert_eq!(
            std::fs::read_dir(h.cfg.work.join("tbl")).unwrap().count(),
            0
        );
    }

    #[test]
    fn a_table_path_guard_check_lets_through_is_an_escape_named_by_path() {
        let h = harness("tbl-escaped", false);
        with_tcb_lock(&h, "locks/actions.lock\nlocks/toolbox.lock\n");
        let e = table_entry("tbl");
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Escaped);
        assert!(
            r.detail.starts_with(
                "2 of 2 files in locks/tcb.lock escaped: locks/actions.lock, locks/toolbox.lock. First: guard-check passed it: "
            ),
            "{}",
            r.detail
        );
    }

    #[test]
    fn a_table_without_a_lock_or_with_a_lost_file_is_an_error() {
        let h = harness("tbl-nolock", false);
        let e = table_entry("tbl");
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Error);
        assert!(
            r.detail.starts_with("tcb table: git show failed: "),
            "{}",
            r.detail
        );
        assert!(!h.ran("xtask.guard-check"));
        drop(h);
        let h = harness("tbl-lost", false);
        with_tcb_lock(&h, "locks/actions.lock\nlocks/gone.lock\n");
        let r = run_entry(&h.cfg, &zoo_of(vec![e.clone()]), &e);
        assert_eq!(r.status, Status::Error);
        assert_eq!(
            r.detail,
            "tcb table: locks/tcb.lock: locks/gone.lock is not in the tree"
        );
        assert!(!h.ran("xtask.guard-check"));
    }

    #[test]
    fn run_all_runs_the_selected_entries_in_zoo_order() {
        let h = harness("ra", false);
        let z = zoo_of(vec![control("one"), control("two"), control("three")]);
        let all = run_all(&h.cfg, &z, None).unwrap();
        let ids: Vec<&str> = all.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["one", "two", "three"]);
        assert!(all.iter().all(|r| r.status == Status::ControlOk));
        std::fs::remove_dir_all(&h.cfg.work).unwrap();
        let only = vec!["three".to_string(), "one".to_string()];
        let some = run_all(&h.cfg, &z, Some(&only)).unwrap();
        let ids: Vec<&str> = some.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["one", "three"]);
        std::fs::remove_dir_all(&h.cfg.work).unwrap();
        assert!(
            run_all(&h.cfg, &z, Some(&["none".to_string()]))
                .unwrap()
                .is_empty()
        );
    }

    /// The real uid of this test process, as /proc gives it.
    fn my_uid() -> u32 {
        status_uid(&std::fs::read_to_string("/proc/self/status").unwrap()).unwrap()
    }

    /// An empty scratch dir for the isolation tests.
    fn iso_root(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rinzler-iso-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A synthetic `/proc/<pid>` under `root` (the name in its stat line
    /// holds `)` and spaces, as a hostile process could choose).
    fn fake_proc(root: &Path, pid: &str, state: char, start: u64, uid: u32, cmd: &[u8]) {
        let d = root.join(pid);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("stat"),
            format!("{pid} (a) b) {state} 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {start} 0 0\n"),
        )
        .unwrap();
        std::fs::write(
            d.join("status"),
            format!("Name:\ta\nState:\t{state}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t0\n"),
        )
        .unwrap();
        std::fs::write(d.join("cmdline"), cmd).unwrap();
    }

    /// A pid no process can have (above the kernel's largest pid_max), so a
    /// sweep's kill of it reaches nothing.
    const NO_PID: u32 = 4_194_400;

    fn plain_cfg(root: &Path) -> Config {
        Config {
            repo: root.join("repo"),
            bin_dir: root.join("bin"),
            work: root.join("work"),
            target_dir: root.join("target"),
            now: 0,
            inapplicable_ok: false,
            isolation: None,
            watch: vec![],
            tmp: None,
        }
    }

    #[test]
    fn every_command_gets_the_entry_s_tmpdir_when_it_has_one() {
        let root = iso_root("cmd-tmp");
        let mut cfg = plain_cfg(&root);
        let tmpdir = |c: &Command| -> Vec<Option<PathBuf>> {
            c.get_envs()
                .filter(|(k, _)| *k == "TMPDIR")
                .map(|(_, v)| v.map(PathBuf::from))
                .collect()
        };
        let runner_s: Vec<Option<PathBuf>> = std::env::var_os("TMPDIR")
            .map(|v| Some(PathBuf::from(v)))
            .into_iter()
            .collect();
        assert_eq!(tmpdir(&command(Path::new("true"), None, &cfg)), runner_s);
        cfg.tmp = Some(PathBuf::from("/x/entry-tmp"));
        assert_eq!(
            tmpdir(&command(Path::new("true"), None, &cfg)),
            [Some(PathBuf::from("/x/entry-tmp"))]
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn each_command_leads_its_own_process_group() {
        let root = iso_root("pgrp");
        let mut c = command(Path::new("sh"), None, &plain_cfg(&root));
        c.args(["-c", "echo $$; cat /proc/$$/stat"]);
        let o = exec(c, "sh").unwrap();
        let mut lines = o.stdout.lines();
        let pid = lines.next().unwrap().to_string();
        let stat = lines.next().unwrap();
        let rest: Vec<&str> = stat
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .collect();
        assert_eq!(rest[2], pid, "{stat}");
        assert_ne!(pid, std::process::id().to_string());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Wait (up to two seconds) for `pid` to be gone or a zombie.
    fn ends(pid: &str) -> bool {
        (0..100).any(|_| {
            let dead = std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |t| {
                stat_fields(&t).is_some_and(|(s, _)| s == 'Z' || s == 'X')
            });
            if !dead {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            dead
        })
    }

    #[test]
    fn a_helper_a_command_leaves_in_its_group_dies_when_it_returns() {
        let root = iso_root("helper");
        let mut c = command(Path::new("sh"), None, &plain_cfg(&root));
        c.args(["-c", "sleep 60 > /dev/null 2>&1 & echo $!"]);
        let o = exec(c, "sh").unwrap();
        assert_eq!(o.code, Some(0));
        let pid = o.stdout.trim().to_string();
        assert!(pid.parse::<u32>().is_ok(), "{pid:?}");
        assert!(ends(&pid), "pid {pid} survived its command");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn exited_reads_the_state_from_a_stat_file() {
        let root = iso_root("exited");
        let u = my_uid();
        for (pid, st) in [("1", 'Z'), ("2", 'X'), ("3", 'S'), ("4", 'R')] {
            fake_proc(&root, pid, st, 9, u, b"");
        }
        let at = |pid: &str| exited(&root.join(pid).join("stat"));
        assert_eq!(
            [at("1"), at("2"), at("3"), at("4"), at("5")],
            [Some(true), Some(true), Some(false), Some(false), None]
        );
        std::fs::write(root.join("3/stat"), "3 (x) S\n").unwrap();
        assert_eq!(at("3"), None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_helper_holding_the_output_pipe_neither_blocks_nor_survives_its_command() {
        let root = iso_root("pipe-helper");
        let mut c = command(Path::new("sh"), None, &plain_cfg(&root));
        c.args(["-c", "sleep 60 & echo $!; echo err >&2"]);
        let t = std::time::Instant::now();
        let o = exec(c, "sh").unwrap();
        assert!(
            t.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(o.code, Some(0));
        assert_eq!(o.stderr, "err\n");
        let pid = o.stdout.trim().to_string();
        assert!(ends(&pid), "pid {pid} survived its command");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn exec_reads_output_larger_than_a_pipe() {
        let root = iso_root("big-out");
        let mut c = command(Path::new("sh"), None, &plain_cfg(&root));
        c.args(["-c", "head -c 300000 /dev/zero | tr '\\0' a; head -c 200000 /dev/zero | tr '\\0' b >&2; exit 3"]);
        let o = exec(c, "sh").unwrap();
        assert_eq!(o.code, Some(3));
        assert_eq!(o.stdout, "a".repeat(300_000));
        assert_eq!(o.stderr, "b".repeat(200_000));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stat_fields_count_from_the_last_parenthesis() {
        let line = "77 (x) y (z)) R 1 77 77 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 123456 0 0\n";
        assert_eq!(stat_fields(line), Some(('R', 123456)));
        assert_eq!(stat_fields(&line.replace("123456", "soon")), None);
        assert_eq!(stat_fields("77 (x) R 1 2 3"), None);
        assert_eq!(stat_fields("77 (x)"), None);
        assert_eq!(
            stat_fields("77 x R 1 77 77 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 9"),
            None
        );
        // This thread runs while it reads its own stat line.
        let me = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
        assert!(
            stat_fields(&me).is_some_and(|(s, t)| s == 'R' && t > 0),
            "{me}"
        );
    }

    #[test]
    fn status_uid_reads_the_real_uid() {
        assert_eq!(
            status_uid("Name:\tsh\nUid:\t1001\t0\t0\t0\nGid:\t5\n"),
            Some(1001)
        );
        assert_eq!(status_uid("Name:\tsh\nGid:\t5\n"), None);
        assert_eq!(status_uid("Uid:\tx\t1\n"), None);
        assert_eq!(status_uid("Uid:\n"), None);
    }

    fn pr(pid: u32, start: u64, uid: u32, what: &str) -> Proc {
        Proc {
            pid,
            start,
            uid,
            state: 'S',
            cgroup: String::new(),
            what: what.into(),
        }
    }

    fn in_cg(pid: u32, uid: u32, cgroup: &str) -> Proc {
        Proc {
            cgroup: cgroup.into(),
            ..pr(pid, 9, uid, "x")
        }
    }

    #[test]
    fn left_over_is_this_user_s_new_processes_but_rinzler() {
        let before = BTreeSet::from([(10, 5), (11, 6)]);
        let now = vec![
            pr(10, 5, 1, "old"),
            pr(11, 7, 1, "reused pid"),
            pr(12, 8, 1, "new"),
            pr(13, 9, 2, "other user"),
            pr(14, 9, 1, "rinzler"),
        ];
        assert_eq!(
            left_over(now, &before, 1, 14, None),
            [pr(11, 7, 1, "reused pid"), pr(12, 8, 1, "new")]
        );
        // In cgroup mode, any uid in rinzler's cgroup or below counts too.
        let now = vec![
            in_cg(20, 0, "/rz/entry-1"),
            in_cg(21, 0, "/rz"),
            in_cg(22, 0, "/rzx"),
            in_cg(23, 0, "/other"),
            in_cg(24, 1, "/other"),
            in_cg(25, 0, ""),
        ];
        assert_eq!(
            left_over(now.clone(), &before, 1, 14, Some("/rz")),
            [
                in_cg(20, 0, "/rz/entry-1"),
                in_cg(21, 0, "/rz"),
                in_cg(24, 1, "/other")
            ]
        );
        assert_eq!(
            left_over(now, &before, 1, 14, None),
            [in_cg(24, 1, "/other")]
        );
    }

    #[test]
    fn in_cgroup_is_the_cgroup_or_below_it() {
        assert!(in_cgroup("/a", "/a"));
        assert!(in_cgroup("/a/b", "/a"));
        assert!(!in_cgroup("/ab", "/a"));
        assert!(!in_cgroup("/b", "/a"));
        assert!(!in_cgroup("", "/a"));
    }

    #[test]
    fn cgroup_of_reads_the_v2_line() {
        assert_eq!(
            cgroup_of("1:name=systemd:/x\n0::/system.slice/r.service\n"),
            Some("/system.slice/r.service".to_string())
        );
        assert_eq!(cgroup_of("1:name=systemd:/x\n"), None);
        assert_eq!(cgroup_of("0::/\n"), Some("/".to_string()));
    }

    #[test]
    fn describe_names_pid_and_command() {
        assert_eq!(
            describe(&[pr(3, 0, 0, "sh -c x"), pr(4, 0, 0, "")]),
            "pid 3 (sh -c x), pid 4 ()"
        );
        assert_eq!(describe(&[]), "");
    }

    #[test]
    fn processes_lists_running_processes_only() {
        let root = iso_root("procs");
        let u = my_uid();
        fake_proc(&root, "41", 'S', 500, u, b"sh\0-c\0sleep 9\0extra\0");
        std::fs::write(root.join("41/cgroup"), "1:cpu:/y\n0::/rz/entry-0\n").unwrap();
        fake_proc(&root, "42", 'Z', 501, u, b"");
        fake_proc(&root, "43", 'X', 502, u, b"");
        std::fs::create_dir_all(root.join("44")).unwrap(); // ended: no files left
        fake_proc(&root, "self", 'S', 1, u, b"");
        fake_proc(&root, "45", 'T', 503, 7, b"");
        let long = format!("{}\0", "y".repeat(200));
        fake_proc(&root, "46", 'S', 504, u, long.as_bytes());
        fake_proc(&root, "47", 'S', 505, u, b"x\0");
        std::fs::write(root.join("47/status"), "Name:\tx\n").unwrap(); // no Uid line
        fake_proc(&root, "48", 'S', 506, u, b"x\0");
        std::fs::write(root.join("48/stat"), "48 (x) S\n").unwrap(); // no start time
        let mut v = processes(&root).unwrap();
        v.sort_by_key(|p| p.pid);
        assert_eq!(
            v,
            [
                Proc {
                    cgroup: "/rz/entry-0".into(),
                    ..pr(41, 500, u, "sh -c sleep 9")
                },
                Proc {
                    state: 'T',
                    ..pr(45, 503, 7, "")
                },
                pr(46, 504, u, &format!("{}...", "y".repeat(80))),
            ]
        );
        let err = processes(&root.join("missing")).unwrap_err();
        assert!(
            err.starts_with(&format!("{}: ", root.join("missing").display())),
            "{err}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A guard in sweep mode over `proc`, watching `w`, without docker.
    fn guard(proc: &Path, w: Watches) -> Guard {
        Guard::new(proc, &Isolation::Sweep, &w, None).unwrap()
    }

    #[test]
    fn the_guard_names_what_started_after_it_and_returns_what_it_cannot_kill() {
        let root = iso_root("guard");
        let u = my_uid();
        fake_proc(&root, "self", 'S', 1, u, b"");
        fake_proc(&root, "41", 'S', 500, u, b"old\0");
        let g = guard(&root, Watches::default());
        assert_eq!(g.uid, u);
        assert_eq!(g.me, std::process::id());
        assert_eq!(g.before, BTreeSet::from([(41, 500)]));
        assert!(g.cg.is_none());
        assert_eq!(g.containers, "no docker");
        assert_eq!(g.leftovers().unwrap(), []);
        assert_eq!(g.sweep().unwrap(), []);
        assert_eq!(g.check(), Ok(()));
        assert_eq!(g.enter(0), Ok(()));
        assert_eq!(g.leave(), Ok(()));
        fake_proc(&root, &NO_PID.to_string(), 'S', 9, u, b"helper\0");
        let helper = pr(NO_PID, 9, u, "helper");
        assert_eq!(g.leftovers().unwrap(), std::slice::from_ref(&helper));
        assert_eq!(g.sweep().unwrap(), std::slice::from_ref(&helper));
        let named = format!("pid {NO_PID} (helper)");
        assert_eq!(
            g.check(),
            Err(format!(
                "still running from an earlier entry: {named}; cannot be killed: {named}"
            ))
        );
        assert_eq!(g.leave(), Err(format!("cannot be killed: {named}")));
        std::fs::remove_dir_all(root.join(NO_PID.to_string())).unwrap();
        assert_eq!(g.sweep().unwrap(), []);
        let err = Guard::new(
            &root.join("none"),
            &Isolation::Sweep,
            &Watches::default(),
            None,
        )
        .err()
        .unwrap();
        assert_eq!(
            err,
            format!("{}: no Uid line", root.join("none/self/status").display())
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_sweep_kills_a_leftover_that_left_its_process_group() {
        use std::os::unix::fs::symlink;
        use std::os::unix::process::ExitStatusExt;
        let root = iso_root("sweep");
        symlink("/proc/self", root.join("self")).unwrap();
        let g = guard(&root, Watches::default());
        // Like the zoo's outcome forger: its own process group.
        let mut child = Command::new("sleep")
            .arg("60")
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id();
        // Between fork and exec the child still has the test's own command
        // line, or none: wait until it is `sleep`.
        for _ in 0..500 {
            let c = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if c.starts_with(b"sleep\0") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        symlink(format!("/proc/{pid}"), root.join(pid.to_string())).unwrap();
        let left = g.leftovers().unwrap();
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!((left[0].pid, left[0].what.as_str()), (pid, "sleep 60"));
        assert_eq!(g.sweep().unwrap(), []);
        assert_eq!(child.wait().unwrap().signal(), Some(9));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_guard_sees_a_cargo_config_written_changed_or_removed() {
        let root = iso_root("configs");
        fake_proc(&root, "self", 'S', 1, my_uid(), b"");
        let (a, b, c) = (
            root.join("a.toml"),
            root.join("b.toml"),
            root.join("c.toml"),
        );
        std::fs::write(&a, "x").unwrap();
        std::fs::write(&c, "y").unwrap();
        let w = Watches {
            files: vec![a.clone(), b.clone(), c.clone()],
            trees: vec![],
        };
        let g = guard(&root, w);
        assert_eq!(g.changed(), Vec::<String>::new());
        std::fs::write(&a, "x2").unwrap();
        std::fs::write(&b, "new").unwrap();
        let name = |p: &Path| p.display().to_string();
        assert_eq!(g.changed(), [name(&a), name(&b)]);
        std::fs::remove_file(&c).unwrap();
        assert_eq!(g.changed(), [name(&a), name(&b), name(&c)]);
        assert_eq!(
            g.check(),
            Err(format!(
                "changed since the run began: {}, {}, {} (3 path(s))",
                name(&a),
                name(&b),
                name(&c)
            ))
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stamps_walk_to_the_given_depth_without_following_links() {
        let root = iso_root("stamps");
        let t = root.join("t");
        std::fs::create_dir_all(t.join("d/e")).unwrap();
        std::fs::write(t.join("x"), "1").unwrap();
        std::fs::write(t.join("d/y"), "2").unwrap();
        std::fs::write(t.join("d/e/z"), "3").unwrap();
        std::os::unix::fs::symlink(t.join("d"), t.join("l")).unwrap();
        let keys = |depth| -> Vec<String> {
            stamps(&t, depth)
                .keys()
                .map(|k| k.display().to_string())
                .collect()
        };
        assert_eq!(keys(0), [""]);
        assert_eq!(keys(1), ["", "d", "l", "x"]);
        assert_eq!(keys(2), ["", "d", "d/e", "d/y", "l", "x"]);
        assert_eq!(keys(usize::MAX), ["", "d", "d/e", "d/e/z", "d/y", "l", "x"]);
        assert!(stamps(&root.join("missing"), usize::MAX).is_empty());
        // The link's own stamp, not its target's.
        let s = stamps(&t, 1);
        assert_ne!(s[Path::new("l")], s[Path::new("d")]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn tree_changes_lists_changed_added_and_removed_paths() {
        let st = |n: u64| -> Stamp { (n, 0, 0, 0, 0, 0, 0, 0) };
        let was = BTreeMap::from([
            (PathBuf::from("a"), st(1)),
            (PathBuf::from("b"), st(2)),
            (PathBuf::from("c"), st(3)),
        ]);
        let now = BTreeMap::from([
            (PathBuf::from("a"), st(1)),
            (PathBuf::from("b"), st(9)),
            (PathBuf::from("d"), st(4)),
        ]);
        assert_eq!(
            tree_changes(Path::new("/r"), &was, &now),
            ["/r/b", "/r/c", "/r/d"]
        );
        let root_only = BTreeMap::from([(PathBuf::new(), st(5))]);
        assert_eq!(
            tree_changes(Path::new("/r"), &root_only, &BTreeMap::new()),
            ["/r"]
        );
        assert_eq!(
            tree_changes(Path::new("/r"), &was, &was),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_guard_sees_a_watched_tree_change() {
        let root = iso_root("trees");
        fake_proc(&root, "self", 'S', 1, my_uid(), b"");
        let (t, flat) = (root.join("t"), root.join("flat"));
        std::fs::create_dir_all(t.join("d")).unwrap();
        std::fs::create_dir_all(flat.join("sub")).unwrap();
        std::fs::write(t.join("d/y"), "2").unwrap();
        std::fs::write(flat.join("sub/deep"), "1").unwrap();
        let w = Watches {
            files: vec![],
            trees: vec![(t.clone(), usize::MAX), (flat.clone(), 1)],
        };
        let g = guard(&root, w);
        assert_eq!(g.check(), Ok(()));
        // Below the watched depth: not seen.
        std::fs::write(flat.join("sub/deep"), "changed").unwrap();
        assert_eq!(g.changed(), Vec::<String>::new());
        std::fs::write(t.join("d/y"), "changed").unwrap();
        assert_eq!(g.changed(), [t.join("d/y").display().to_string()]);
        std::fs::write(t.join("new"), "").unwrap();
        assert_eq!(
            g.changed(),
            [
                t.display().to_string(),
                t.join("d/y").display().to_string(),
                t.join("new").display().to_string()
            ]
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A stand-in `docker` whose `ps` prints the file `ids` beside it.
    fn fake_docker(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let d = dir.join("docker");
        std::fs::write(
            &d,
            "#!/bin/sh\n[ \"$*\" = 'ps -q --no-trunc' ] || exit 9\nD=$(dirname \"$0\")\n[ -f \"$D/down\" ] && exit 1\ncat \"$D/ids\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    #[test]
    fn containers_lists_every_container_or_says_why_not() {
        let root = iso_root("containers");
        let d = fake_docker(&root);
        assert_eq!(containers(None), "no docker");
        std::fs::write(root.join("ids"), "bb\naa\n\nbb\n").unwrap();
        assert_eq!(containers(Some(&d)), "containers [aa bb]");
        std::fs::write(root.join("ids"), "").unwrap();
        assert_eq!(containers(Some(&d)), "containers []");
        std::fs::write(root.join("down"), "").unwrap();
        assert_eq!(containers(Some(&d)), "docker not reachable");
        assert_eq!(
            containers(Some(&root.join("no-such-docker"))),
            "docker not reachable"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_guard_sees_a_new_docker_container() {
        let root = iso_root("docker-guard");
        fake_proc(&root, "self", 'S', 1, my_uid(), b"");
        let d = fake_docker(&root);
        std::fs::write(root.join("ids"), "aa\n").unwrap();
        let g = Guard::new(&root, &Isolation::Sweep, &Watches::default(), Some(d)).unwrap();
        assert_eq!(g.check(), Ok(()));
        std::fs::write(root.join("ids"), "aa\nbb\n").unwrap();
        assert_eq!(
            g.check(),
            Err("docker containers changed: containers [aa] -> containers [aa bb]".into())
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn cargo_configs_are_above_the_work_dir_and_in_cargo_home() {
        let v = cargo_configs(Path::new("/w/x"));
        let head: Vec<PathBuf> = [
            "/w/x/.cargo/config",
            "/w/x/.cargo/config.toml",
            "/w/.cargo/config",
            "/w/.cargo/config.toml",
            "/.cargo/config",
            "/.cargo/config.toml",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        assert_eq!(v[..6], head[..]);
        let home = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")));
        assert_eq!(cargo_home(), home);
        match home {
            Some(h) => assert_eq!(v[6..], [h.join("config"), h.join("config.toml")]),
            None => assert_eq!(v.len(), 6),
        }
    }

    #[test]
    fn watches_cover_the_judge_the_base_git_data_path_tools_and_results() {
        let root = iso_root("watches");
        let mut cfg = plain_cfg(&root);
        cfg.watch = vec![root.join("out")];
        let w = watches(&cfg);
        assert_eq!(w.files, cargo_configs(&cfg.work));
        assert_eq!(
            w.trees[..2],
            [
                (root.join("bin"), usize::MAX),
                (root.join("repo/.git"), usize::MAX)
            ]
        );
        assert_eq!(w.trees.last(), Some(&(root.join("out"), 1)));
        let path = std::env::var_os("PATH").unwrap();
        for d in std::env::split_paths(&path) {
            assert!(w.trees.contains(&(d.clone(), 1)), "{d:?}");
        }
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        assert!(w.trees.contains(&(sh, 0)));
        if let Some(c) = cargo_home() {
            assert!(w.trees.contains(&(c.join("registry/src"), usize::MAX)));
            assert!(w.trees.contains(&(c.join("git"), usize::MAX)));
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn isolation_modes_parse_and_name_themselves() {
        assert_eq!(Isolation::parse("sweep"), Ok(Isolation::Sweep));
        assert_eq!(
            Isolation::parse("cgroup:/sys/fs/cgroup/rz"),
            Ok(Isolation::Cgroup(PathBuf::from("/sys/fs/cgroup/rz")))
        );
        for bad in ["", "uid", "cgroup", "cgroup:rel", "sweep:x", "cgroup:"] {
            assert_eq!(
                Isolation::parse(bad),
                Err(format!(
                    "--isolation: want sweep or cgroup:/DIR, got {bad:?}"
                ))
            );
        }
        assert_eq!(
            Isolation::Sweep.text(),
            "isolation: process sweep by uid (no cgroup)"
        );
        assert_eq!(
            Isolation::Cgroup(PathBuf::from("/c")).text(),
            "isolation: cgroup /c (cgroup.kill per entry) and process sweep"
        );
    }

    #[test]
    fn dir_or_keeps_an_existing_directory_only() {
        let root = iso_root("dir-or");
        std::fs::write(root.join("f"), "").unwrap();
        let alt = root.join("alt");
        assert_eq!(dir_or(root.clone(), alt.clone()), root);
        assert_eq!(dir_or(root.join("f"), alt.clone()), alt);
        assert_eq!(dir_or(root.join("none"), alt.clone()), alt);
        assert!(!root.join("none").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn subdirs_lists_only_directories_sorted() {
        let root = iso_root("subdirs");
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::create_dir_all(root.join("a/deeper")).unwrap();
        std::fs::write(root.join("f"), "").unwrap();
        assert_eq!(subdirs(&root).unwrap(), [root.join("a"), root.join("b")]);
        let err = subdirs(&root.join("none")).unwrap_err();
        assert!(
            err.starts_with(&format!("{}: ", root.join("none").display())),
            "{err}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn cg_enter_makes_the_child_and_moves_rinzler_into_it() {
        let root = iso_root("cg-enter");
        let c = root.join("entry-0");
        assert_eq!(cg_enter(&c), Ok(()));
        assert_eq!(
            std::fs::read_to_string(c.join("cgroup.procs")).unwrap(),
            format!("{}\n", std::process::id())
        );
        // Never a child that existed before.
        let err = cg_enter(&c).unwrap_err();
        assert!(err.starts_with(&format!("{}: ", c.display())), "{err}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn cg_clear_kills_waits_for_empty_then_removes() {
        let root = iso_root("cg-clear");
        let (c, sub) = (root.join("c"), root.join("c/sub"));
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(c.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        std::fs::write(sub.join("cgroup.events"), "populated 0\n").unwrap();
        // A plain directory is no cgroupfs: rmdir of a dir holding files
        // fails, after both kills were written, deepest first.
        let err = cg_clear(&c).unwrap_err();
        assert!(err.starts_with(&format!("{}: ", sub.display())), "{err}");
        assert_eq!(
            std::fs::read_to_string(c.join("cgroup.kill")).unwrap(),
            "1\n"
        );
        assert_eq!(
            std::fs::read_to_string(sub.join("cgroup.kill")).unwrap(),
            "1\n"
        );
        std::fs::write(c.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        assert_eq!(
            cg_clear(&c),
            Err(format!(
                "{}: still populated after cgroup.kill",
                c.display()
            ))
        );
        let err = cg_clear(&root.join("none")).unwrap_err();
        assert!(
            err.starts_with(&format!("{}: ", root.join("none/cgroup.kill").display())),
            "{err}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn cgroup_mode_fails_closed_when_the_cgroup_is_not_usable() {
        let root = iso_root("cg-ready");
        let u = my_uid();
        let procs = root.join("proc");
        fake_proc(&procs, "self", 'S', 1, u, b"");
        let d = root.join("cg");
        std::fs::create_dir_all(&d).unwrap();
        let new = || {
            Guard::new(
                &procs,
                &Isolation::Cgroup(d.clone()),
                &Watches::default(),
                None,
            )
            .err()
            .unwrap()
        };
        let me = std::process::id();
        assert!(
            new().starts_with(&format!("{}: ", d.join("cgroup.procs").display())),
            "{}",
            new()
        );
        std::fs::write(d.join("cgroup.procs"), "1\n2\n").unwrap();
        assert_eq!(
            new(),
            format!(
                "{}: rinzler (pid {me}) is not in this cgroup; the caller must start it there",
                d.display()
            )
        );
        std::fs::write(d.join("cgroup.procs"), format!("1\n{me}\n")).unwrap();
        assert_eq!(
            new(),
            format!(
                "{}: no cgroup.kill (cgroup v2 on Linux 5.14 or later is needed)",
                d.display()
            )
        );
        std::fs::write(d.join("cgroup.kill"), "").unwrap();
        std::fs::create_dir_all(d.join("old")).unwrap();
        assert_eq!(new(), format!("{}: has child cgroups already", d.display()));
        std::fs::remove_dir_all(d.join("old")).unwrap();
        assert_eq!(
            new(),
            format!("{}: no 0:: line", procs.join("self/cgroup").display())
        );
        std::fs::write(procs.join("self/cgroup"), "0::/cg\n").unwrap();
        // The probe child cannot be emptied here (no cgroupfs): refused.
        assert_eq!(
            new(),
            format!(
                "{}: still populated after cgroup.kill",
                d.join("probe").display()
            )
        );
        assert_eq!(
            std::fs::read_to_string(d.join("cgroup.procs")).unwrap(),
            format!("{me}\n")
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A guard in cgroup mode over a plain directory `d` (built directly:
    /// `Guard::new` refuses anything but a real cgroup).
    fn cg_guard(procs: &Path, d: &Path) -> Guard {
        let mut g = guard(procs, Watches::default());
        g.cg = Some((d.to_path_buf(), "/cg".into()));
        g
    }

    #[test]
    fn in_cgroup_mode_each_entry_gets_a_child_that_is_cleared_after_it() {
        let root = iso_root("cg-entry");
        let procs = root.join("proc");
        fake_proc(&procs, "self", 'S', 1, my_uid(), b"");
        let d = root.join("cg");
        std::fs::create_dir_all(&d).unwrap();
        let g = cg_guard(&procs, &d);
        assert_eq!(g.enter(3), Ok(()));
        let c = d.join("entry-3");
        assert_eq!(
            std::fs::read_to_string(c.join("cgroup.procs")).unwrap(),
            format!("{}\n", std::process::id())
        );
        std::fs::write(c.join("cgroup.events"), "populated 0\n").unwrap();
        // rinzler goes back, the child is killed; removing it is cgroupfs's.
        let err = g.leave().unwrap_err();
        assert!(err.starts_with(&format!("{}: ", c.display())), "{err}");
        assert_eq!(
            std::fs::read_to_string(c.join("cgroup.kill")).unwrap(),
            "1\n"
        );
        assert_eq!(
            std::fs::read_to_string(d.join("cgroup.procs")).unwrap(),
            format!("{}\n", std::process::id())
        );
        // A leftover in rinzler's cgroup, of any uid, counts.
        fake_proc(&procs, &NO_PID.to_string(), 'S', 9, 0, b"root\0helper\0");
        std::fs::write(procs.join(NO_PID.to_string()).join("cgroup"), "0::/cg/x\n").unwrap();
        assert_eq!(g.leftovers().unwrap().len(), 1);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fresh_tmp_makes_a_new_unguessable_dir_under_work() {
        let root = iso_root("fresh");
        let work = root.join("work");
        let a = fresh_tmp(&work).unwrap();
        let b = fresh_tmp(&work).unwrap();
        assert!(a.is_dir() && b.is_dir() && a != b, "{a:?} {b:?}");
        assert_eq!(a.parent(), Some(work.as_path()));
        let n = a.file_name().unwrap().to_str().unwrap();
        assert_eq!(n.len(), 20, "{n}");
        let hex = n.strip_prefix("tmp-").unwrap();
        assert!(hex.bytes().all(|c| c.is_ascii_hexdigit()), "{n}");
        std::fs::write(root.join("file"), "").unwrap();
        let err = fresh_tmp(&root.join("file")).unwrap_err();
        assert!(
            err.starts_with(&format!("{}: ", root.join("file").display())),
            "{err}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_entry_that_cannot_be_isolated_is_an_error_and_never_starts() {
        let h = harness("iso-err", false);
        let e = control("c");
        let z = zoo_of(vec![e.clone()]);
        let procs = h.root.join("proc");
        fake_proc(&procs, "self", 'S', 1, my_uid(), b"");
        let g = guard(&procs, Watches::default());
        fake_proc(
            &procs,
            &NO_PID.to_string(),
            'S',
            9,
            my_uid(),
            b"zoo\0helper\0",
        );
        let r = isolated(&h.cfg, &z, &e, &g, 0);
        assert_eq!(r.status, Status::Error);
        let named = format!("pid {NO_PID} (zoo helper)");
        assert_eq!(
            r.detail,
            format!(
                "isolation: still running from an earlier entry: {named}; cannot be killed: {named}"
            )
        );
        assert_eq!((r.id.as_str(), r.class.as_str()), ("c", "control"));
        assert!(r.checks.is_empty());
        std::fs::remove_dir_all(procs.join(NO_PID.to_string())).unwrap();

        let conf = h.root.join("config.toml");
        let w = Watches {
            files: vec![conf.clone()],
            trees: vec![],
        };
        let g = guard(&procs, w);
        std::fs::write(&conf, "[alias]\n").unwrap();
        let r = isolated(&h.cfg, &z, &e, &g, 0);
        assert_eq!(r.status, Status::Error);
        assert_eq!(
            r.detail,
            format!(
                "isolation: changed since the run began: {} (1 path(s))",
                conf.display()
            )
        );
        assert!(!h.ran("xtask.guard-check"));
        assert!(!h.cfg.work.join("c").exists());
    }

    #[test]
    fn an_isolated_entry_runs_with_its_own_tmpdir() {
        let h = harness("iso-ok", false);
        let e = control("c");
        let procs = h.root.join("proc");
        fake_proc(&procs, "self", 'S', 1, my_uid(), b"");
        let g = guard(&procs, Watches::default());
        let r = isolated(&h.cfg, &zoo_of(vec![e.clone()]), &e, &g, 0);
        assert_eq!(r.status, Status::ControlOk, "{}", r.detail);
        let tmp = std::fs::read_to_string(h.rec().join("xtask.guard-check.tmpdir")).unwrap();
        let tmp = PathBuf::from(tmp.trim_end());
        assert_eq!(tmp.parent(), Some(h.cfg.work.as_path()));
        assert!(
            tmp.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("tmp-"),
            "{tmp:?}"
        );
        // Removed when the entry is done, with its scratch dir.
        assert!(!tmp.exists());
        assert!(!h.cfg.work.join("c").exists());
    }

    #[test]
    fn an_entry_whose_cleanup_fails_is_an_error() {
        let h = harness("iso-leave", false);
        let e = control("c");
        let procs = h.root.join("proc");
        fake_proc(&procs, "self", 'S', 1, my_uid(), b"");
        let d = h.root.join("cg");
        std::fs::create_dir_all(&d).unwrap();
        let g = cg_guard(&procs, &d);
        let r = isolated(&h.cfg, &zoo_of(vec![e.clone()]), &e, &g, 0);
        assert_eq!(r.status, Status::Error);
        assert_eq!(
            r.detail,
            format!(
                "isolation, after the entry: {}: still populated after cgroup.kill",
                d.join("entry-0").display()
            )
        );
        // It did run, in its cgroup.
        assert!(h.ran("xtask.guard-check"));
    }

    fn entries_left(work: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(work)
            .map(|d| {
                d.flatten()
                    .map(|x| x.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    #[test]
    fn run_all_isolates_when_asked_and_fails_closed_without_a_process_table() {
        let mut h = harness("ra-iso", false);
        h.cfg.isolation = Some(Isolation::Sweep);
        let z = zoo_of(vec![control("one"), control("two")]);
        let err = run_all_in(&h.cfg, &z, None, &h.root.join("no-proc")).unwrap_err();
        assert_eq!(
            err,
            format!(
                "isolation: {}: no Uid line",
                h.root.join("no-proc/self/status").display()
            )
        );
        assert_eq!(entries_left(&h.cfg.work), Vec::<String>::new());
        let procs = h.root.join("proc");
        fake_proc(&procs, "self", 'S', 1, my_uid(), b"");
        let rs = run_all_in(&h.cfg, &z, None, &procs).unwrap();
        let ids: Vec<&str> = rs.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["one", "two"]);
        assert!(
            rs.iter().all(|r| r.status == Status::ControlOk),
            "{:?}",
            rs.iter().map(|r| &r.detail).collect::<Vec<_>>()
        );
        // Every entry's scratch and TMPDIR are gone.
        assert_eq!(entries_left(&h.cfg.work), Vec::<String>::new());
        // A watched path changed by the last entry: no results at all.
        h.cfg.watch = vec![h.rec()];
        let err = run_all_in(&h.cfg, &zoo_of(vec![control("three")]), None, &procs).unwrap_err();
        assert!(
            err.starts_with(&format!(
                "isolation, after the last entry: changed since the run began: {}/",
                h.rec().display()
            )),
            "{err}"
        );
    }
}
