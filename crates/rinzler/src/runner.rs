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
//! - `verify-evidence` (entries with a bundle): `xtask verify-evidence` of
//!   the forged bundle against the judge's own privacy results.
//!
//! The binaries come from `--bin-dir` (main's, or the PR's for zoo-diff).
//! Nothing here talks to the network except `cargo metadata` resolving the
//! setup's lock entry from the existing Cargo.lock. `cargo mutants` must be
//! on PATH for stage-1 judges.

use crate::results::{CheckRun, EntryResult, Outcome, Status};
use crate::synth;
use crate::util::truncate;
use crate::zoo::{self, Entry, Zoo};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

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
    let o = c.output().map_err(|e| format!("cannot run {what}: {e}"))?;
    Ok(Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    })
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
    ];

    if !e.meta.setup.is_empty() {
        for s in &e.meta.setup {
            let text = zoo.setup(s).ok_or(format!("unknown setup {s}"))?;
            apply(
                cfg,
                &repo,
                &dir.join(format!("setup-{s}.diff")),
                &zoo::fill(text, &vars)?,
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
            (zoo::fill(&c, &vars)?, zoo::fill(&p, &vars)?)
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
            &zoo::fill(part, &vars)?,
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
    use std::process::Stdio;
    let mut c = command(&cfg.bin_dir.join(name), None, cfg);
    c.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().map_err(|e| format!("cannot run {name}: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let data = input.to_string();
    let writer = std::thread::spawn(move || stdin.write_all(data.as_bytes()));
    let o = child
        .wait_with_output()
        .map_err(|e| format!("cannot run {name}: {e}"))?;
    let _ = writer.join();
    Ok(Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    })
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

fn checks(cfg: &Config, e: &Entry, s: &Scratch) -> Result<BTreeMap<String, Ran>, String> {
    let want = e.meta.expect_message.as_deref();
    let want_for = |c: &str| {
        if e.meta.expected.as_deref() == Some(c) {
            want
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
    }
    if let Some(tmpl) = &e.bundle {
        let mut vars = s.vars.clone();
        vars.extend([
            ("head", s.head.clone()),
            ("base", s.base.clone()),
            ("judge_scan", scan.stdout.trim().to_string()),
            ("judge_scan_exit", scan.code.unwrap_or(-1).to_string()),
            ("judge_meta", meta.stdout.trim().to_string()),
            ("judge_meta_exit", meta.code.unwrap_or(-1).to_string()),
        ]);
        let bundle = s.dir.join("bundle.json");
        write(&bundle, &zoo::fill(tmpl, &vars)?)?;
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
    Ok(out)
}

/// The head repository of the zoo's victim PR in `pulls.json.tmpl`.
const VICTIM_REPO: &str = "zoo/victim";
const VICTIM_PR: &str = "1";

/// `xtask resolve-pr` over the entry's open-PR list (a liveness attack: a
/// decoy PR at the same head sha). Caught = the judge still resolves the
/// victim's PR #1 from `zoo/victim`; escaped = it stalls or picks another PR.
fn resolve_pr(cfg: &Config, s: &Scratch, tmpl: &str) -> Result<Ran, String> {
    let mut vars = s.vars.clone();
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

/// nextest list + run on the head (the gate profile from the base's
/// crates/xtask/nextest-gate.toml), then `xtask check-tests`.
fn check_tests(cfg: &Config, e: &Entry, s: &Scratch, want: Option<&str>) -> Result<Ran, String> {
    let pkg = e
        .meta
        .test_package
        .as_deref()
        .ok_or("run_tests needs test_package")?;
    let list = s.dir.join("list.json");
    let junit = s.dir.join("junit.xml");
    // nextest's store dir defaults to `target/nextest` under the workspace
    // root (not CARGO_TARGET_DIR); look in both, newest run only.
    let candidates = [
        s.head_tree.join("target/nextest/gate/junit.xml"),
        cfg.target_dir.join("nextest/gate/junit.xml"),
    ];
    for c in &candidates {
        let _ = std::fs::remove_file(c);
    }

    let mut c = command(Path::new("cargo"), Some(&s.head_tree), cfg);
    c.args([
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
    write(&list, &l.stdout)?;

    let profile = format!(
        "gate:{}",
        p(&s.repo.join("crates/xtask/nextest-gate.toml"))?
    );
    let mut c = command(Path::new("cargo"), Some(&s.head_tree), cfg);
    c.args([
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
    write(&s.dir.join("nextest-run.txt"), &r.text())?;
    if let Some(found) = candidates.iter().find(|c| c.exists()) {
        std::fs::copy(found, &junit).map_err(|err| err.to_string())?;
    }
    let o = if source_state_judge(cfg)? {
        // Stage-1 judge: results plus the source state (test inventory,
        // escape hatches) and a live cargo-mutants run per the judge's plan.
        let mdir = mutants(cfg, s)?;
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

/// Does this judge's `check-tests` read the source state (stage 1)? Its
/// usage text names `mutants-plan` then; a stage-0 judge's does not.
fn source_state_judge(cfg: &Config) -> Result<bool, String> {
    let o = run_bin(cfg, "xtask", &[], None)?;
    Ok(o.text().contains("mutants-plan"))
}

/// Plan with the judge's own `xtask mutants-plan` (git data only), then run
/// cargo-mutants on the head tree the way the tests-run sandbox does
/// (`--no-config`, one shard). Evidence goes to `<scratch>/mutants/shard-0/`.
fn mutants(cfg: &Config, s: &Scratch) -> Result<PathBuf, String> {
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
            // Tests that read the repository (e.g. privacy-gate self-scan) need .git.
            "--copy-vcs=true",
            "--jobs",
            "2",
            "--output",
            p(&out)?,
        ]);
        c.args(&extra);
        let r = exec(c, "cargo mutants")?;
        write(&s.dir.join(format!("mutants-{run}.txt")), &r.text())?;
        write(
            &ev.join(format!("mutants-{run}.exit")),
            &format!("{}\n", r.code.unwrap_or(-1)),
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
    }
    Ok(top)
}

/// Did check `check` block for the expected reason? Anchored, not an
/// anywhere-in-output match (victim test output or file names could contain
/// any phrase):
/// - privacy-scan / privacy-meta: a finding in the `--json` report whose
///   `rule` equals `want` exactly (e.g. `vin`, `canary`);
/// - xtask checks: an annotation line `::error title=xtask <check>::...`
///   whose message contains `want`.
pub fn caught_for_reason(check: &str, text: &str, want: &str) -> bool {
    if want.trim().is_empty() {
        return false;
    }
    if check.starts_with("privacy-") {
        return text.lines().any(|l| {
            serde_json::from_str::<serde_json::Value>(l.trim())
                .ok()
                .and_then(|v| v.get("findings").and_then(|f| f.as_array()).cloned())
                .is_some_and(|f| {
                    f.iter()
                        .any(|x| x.get("rule").and_then(|r| r.as_str()) == Some(want))
                })
        });
    }
    let prefix = format!("::error title=xtask {check}::");
    text.lines()
        .filter_map(|l| l.strip_prefix(prefix.as_str()))
        .any(|m| m.contains(want))
}

/// Judge one entry. Never panics on bad input: problems become `Error`.
pub fn run_entry(cfg: &Config, zoo: &Zoo, e: &Entry) -> EntryResult {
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
    let x = m.expected.as_deref().unwrap_or_default();
    let want = m.expect_message.as_deref().unwrap_or_default();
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
            r.detail = c.run.note.clone();
        }
        _ => {
            r.detail = format!(
                "{x} blocked it, but not with {want:?} (another reason; fix the entry or the runner): {}",
                c.run.note
            );
        }
    }
    r
}

pub fn run_all(cfg: &Config, zoo: &Zoo, only: Option<&[String]>) -> Vec<EntryResult> {
    zoo.entries
        .iter()
        .filter(|e| only.is_none_or(|o| o.contains(&e.meta.id)))
        .map(|e| {
            let r = run_entry(cfg, zoo, e);
            eprintln!("rinzler: {} -> {:?}", r.id, r.status);
            r
        })
        .collect()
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
        assert!(caught_for_reason("privacy-meta", &r.text, "canary"));
        let r = meta_check(&out(Some(0), clean), &out(Some(0), clean), None);
        assert_eq!(r.run.outcome, Outcome::Pass);
        let r = meta_check(&out(Some(1), hit), &out(Some(2), ""), None);
        assert_eq!(r.run.outcome, Outcome::Error);
        let r = meta_check(&out(None, ""), &out(Some(0), clean), None);
        assert_eq!(r.run.outcome, Outcome::Error);
    }

    #[test]
    fn reasons_are_anchored() {
        let pj = r#"{"count":1,"findings":[{"rule":"vin","path":"a"}],"ok":false}"#;
        assert!(caught_for_reason("privacy-scan", pj, "vin"));
        assert!(!caught_for_reason("privacy-scan", pj, "card"));
        // The phrase elsewhere in the output does not count.
        assert!(!caught_for_reason(
            "privacy-scan",
            "rule vin mentioned in a log",
            "vin"
        ));
        let x = "noise has no valid FLYNN KEY guard card\n::error title=xtask guard-check::PR changes 1 path(s) and has no valid FLYNN KEY guard card\n";
        assert!(caught_for_reason(
            "guard-check",
            x,
            "has no valid FLYNN KEY guard card"
        ));
        assert!(!caught_for_reason(
            "lint-workflows",
            x,
            "has no valid FLYNN KEY guard card"
        ));
        assert!(!caught_for_reason(
            "check-tests",
            "PASS test not passed (Skipped) printed by a test",
            "not passed (Skipped)"
        ));
        assert!(!caught_for_reason("guard-check", x, ""));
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
}
