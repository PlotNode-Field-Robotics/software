//! End to end: real git repositories on disk stand in for GitHub (upstream and
//! the bot fork) and a fake API stands in for `gh`. The private identifier list
//! is synthetic. Structural leaks (an email) are assembled at runtime, so this
//! file never holds a value the repository's own gate would flag.

use courier::Settings;
use courier::github::{self, Api};
use courier::layout::Layout;
use courier::run::{Ctx, Summary, run};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const UPSTREAM: &str = "Org-X/software";
const FORK: &str = "bot-x/software";
const BOT: &str = "bot-x";
const NAME: &str = "Test Person";
const EMAIL: &str = "12345+test@users.noreply.github.com";
/// Before privacy-gate's UTC cutoff, so a non-UTC offset is only a gate
/// *warning*; the courier must still block it.
const DATE: &str = "@1700000000 +0000";

/// The synthetic private identifiers (the real list never leaves the Mac).
const SECRET_A: &str = "zorblatt orchard lane";
const SECRET_B: &str = "QX-7731-PELL";

fn secrets() -> [&'static str; 2] {
    [SECRET_A, SECRET_B]
}

fn alnum_lower(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// A structurally real email (assembled at runtime; the gate flags it).
fn email_leak() -> String {
    ["jrandom", "@", "mailhost", ".example"].concat()
}

fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for ch in b.chunks(3) {
        let n = (u32::from(ch[0]) << 16)
            | (u32::from(*ch.get(1).unwrap_or(&0)) << 8)
            | u32::from(*ch.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= ch.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn git_cmd(dir: &Path, date: &str) -> Command {
    let mut c = Command::new("/usr/bin/git");
    c.arg("-C")
        .arg(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_AUTHOR_NAME", NAME)
        .env("GIT_AUTHOR_EMAIL", EMAIL)
        .env("GIT_COMMITTER_NAME", NAME)
        .env("GIT_COMMITTER_EMAIL", EMAIL)
        .env("GIT_AUTHOR_DATE", date)
        .env("GIT_COMMITTER_DATE", date)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        // The scratch dirs sit under the target dir, which may be inside a
        // checkout: git must never find a repository above them.
        .env("GIT_CEILING_DIRECTORIES", scratch_root())
        .args([
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgSign=false",
            "-c",
            "tag.gpgSign=false",
        ]);
    c
}

fn git_at(dir: &Path, date: &str, args: &[&str]) -> String {
    let o = git_cmd(dir, date).args(args).output().unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn git(dir: &Path, args: &[&str]) -> String {
    git_at(dir, DATE, args)
}

fn git_stdin(dir: &Path, args: &[&str], input: &[u8]) -> String {
    use std::io::Write;
    use std::process::Stdio;
    let mut c = git_cmd(dir, DATE)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(input).unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

#[derive(Default)]
struct Fake {
    login: String,
    open_prs: Vec<Value>,
    /// Answer the SAILER-merge checks of the FLYNN LIVES pin (W-1a) as a
    /// verified SAILER merge with a green ci-ok.
    sailer_ok: bool,
    /// FLYNN LIVES runs GitHub reports; None: one green run on the tip, an
    /// hour old.
    watchdog_runs: Option<Value>,
    upstream: Option<PathBuf>,
    /// Make this path a folder (replacing a file there) when the bot login is
    /// checked (a log that can no longer be written once the run is under way).
    sabotage: Option<PathBuf>,
    calls: Vec<(String, String, Option<Value>)>,
    preflight_error: Option<String>,
    pr_url_override: Option<String>,
    /// The PR head GitHub reports: this, else the fork branch's commit.
    head_sha: Option<String>,
    fork: Option<PathBuf>,
    branch: String,
}

impl Fake {
    fn bot() -> Fake {
        Fake {
            login: BOT.into(),
            ..Default::default()
        }
    }

    fn methods(&self) -> Vec<String> {
        self.calls
            .iter()
            .map(|(m, p, _)| format!("{m} {p}"))
            .collect()
    }

    /// The calls after the run's readiness checks (user, FLYNN LIVES).
    fn publish_methods(&self) -> Vec<String> {
        let m = self.methods();
        assert_eq!(m[..READY.len()], ready_calls(&self.tip()), "{m:?}");
        m[READY.len()..].to_vec()
    }

    fn tip(&self) -> String {
        let up = self.upstream.as_ref().expect("upstream set by World::go");
        git(up, &["rev-parse", "main"])
    }
}

/// How many calls the readiness checks make before the first publish.
const READY: [(); 2] = [(); 2];

fn ready_calls(tip: &str) -> Vec<String> {
    vec![
        "GET user".to_string(),
        format!(
            "GET repos/{UPSTREAM}/actions/workflows/flynn-lives.yml/runs?branch=main&head_sha={tip}&status=completed&per_page=50"
        ),
    ]
}

/// The run's clock in these tests.
const NOW: u64 = 1_800_000_000;

fn green_run(tip: &str, age: u64) -> Value {
    json!({
        "id": 99, "path": ".github/workflows/flynn-lives.yml", "head_sha": tip,
        "head_branch": "main", "status": "completed", "conclusion": "success",
        "event": "schedule", "updated_at": courier::util::utc_rfc3339(NOW - age),
        "repository": { "full_name": UPSTREAM }, "head_repository": { "full_name": UPSTREAM },
    })
}

impl Api for Fake {
    fn preflight(&mut self) -> Result<(), String> {
        match &self.preflight_error {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    fn call(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        self.calls
            .push((method.to_string(), path.to_string(), body.cloned()));
        if let Some(b) = path.split("head=bot-x:").nth(1) {
            self.branch = b.to_string();
        }
        if let Some(b) = body.and_then(|b| b["head"].as_str()) {
            self.branch = b.trim_start_matches("bot-x:").to_string();
        }
        let head = self.head_sha.clone().or_else(|| {
            let fork = self.fork.as_ref()?;
            let o = git_cmd(fork, DATE)
                .args([
                    "rev-parse",
                    "--verify",
                    "--quiet",
                    &format!("refs/heads/{}", self.branch),
                ])
                .output()
                .ok()?;
            Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
        });
        let pr = |n: u64, url: &Option<String>| {
            json!({
                "number": n,
                "html_url": url.clone().unwrap_or(format!("https://github.com/{UPSTREAM}/pull/{n}")),
                "head": { "sha": head },
            })
        };
        Ok(match method {
            "GET" if path == "user" => {
                if let Some(p) = &self.sabotage {
                    let _ = fs::remove_file(p);
                    fs::create_dir_all(p).unwrap();
                }
                json!({ "login": self.login })
            }
            "GET" if path.contains("/check-runs?check_name=ci-ok") => {
                let ok = self.sailer_ok;
                json!({ "check_runs": [{ "name": "ci-ok", "status": "completed",
                    "conclusion": if ok { "success" } else { "failure" }, "app": { "id": 6_012_624 } }] })
            }
            "GET" if path.starts_with(&format!("repos/{UPSTREAM}/commits/")) => {
                let who = if self.sailer_ok {
                    "plotnode-sailer[bot]"
                } else {
                    "someone"
                };
                json!({ "author": { "login": who }, "committer": { "login": "web-flow" },
                    "commit": { "verification": { "verified": true } } })
            }
            "GET" if path.contains("/actions/workflows/flynn-lives.yml/runs?") => {
                match &self.watchdog_runs {
                    Some(v) => v.clone(),
                    None => json!({ "workflow_runs": [green_run(&self.tip(), 3600)] }),
                }
            }
            "GET" if path.starts_with(&format!("repos/{UPSTREAM}/pulls?")) => {
                Value::Array(self.open_prs.clone())
            }
            "POST" if path == format!("repos/{UPSTREAM}/pulls") => pr(5, &self.pr_url_override),
            "PATCH" => {
                let n: u64 = path.rsplit('/').next().unwrap().parse().unwrap();
                pr(n, &self.pr_url_override)
            }
            "POST" if path.ends_with("/comments") => {
                let n = path.split('/').nth(4).unwrap();
                json!({ "id": 77, "html_url": format!("https://github.com/{UPSTREAM}/issues/{n}#issuecomment-77") })
            }
            _ => return Err(format!("fake: unexpected {method} {path}")),
        })
    }
}

struct World {
    root: PathBuf,
    upstream: PathBuf,
    fork: PathBuf,
    agent: PathBuf,
    settings: Settings,
    layout: Layout,
    ids: PathBuf,
}

/// True when `d` can be created and written to (create-and-remove probe).
fn writable(d: &std::path::Path) -> bool {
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
fn scratch_root() -> std::path::PathBuf {
    let t = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    if writable(&t) {
        t
    } else {
        std::env::temp_dir()
    }
}

fn tmp(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = scratch_root().join(format!(
        "courier-it-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

impl World {
    fn new(tag: &str) -> World {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp(tag);
        let seed = root.join("seed");
        fs::create_dir_all(seed.join("privacy")).unwrap();
        fs::create_dir_all(seed.join("src")).unwrap();
        git(&seed, &["init", "-q", "-b", "main"]);
        fs::write(
            seed.join("privacy/canaries.txt"),
            "# synthetic\npr-text  TEST-CANARY-QUAIL-4410\nci-log   TEST-CANARY-HERON-2275\n",
        )
        .unwrap();
        fs::write(
            seed.join("privacy/identities.txt"),
            format!("{NAME} <{EMAIL}>\n"),
        )
        .unwrap();
        fs::write(seed.join("README.md"), "# demo\n").unwrap();
        fs::write(seed.join("src/lib.rs"), "pub fn one() -> u8 {\n    1\n}\n").unwrap();
        git(&seed, &["add", "-A"]);
        git(&seed, &["commit", "-q", "-m", "init"]);
        let upstream = root.join("upstream.git");
        let fork = root.join("fork.git");
        let s = |p: &Path| p.to_str().unwrap().to_string();
        git(&root, &["clone", "-q", "--bare", &s(&seed), &s(&upstream)]);
        git(&root, &["clone", "-q", "--bare", &s(&upstream), &s(&fork)]);
        let agent = root.join("agent");
        git(&root, &["clone", "-q", &s(&upstream), &s(&agent)]);
        let home = root.join("home");
        fs::create_dir_all(home.join(".config/grid")).unwrap();
        let ids = home.join(".config/grid/private-identifiers.txt");
        fs::write(
            &ids,
            format!("# synthetic test list\n{SECRET_A}\n{SECRET_B}\n"),
        )
        .unwrap();
        fs::set_permissions(&ids, fs::Permissions::from_mode(0o600)).unwrap();
        let settings = Settings {
            upstream_repo: UPSTREAM.into(),
            upstream_url: s(&upstream),
            fork_repo: FORK.into(),
            fork_url: s(&fork),
            bot_login: BOT.into(),
            push_config: vec![],
            push_env: vec![],
        };
        let layout = Layout::under_home(&home);
        layout.ensure().unwrap();
        World {
            root,
            upstream,
            fork,
            agent,
            settings,
            layout,
            ids,
        }
    }

    fn ctx(&self, dry_run: bool) -> Ctx<'_> {
        self.ctx_with(dry_run, None)
    }

    fn ctx_with<'a>(&'a self, dry_run: bool, chflags: Option<&'a Path>) -> Ctx<'a> {
        Ctx {
            settings: &self.settings,
            layout: &self.layout,
            private_ids: &self.ids,
            dry_run,
            now: NOW,
            chflags,
        }
    }

    /// A commit on top of HEAD whose tree adds one file under a raw byte name
    /// (built with plumbing, so any file system can hold it).
    fn commit_raw_name(&self, name: &[u8]) -> String {
        let blob = git_stdin(&self.agent, &["hash-object", "-w", "--stdin"], b"x\n");
        let mut listing = std::process::Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&self.agent)
            .args(["ls-tree", "HEAD"])
            .env_clear()
            .output()
            .unwrap()
            .stdout;
        listing.extend_from_slice(format!("100644 blob {blob}\t").as_bytes());
        listing.extend_from_slice(name);
        listing.push(b'\n');
        let tree = git_stdin(&self.agent, &["mktree"], &listing);
        let c = git(
            &self.agent,
            &["commit-tree", &tree, "-p", "HEAD", "-m", "raw name"],
        );
        git(&self.agent, &["update-ref", "HEAD", &c]);
        c
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.agent.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn commit(&self, msg: &str) -> String {
        self.commit_at(msg, DATE)
    }

    fn commit_at(&self, msg: &str, date: &str) -> String {
        git_at(&self.agent, date, &["add", "-A"]);
        git_at(&self.agent, date, &["commit", "-q", "-m", msg]);
        git(&self.agent, &["rev-parse", "HEAD"])
    }

    fn head(&self) -> String {
        git(&self.agent, &["rev-parse", "HEAD"])
    }

    /// `git bundle create inbox/<id>.bundle <spec...>`; returns its sha256.
    fn bundle_spec(&self, id: &str, spec: &[&str]) -> String {
        let p = self.layout.inbox().join(format!("{id}.bundle"));
        let mut args = vec!["bundle", "create", "-q", p.to_str().unwrap()];
        args.extend_from_slice(spec);
        git(&self.agent, &args);
        courier::util::sha256_hex(&fs::read(&p).unwrap())
    }

    fn bundle(&self, id: &str) -> String {
        self.bundle_spec(id, &["origin/main..HEAD"])
    }

    fn request(&self, id: &str, toml: &str) {
        fs::write(self.layout.inbox().join(format!("{id}.toml")), toml).unwrap();
    }

    fn pr(&self, id: &str, branch: &str, title: &str, body: &str, extra: &str) {
        let sha = self.bundle(id);
        self.pr_with_sha(id, branch, title, body, extra, &sha);
    }

    fn pr_with_sha(&self, id: &str, branch: &str, title: &str, body: &str, extra: &str, sha: &str) {
        let t = json!(title).to_string();
        let b = json!(body).to_string();
        self.request(
            id,
            &format!(
                "version = 1\nkind = \"pr\"\nrepo = \"{UPSTREAM}\"\nbranch = \"{branch}\"\nbundle_sha256 = \"{sha}\"\nbase = \"main\"\ntitle = {t}\nbody = {b}\n{extra}"
            ),
        );
    }

    fn comment(&self, id: &str, issue: u64, text: &str) {
        let t = json!(text).to_string();
        self.request(
            id,
            &format!("version = 1\nkind = \"comment\"\nrepo = \"{UPSTREAM}\"\nissue = {issue}\ncomment = {t}\n"),
        );
    }

    fn go(&self, api: &mut Fake, dry_run: bool) -> (Summary, String) {
        if api.fork.is_none() {
            api.fork = Some(self.fork.clone());
        }
        if api.upstream.is_none() {
            api.upstream = Some(self.upstream.clone());
        }
        let mut out = Vec::new();
        let s = run(&self.ctx(dry_run), api, &mut out).unwrap();
        (s, String::from_utf8(out).unwrap())
    }

    /// A bot API that knows this world's repositories.
    fn fake(&self) -> Fake {
        Fake {
            fork: Some(self.fork.clone()),
            upstream: Some(self.upstream.clone()),
            ..Fake::bot()
        }
    }

    fn fork_branch(&self, b: &str) -> Option<String> {
        let o = git_cmd(&self.fork, DATE)
            .args([
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("refs/heads/{b}"),
            ])
            .output()
            .unwrap();
        o.status
            .success()
            .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
    }

    fn fork_refs(&self) -> String {
        git(
            &self.fork,
            &["for-each-ref", "--format=%(refname) %(objectname)"],
        )
    }

    fn inbox_names(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.layout.inbox())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// The one outcome folder under `kind` (done, blocked, failed).
    fn outcome_dir(&self, kind: &Path) -> PathBuf {
        let v: Vec<PathBuf> = fs::read_dir(kind)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(v.len(), 1, "{v:?}");
        v[0].clone()
    }

    fn status(&self) -> String {
        fs::read_to_string(self.layout.status()).unwrap_or_default()
    }

    fn frozen(&self) -> bool {
        self.layout.frozen().exists()
    }

    fn log_text(&self) -> String {
        fs::read_to_string(self.layout.log()).unwrap_or_default()
    }

    /// Everything the courier itself wrote (reports, results, errors, the
    /// log) plus its stdout. The moved request and bundle are the agent's own
    /// content and are excluded.
    fn courier_output(&self, stdout: &str) -> String {
        let mut all = stdout.to_string();
        all.push_str(&self.log_text());
        all.push_str(&self.status());
        for p in [self.layout.frozen(), self.layout.alerts()] {
            all.push_str(&fs::read_to_string(p).unwrap_or_default());
        }
        if let Ok(rd) = fs::read_dir(self.layout.held()) {
            for e in rd {
                let f = e.unwrap().path().join("findings.txt");
                all.push_str(&fs::read_to_string(f).unwrap_or_default());
            }
        }
        for d in [
            self.layout.done(),
            self.layout.blocked(),
            self.layout.failed(),
        ] {
            for e in fs::read_dir(d).unwrap() {
                for f in fs::read_dir(e.unwrap().path()).unwrap() {
                    let p = f.unwrap().path();
                    if p.extension().is_some_and(|x| x == "txt") {
                        all.push_str(&fs::read_to_string(&p).unwrap());
                    }
                }
            }
        }
        all
    }

    /// The private list must never appear in anything the courier writes,
    /// as written or squeezed to letters and digits.
    fn assert_no_secret(&self, stdout: &str) {
        let all = self.courier_output(stdout);
        let squeezed = alnum_lower(&all);
        for s in secrets() {
            assert!(
                !all.to_lowercase().contains(&s.to_lowercase()),
                "secret leaked into output:\n{all}"
            );
            assert!(
                !squeezed.contains(&alnum_lower(s)),
                "secret leaked (squeezed) into output:\n{all}"
            );
        }
        // The scratch folder is gone after the run.
        assert_eq!(fs::read_dir(self.layout.work()).unwrap().count(), 0);
    }

    fn cleanup(self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Run a blocked case: one request, blocked, nothing published, report names
/// every expected location, no secret in the courier's output.
fn expect_blocked(w: &World, expected: &[&str]) -> String {
    let mut api = Fake::bot();
    let before = w.fork_refs();
    let (s, out) = w.go(&mut api, false);
    assert_eq!(
        s,
        Summary {
            blocked: 1,
            ..Default::default()
        },
        "{out}"
    );
    assert_eq!(s.exit_code(), 1);
    assert!(
        api.calls.is_empty(),
        "no GitHub call for a blocked request: {:?}",
        api.methods()
    );
    assert_eq!(w.fork_refs(), before, "fork untouched");
    let d = w.outcome_dir(&w.layout.blocked());
    let report = fs::read_to_string(d.join("report.txt")).unwrap();
    for e in expected {
        assert!(out.contains(e), "stdout lacks {e:?}:\n{out}");
        assert!(report.contains(e), "report lacks {e:?}:\n{report}");
    }
    assert!(w.inbox_names().is_empty(), "request moved out of the inbox");
    assert!(w.log_text().contains("\"action\":\"blocked\""));
    let status = w.status();
    for e in expected {
        assert!(status.contains(e), "status.txt lacks {e:?}:\n{status}");
    }
    assert!(!w.frozen(), "a structural hit does not freeze");
    w.assert_no_secret(&out);
    out
}

/// A private-list hit anywhere in the batch (C-1, N-1): the courier freezes
/// with a line that names no request; nothing is published, moved or
/// reported (inbox, outcome folders and status.txt untouched); the batch
/// and its findings are kept for Joshua in the courier-private held/; the
/// next run refuses.
fn expect_list_hit(w: &World, dry_run: bool) -> String {
    let mut api = w.fake();
    let before = w.fork_refs();
    let inbox_before = w.inbox_names();
    let status_before = w.status();
    let log_before = w.log_text();
    let (s, out) = w.go(&mut api, dry_run);
    assert!(s.frozen, "{out}");
    assert_eq!(
        (s.published, s.blocked, s.failed, s.would_publish),
        (0, 0, 0, 0),
        "{out}"
    );
    assert_eq!(s.exit_code(), 1);
    assert!(api.calls.is_empty(), "{:?}", api.methods());
    assert_eq!(w.fork_refs(), before, "fork untouched");
    assert_eq!(
        w.inbox_names(),
        inbox_before,
        "everything stays in the inbox"
    );
    assert_eq!(w.status(), status_before, "status.txt untouched");
    for d in [w.layout.done(), w.layout.blocked(), w.layout.failed()] {
        assert_eq!(fs::read_dir(d).unwrap().count(), 0, "nothing reported");
    }
    let held = format!("held/{}", courier::util::utc_compact(NOW));
    let mut want = Vec::new();
    if dry_run {
        want.push("courier: dry run: nothing is published, moved or logged".to_string());
    }
    want.push(format!(
        "ALERT: courier frozen: a request in this batch hit the private identifier list (details in {held})"
    ));
    want.push("courier: FROZEN: nothing was published, moved or reported".into());
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        want,
        "stdout names no request"
    );
    let frozen = fs::read_to_string(w.layout.frozen()).unwrap();
    assert_eq!(frozen.lines().count(), 1);
    assert!(
        frozen.ends_with(&format!(
            " a request in this batch hit the private identifier list (details in {held})\n"
        )),
        "{frozen}"
    );
    // Joshua's copy: every request of the batch, courier-owned, and the
    // findings (locations, never values).
    let d = w.layout.root.join(&held);
    let findings = fs::read_to_string(d.join("findings.txt")).unwrap();
    assert!(findings.contains("PRIVATE-LIST HIT"), "{findings}");
    let mut request_shas = Vec::new();
    for name in &inbox_before {
        if name.ends_with(".toml") {
            let id = name.trim_end_matches(".toml");
            assert!(d.join(name).exists(), "{name} kept");
            assert!(findings.contains(&format!("{id}: ")), "{findings}");
            let raw = fs::read(w.layout.inbox().join(name)).unwrap();
            request_shas.push(courier::util::sha256_hex(&raw));
        }
        if name.ends_with(".bundle") {
            assert_eq!(
                fs::read(d.join(name)).unwrap(),
                fs::read(w.layout.inbox().join(name)).unwrap(),
                "{name} kept, byte for byte"
            );
        }
    }
    // A real run logs one `blocked` line per hit (hashes only); a dry run
    // logs nothing.
    let log = w.log_text();
    if dry_run {
        assert_eq!(log, log_before, "a dry run does not log");
    } else {
        let new: Vec<Value> = log[log_before.len()..]
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(!new.is_empty(), "the hit is logged");
        for e in &new {
            assert_eq!(e["action"], "blocked", "{e}");
            assert_eq!(e["findings"], 1, "{e}");
            let sha = e["request_sha256"].as_str().unwrap();
            assert!(request_shas.iter().any(|r| r == sha), "{e}");
        }
    }
    assert!(
        fs::read_to_string(w.layout.alerts())
            .unwrap()
            .contains("courier frozen")
    );
    w.assert_no_secret(&out);
    // The next run refuses before it reads the inbox.
    let e = run(&w.ctx(dry_run), &mut Fake::bot(), &mut Vec::new()).unwrap_err();
    assert!(e.contains("FROZEN"), "{e}");
    out
}

#[test]
fn clean_bundle_opens_a_pr_then_updates_it() {
    let w = World::new("clean");
    w.write(
        "src/lib.rs",
        "pub fn one() -> u8 {\n    1\n}\npub fn two() -> u8 {\n    2\n}\n",
    );
    let head = w.commit("add two");
    w.pr(
        "r1",
        "wip/s2-demo",
        "Add two",
        "Adds `two`.\n\nCo-Authored-By: someone <noreply@anthropic.com>",
        "",
    );
    let mut api = Fake::bot();
    let (s, out) = w.go(&mut api, false);
    assert_eq!(
        s,
        Summary {
            published: 1,
            ..Default::default()
        },
        "{out}"
    );
    assert_eq!(s.exit_code(), 0);
    assert_eq!(w.fork_branch("wip/s2-demo").as_deref(), Some(head.as_str()));
    assert_eq!(
        w.fork_branch("main"),
        Some(git(&w.upstream, &["rev-parse", "main"])),
        "fork main untouched"
    );
    assert_eq!(
        api.publish_methods(),
        [
            format!("GET repos/{UPSTREAM}/pulls?state=open&per_page=100&head=bot-x:wip/s2-demo"),
            format!("POST repos/{UPSTREAM}/pulls"),
        ]
    );
    // The body carries the log's head after the push line (C-4).
    let pushed_head = courier::log::Head {
        lines: 1,
        hash: courier::util::sha256_hex(w.log_text().lines().next().unwrap().as_bytes()),
    };
    assert_eq!(
        api.calls[3].2,
        Some(json!({
            "title": "Add two",
            "body": format!(
                "Adds `two`.\n\nCo-Authored-By: someone <noreply@anthropic.com>{}",
                courier::log::trailer(&pushed_head)
            ),
            "head": "bot-x:wip/s2-demo",
            "base": "main",
            "draft": false,
            "maintainer_can_modify": false,
        }))
    );
    assert!(
        out.contains(&format!("pushed {head} to {FORK}:wip/s2-demo")),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "opened PR #5 https://github.com/{UPSTREAM}/pull/5"
        )),
        "{out}"
    );
    assert!(!out.contains("ignored"), "{out}");
    let d = w.outcome_dir(&w.layout.done());
    assert!(
        d.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("r1-20270115T")
    );
    assert!(d.join("r1.toml").exists() && d.join("r1.bundle").exists());
    assert!(
        fs::read_to_string(d.join("result.txt"))
            .unwrap()
            .contains("opened PR #5")
    );
    let log = w.log_text();
    let lines: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["action"], "push");
    assert_eq!(lines[0]["commit"], json!(head));
    assert_eq!(lines[0]["repo"], FORK);
    assert_eq!(lines[0]["forced"], false);
    assert_eq!(lines[1]["action"], "pr-open");
    assert_eq!(lines[1]["pr"], 5);
    assert!(
        !log.contains("Add two") && !log.contains("wip/s2-demo"),
        "hashes only"
    );
    assert_eq!(courier::log::verify(&w.layout.log()).unwrap().lines, 2);
    w.assert_no_secret(&out);

    // Second round on the same branch: fast-forward push, PR updated (PATCH).
    w.write("README.md", "# demo\n\nMore.\n");
    let head2 = w.commit("docs");
    w.pr("r2", "wip/s2-demo", "Add two (v2)", "Body v2", "");
    let mut api = Fake::bot();
    api.open_prs = vec![
        json!({"number": 3, "head": {"ref": "wip/s2-demo", "repo": {"full_name": "someone-else/software"}}}),
        json!({"number": 9, "head": {"ref": "wip/s2-demo", "repo": {"full_name": "BOT-X/software"}}}),
        json!({"number": 4, "head": {"ref": "other", "repo": {"full_name": FORK}}}),
    ];
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.published, 1, "{out}");
    assert_eq!(
        w.fork_branch("wip/s2-demo").as_deref(),
        Some(head2.as_str())
    );
    assert_eq!(api.calls[3].0, "PATCH");
    assert_eq!(api.calls[3].1, format!("repos/{UPSTREAM}/pulls/9"));
    let third = w.log_text().lines().nth(2).unwrap().to_string();
    let anchor = courier::log::trailer(&courier::log::Head {
        lines: 3,
        hash: courier::util::sha256_hex(third.as_bytes()),
    });
    assert_eq!(
        api.calls[3].2,
        Some(json!({"title": "Add two (v2)", "body": format!("Body v2{anchor}"), "base": "main"}))
    );
    assert!(out.contains("updated PR #9"), "{out}");
    assert!(w.log_text().contains("\"action\":\"pr-update\""));
    assert_eq!(courier::log::verify(&w.layout.log()).unwrap().lines, 4);
    w.cleanup();
}

#[test]
fn plain_private_identifier_in_a_file_is_blocked() {
    let w = World::new("plain");
    w.write(
        "docs/notes.md",
        &format!("# notes\nmeet at {SECRET_A} tomorrow\n"),
    );
    w.commit("notes");
    w.pr("r", "wip/x", "Notes", "Body", "");
    expect_list_hit(&w, false);
    w.cleanup();
}

#[test]
fn base64_private_identifier_is_blocked() {
    let w = World::new("b64");
    let enc = base64(SECRET_B.as_bytes());
    assert!(!enc.contains(SECRET_B));
    w.write(
        "src/data.rs",
        &format!("pub const BLOB: &str = \"{enc}\";\n"),
    );
    w.commit("data");
    w.pr("r", "wip/x", "Data", "Body", "");
    expect_list_hit(&w, false);
    w.cleanup();
}

#[test]
fn zero_width_split_identifier_is_blocked_twice_over() {
    let w = World::new("zw");
    let hidden = SECRET_A.replacen("bla", "b\u{200b}la", 1);
    assert!(!hidden.contains(SECRET_A));
    w.write("docs/a.md", &format!("x\ny\n{hidden}\n"));
    w.commit("zw");
    w.pr("r", "wip/x", "ZW", "Body", "");
    expect_list_hit(&w, false);
    w.cleanup();
}

#[test]
fn identifier_in_a_commit_message_is_blocked() {
    let w = World::new("msg");
    w.write("README.md", "# demo\nok\n");
    w.commit(&format!("docs: tidy\n\nsee {SECRET_B} for details"));
    w.pr("r", "wip/x", "Docs", "Body", "");
    expect_list_hit(&w, false);
    w.cleanup();
}

#[test]
fn identifier_in_pr_body_or_title_is_blocked_with_field_and_line() {
    let w = World::new("body");
    w.write("README.md", "# demo\nok\n");
    w.commit("docs");
    w.pr(
        "r",
        "wip/x",
        "Docs",
        &format!("line one\nline two\nthanks {SECRET_A}\n"),
        "",
    );
    expect_list_hit(&w, false);
    w.cleanup();

    let w = World::new("title");
    w.write("README.md", "# demo\nok\n");
    w.commit("docs");
    w.pr(
        "r",
        "wip/x",
        &format!("Fix {}", SECRET_B.to_lowercase()),
        "Body",
        "",
    );
    expect_list_hit(&w, false);
    w.cleanup();
}

#[test]
fn structural_leaks_and_hidden_characters_in_pr_text_are_blocked() {
    let w = World::new("struct");
    w.write("README.md", "# demo\nok\n");
    w.commit("docs");
    w.pr(
        "r",
        "wip/x",
        "Docs",
        &format!("contact {}\nok\nbad \u{202e}text\n", email_leak()),
        "",
    );
    expect_blocked(
        &w,
        &["request:body:1: email", "request:body:3: hidden-char"],
    );
    w.cleanup();
}

#[test]
fn intermediate_commit_leak_is_blocked_even_if_removed_later() {
    let w = World::new("mid");
    w.write("docs/tmp.md", &format!("contact {}\n", email_leak()));
    w.commit("add");
    fs::remove_file(w.agent.join("docs/tmp.md")).unwrap();
    w.commit("remove");
    w.pr("r", "wip/x", "Net zero", "Body", "");
    expect_blocked(&w, &["docs/tmp.md:1: email"]);
    w.cleanup();
}

#[test]
fn identifier_in_a_path_is_never_printed() {
    let w = World::new("path");
    w.write(
        "docs/zorblatt-orchard-lane.md",
        &format!("mail {}\n", email_leak()),
    );
    w.commit("add");
    w.pr("r", "wip/x", "Path", "Body", "");
    let out = expect_list_hit(&w, false);
    assert!(!out.contains("orchard") && !out.contains("email"), "{out}");
    w.cleanup();
}

#[test]
fn commit_identity_and_timezone_are_checked() {
    let w = World::new("ident");
    w.write("README.md", "# demo\nok\n");
    git(&w.agent, &["add", "-A"]);
    let o = git_cmd(&w.agent, DATE)
        .env("GIT_AUTHOR_NAME", "Somebody Else")
        .args(["commit", "-q", "-m", "x"])
        .output()
        .unwrap();
    assert!(o.status.success());
    let c = w.head();
    w.pr("r", "wip/x", "X", "Body", "");
    expect_blocked(&w, &[&format!("commit:{}: meta-author", &c[..12])]);
    w.cleanup();

    // A non-UTC offset before the gate's cutoff is only a gate warning; the
    // courier still blocks it.
    let w = World::new("tz");
    w.write("README.md", "# demo\nok\n");
    let c = w.commit_at("x", "@1700000000 -0700");
    w.pr("r", "wip/x", "X", "Body", "");
    expect_blocked(&w, &[&format!("commit:{}: meta-timezone", &c[..12])]);
    w.cleanup();
}

#[test]
fn hidden_character_in_a_commit_message_is_blocked() {
    let w = World::new("bidi");
    w.write("README.md", "# demo\nok\n");
    let c = w.commit("subject\n\nbody \u{2066}isolate");
    w.pr("r", "wip/x", "X", "Body", "");
    expect_blocked(
        &w,
        &[&format!("commit:{}", &c[..12]), "hidden-char", "U+2066"],
    );
    w.cleanup();
}

#[test]
fn gate_config_comes_from_upstream_main_not_the_bundle() {
    let w = World::new("cfg");
    let line = format!("contact {}", email_leak());
    w.write("docs/contact.md", &format!("{line}\n"));
    // The bundle tries to allow its own leak.
    w.write(
        "privacy/allow.toml",
        &format!(
            "[[allow]]\npath = \"docs/contact.md\"\nrule = \"email\"\nreason = \"sneaky\"\nlines = [\"{}\"]\n",
            privacy_gate::line_sha256(&line)
        ),
    );
    // Sanity: the allow entry is well-formed, so a gate that trusted the
    // bundle's config would pass this file.
    assert_eq!(
        privacy_gate::allow::parse_allow(
            &fs::read_to_string(w.agent.join("privacy/allow.toml")).unwrap()
        )
        .unwrap()
        .len(),
        1
    );
    w.commit("allow");
    w.pr("r", "wip/x", "X", "Body", "");
    expect_blocked(&w, &["docs/contact.md:1: email"]);
    w.cleanup();
}

#[test]
fn canary_in_a_comment_is_blocked_and_clean_comment_posts() {
    let w = World::new("comment");
    w.comment(
        "c1",
        9,
        &format!("see {}", ["TEST", "CANARY", "QUAIL", "4410"].join("-")),
    );
    // N-6: canaries are public; a canary hit is reported by location and
    // does not freeze.
    expect_blocked(
        &w,
        &["request:comment:1: canary [REDACTED] channel=pr-text"],
    );
    w.cleanup();

    let w = World::new("comment-ok");
    w.comment("c2", 9, "Looks good.\n");
    let mut api = Fake::bot();
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.published, 1, "{out}");
    assert_eq!(
        api.publish_methods(),
        [format!("POST repos/{UPSTREAM}/issues/9/comments")]
    );
    assert_eq!(api.calls[2].2, Some(json!({"body": "Looks good.\n"})));
    assert!(out.contains(&format!(
        "commented https://github.com/{UPSTREAM}/issues/9#issuecomment-77"
    )));
    let log = w.log_text();
    assert!(log.contains("\"action\":\"comment\"") && log.contains("\"comment_id\":77"));
    assert!(!log.contains("Looks good"));
    w.assert_no_secret(&out);
    w.cleanup();
}

#[test]
fn comment_with_a_bundle_is_refused() {
    let w = World::new("comment-bundle");
    w.write("README.md", "# demo\nok\n");
    w.commit("x");
    w.bundle("c");
    w.comment("c", 2, "hi");
    expect_blocked(&w, &["a comment request must not come with a bundle"]);
    let d = w.outcome_dir(&w.layout.blocked());
    assert!(d.join("c.bundle").exists() && d.join("c.toml").exists());
    w.cleanup();
}

#[test]
fn policy_refusals() {
    // Protected branch name.
    let w = World::new("main");
    w.write("README.md", "# demo\nok\n");
    w.commit("x");
    w.pr("r", "main", "X", "Body", "");
    expect_blocked(&w, &["request:branch: is a protected branch name"]);
    w.cleanup();

    // Unknown field (could smuggle text past the scan).
    let w = World::new("unknown");
    w.write("README.md", "# demo\nok\n");
    w.commit("x");
    w.pr("r", "wip/x", "X", "Body", "labels = \"x\"\n");
    expect_blocked(&w, &["not valid TOML for this schema"]);
    w.cleanup();

    // Nothing new: the bundle's commit is already upstream.
    let w = World::new("nothing");
    let sha = w.bundle_spec("r", &["origin/main"]);
    w.pr_with_sha("r", "wip/x", "X", "Body", "", &sha);
    expect_blocked(&w, &["nothing to publish"]);
    w.cleanup();

    // Several refs at different commits, no bundle_ref.
    let w = World::new("several");
    git(&w.agent, &["checkout", "-q", "-b", "other"]);
    w.write("a.md", "a\n");
    w.commit("a");
    git(&w.agent, &["checkout", "-q", "main"]);
    w.write("b.md", "b\n");
    w.commit("b");
    let sha = w.bundle_spec("r", &["main", "other", "^origin/main"]);
    w.pr_with_sha("r", "wip/x", "X", "Body", "", &sha);
    expect_blocked(&w, &["several refs"]);
    w.cleanup();

    // A tag is not published.
    let w = World::new("tag");
    w.write("README.md", "# demo\nok\n");
    w.commit("x");
    git(&w.agent, &["tag", "-a", "v1", "-m", "v1"]);
    let sha = w.bundle_spec("r", &["refs/tags/v1", "^origin/main"]);
    w.pr_with_sha("r", "wip/x", "X", "Body", "", &sha);
    expect_blocked(&w, &["not a commit"]);
    w.cleanup();
}

#[test]
fn several_refs_with_bundle_ref_publishes_the_named_one() {
    let w = World::new("named");
    git(&w.agent, &["checkout", "-q", "-b", "other"]);
    w.write("a.md", "a\n");
    let other = w.commit("a");
    git(&w.agent, &["checkout", "-q", "main"]);
    w.write("b.md", "b\n");
    w.commit("b");
    let sha = w.bundle_spec("r", &["main", "other", "^origin/main"]);
    w.pr_with_sha(
        "r",
        "wip/x",
        "X",
        "Body",
        "bundle_ref = \"refs/heads/other\"\n",
        &sha,
    );
    let mut api = Fake::bot();
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.published, 1, "{out}");
    assert_eq!(w.fork_branch("wip/x").as_deref(), Some(other.as_str()));
    w.cleanup();
}

#[test]
fn non_fast_forward_needs_force_and_then_is_leased() {
    let w = World::new("nonff");
    w.write("a.md", "a\n");
    let first = w.commit("a");
    w.pr("r1", "wip/x", "X", "Body", "");
    let (s, out) = w.go(&mut Fake::bot(), false);
    assert_eq!(s.published, 1, "{out}");
    assert_eq!(w.fork_branch("wip/x").as_deref(), Some(first.as_str()));

    // Rewrite: a different commit on top of main.
    git(&w.agent, &["reset", "-q", "--hard", "origin/main"]);
    w.write("b.md", "b\n");
    let second = w.commit("b");
    w.pr("r2", "wip/x", "X", "Body", "");
    let mut api = Fake::bot();
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.blocked, 1, "{out}");
    assert!(out.contains("non-fast-forward"), "{out}");
    assert!(api.calls.is_empty());
    assert_eq!(w.fork_branch("wip/x").as_deref(), Some(first.as_str()));

    w.pr("r3", "wip/x", "X", "Body", "force = true\n");
    let (s, out) = w.go(&mut Fake::bot(), false);
    assert_eq!(s.published, 1, "{out}");
    assert_eq!(w.fork_branch("wip/x").as_deref(), Some(second.as_str()));
    let log = w.log_text();
    assert!(log.contains("\"forced\":true"), "{log}");
    w.cleanup();
}

#[test]
fn bundle_digest_mismatch_fails_without_publishing() {
    let w = World::new("digest");
    w.write("a.md", "a\n");
    w.commit("a");
    w.bundle("r");
    w.pr_with_sha("r", "wip/x", "X", "Body", "", &"0".repeat(64));
    let mut api = Fake::bot();
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.failed, 1, "{out}");
    assert_eq!(s.exit_code(), 2);
    assert!(out.contains("bundle sha256 does not match"), "{out}");
    assert!(api.calls.is_empty());
    assert_eq!(w.fork_branch("wip/x"), None);
    let d = w.outcome_dir(&w.layout.failed());
    assert!(
        fs::read_to_string(d.join("error.txt"))
            .unwrap()
            .contains("does not match")
    );
    assert!(
        w.log_text().is_empty(),
        "nothing published, nothing blocked"
    );
    w.cleanup();
}

#[test]
fn missing_or_symlinked_bundle_fails() {
    let w = World::new("nobundle");
    w.pr_with_sha("r", "wip/x", "X", "Body", "", &"a".repeat(64));
    let (s, out) = w.go(&mut Fake::bot(), false);
    assert_eq!(s.failed, 1, "{out}");
    assert!(out.contains("bundle: cannot open"), "{out}");
    w.cleanup();

    let w = World::new("linkbundle");
    w.write("a.md", "a\n");
    w.commit("a");
    let real = w.root.join("elsewhere.bundle");
    git(
        &w.agent,
        &[
            "bundle",
            "create",
            "-q",
            real.to_str().unwrap(),
            "origin/main..HEAD",
        ],
    );
    let sha = courier::util::sha256_hex(&fs::read(&real).unwrap());
    std::os::unix::fs::symlink(&real, w.layout.inbox().join("r.bundle")).unwrap();
    w.pr_with_sha("r", "wip/x", "X", "Body", "", &sha);
    let (s, out) = w.go(&mut Fake::bot(), false);
    assert_eq!(s.failed, 1, "{out}");
    assert_eq!(w.fork_branch("wip/x"), None);
    w.cleanup();
}

#[test]
fn wrong_gh_account_or_failed_preflight_publishes_nothing() {
    let w = World::new("account");
    w.write("a.md", "a\n");
    w.commit("a");
    w.pr("r", "wip/x", "X", "Body", "");
    let mut api = Fake {
        login: "some-other-account".into(),
        ..Default::default()
    };
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.failed, 1, "{out}");
    assert!(out.contains("not the bot"), "{out}");
    assert_eq!(api.methods(), ["GET user"]);
    assert_eq!(w.fork_branch("wip/x"), None, "nothing pushed");
    w.cleanup();

    let w = World::new("preflight");
    w.write("a.md", "a\n");
    w.commit("a");
    w.pr("r1", "wip/x", "X", "Body", "");
    w.comment("r2", 3, "hello");
    let mut api = Fake::bot();
    api.preflight_error = Some("gh is not root-owned".into());
    let (s, out) = w.go(&mut api, false);
    assert_eq!(
        s.failed, 2,
        "both requests fail on the cached preflight error: {out}"
    );
    assert!(api.calls.is_empty());
    assert_eq!(w.fork_branch("wip/x"), None);
    w.cleanup();
}

#[test]
fn pr_step_errors_are_reported_after_the_push() {
    let w = World::new("prfail");
    w.write("a.md", "a\n");
    let head = w.commit("a");
    w.pr("r", "wip/x", "X", "Body", "");
    let mut api = Fake::bot();
    api.pr_url_override = Some("https://evil.example/pull/5".into());
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.failed, 1, "{out}");
    assert!(
        out.contains(&format!("pushed {head}")) && out.contains("unexpected PR URL"),
        "{out}"
    );
    assert!(w.log_text().contains("\"action\":\"push\""));
    w.cleanup();

    let w = World::new("twoprs");
    w.write("a.md", "a\n");
    w.commit("a");
    w.pr("r", "wip/x", "X", "Body", "");
    let mut api = Fake::bot();
    let mine = json!({"number": 1, "head": {"ref": "wip/x", "repo": {"full_name": FORK}}});
    api.open_prs = vec![mine.clone(), mine];
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.failed, 1, "{out}");
    assert!(out.contains("more than one open PR"), "{out}");
    w.cleanup();
}

#[test]
fn dry_run_publishes_moves_and_logs_nothing() {
    let w = World::new("dry");
    w.write("a.md", "a\n");
    let head = w.commit("a");
    w.pr("r1", "wip/x", "X", "Body", "");
    w.comment("r2", 4, &format!("x {}", email_leak()));
    let mut api = Fake::bot();
    let (s, out) = w.go(&mut api, true);
    assert_eq!(
        s,
        Summary {
            blocked: 1,
            would_publish: 1,
            ..Default::default()
        },
        "{out}"
    );
    assert!(
        out.starts_with("courier: dry run: nothing is published"),
        "{out}"
    );
    assert!(
        out.contains(&format!("would push {head} to {FORK}:wip/x")),
        "{out}"
    );
    assert!(
        out.contains(&format!("would open or update the PR into {UPSTREAM}:main")),
        "{out}"
    );
    assert!(out.contains("request:comment:1: email"), "{out}");
    assert!(api.calls.is_empty());
    assert!(!w.layout.status().exists(), "a dry run writes no status");
    assert_eq!(w.fork_branch("wip/x"), None);
    assert_eq!(w.inbox_names(), ["r1.bundle", "r1.toml", "r2.toml"]);
    assert!(!w.layout.log().exists());
    assert_eq!(fs::read_dir(w.layout.blocked()).unwrap().count(), 0);
    w.assert_no_secret(&out);
    w.cleanup();
}

#[test]
fn run_level_refusals_leave_the_inbox_alone() {
    // Broken log.
    let w = World::new("badlog");
    w.comment("c", 1, "hi");
    fs::write(w.layout.log(), "{\"tampered\":true}\n").unwrap();
    fs::set_permissions(
        w.layout.log(),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let mut out = Vec::new();
    let e = run(&w.ctx(false), &mut Fake::bot(), &mut out).unwrap_err();
    assert!(e.contains("published.log line 1"), "{e}");
    assert_eq!(w.inbox_names(), ["c.toml"]);
    w.cleanup();

    // Empty private list.
    let w = World::new("emptylist");
    w.comment("c", 1, "hi");
    fs::write(&w.ids, "# nothing\n").unwrap();
    let e = run(&w.ctx(false), &mut Fake::bot(), &mut Vec::new()).unwrap_err();
    assert!(e.contains("lists no identifiers"), "{e}");
    assert_eq!(w.inbox_names(), ["c.toml"]);
    w.cleanup();

    // Another run holds the lock.
    let w = World::new("locked");
    w.comment("c", 1, "hi");
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(w.layout.lock())
        .unwrap();
    f.lock().unwrap();
    let e = run(&w.ctx(false), &mut Fake::bot(), &mut Vec::new()).unwrap_err();
    assert!(e.contains("lock"), "{e}");
    f.unlock().unwrap();
    assert_eq!(w.inbox_names(), ["c.toml"]);
    w.cleanup();

    // Upstream unreachable: an error for the run, the request stays queued.
    let mut w = World::new("offline");
    w.comment("c", 1, "hi");
    w.settings.upstream_url = w.root.join("gone.git").to_str().unwrap().to_string();
    let e = run(&w.ctx(false), &mut Fake::bot(), &mut Vec::new()).unwrap_err();
    assert!(e.contains("cannot fetch upstream main"), "{e}");
    assert_eq!(w.inbox_names(), ["c.toml"]);
    assert_eq!(
        fs::read_dir(w.layout.work()).unwrap().count(),
        0,
        "scratch removed"
    );
    w.cleanup();

    // Settings that would push into the upstream organisation never run.
    let mut w = World::new("evil");
    w.comment("c", 1, "hi");
    w.settings.fork_url = w.settings.upstream_url.clone();
    assert!(run(&w.ctx(false), &mut Fake::bot(), &mut Vec::new()).is_err());
    w.cleanup();
}

#[test]
fn empty_inbox_needs_no_network() {
    let mut w = World::new("empty");
    w.settings.upstream_url = "/nonexistent/upstream.git".into();
    w.settings.fork_url = "/nonexistent/fork.git".into();
    fs::write(w.layout.inbox().join(".r.toml.tmp"), "partial").unwrap();
    fs::write(w.layout.inbox().join("stray.txt"), "x").unwrap();
    let (s, out) = w.go(&mut Fake::bot(), false);
    assert_eq!(s, Summary::default());
    assert!(out.contains("inbox empty"), "{out}");
    assert!(out.contains("ignored 1 inbox name"), "{out}");
    w.cleanup();
}

#[test]
fn several_requests_in_one_run_are_isolated_and_ordered() {
    let w = World::new("many");
    w.write("a.md", "a\n");
    let a = w.commit("a");
    w.pr("a-clean", "wip/a", "A", "Body", "");
    w.write("b.md", &format!("{}\n", email_leak()));
    w.commit("b");
    w.pr("b-leak", "wip/b", "B", "Body", "");
    w.comment("c-ok", 2, "fine");
    let mut api = Fake::bot();
    let (s, out) = w.go(&mut api, false);
    assert_eq!(
        s,
        Summary {
            published: 2,
            blocked: 1,
            ..Default::default()
        },
        "{out}"
    );
    let pa = out.find("a-clean:").unwrap();
    let pb = out.find("b-leak:").unwrap();
    let pc = out.find("c-ok:").unwrap();
    assert!(pa < pb && pb < pc);
    assert_eq!(w.fork_branch("wip/a").as_deref(), Some(a.as_str()));
    assert_eq!(w.fork_branch("wip/b"), None);
    assert!(out.contains("b.md:1: email"), "{out}");
    w.assert_no_secret(&out);
    w.cleanup();
}

#[test]
fn api_flows_validate_github_answers() {
    let s = Settings {
        upstream_repo: UPSTREAM.into(),
        upstream_url: "/x/u.git".into(),
        fork_repo: FORK.into(),
        fork_url: "/x/f.git".into(),
        bot_login: BOT.into(),
        push_config: vec![],
        push_env: vec![],
    };
    let c = "c".repeat(40);
    let text = |branch: &'static str, base: &'static str, draft: bool| github::PrText {
        branch,
        base,
        title: "t",
        body: "b",
        draft,
    };
    let mut f = Fake::bot();
    f.head_sha = Some(c.clone());
    assert!(github::ensure_bot(&mut f, BOT).is_ok());
    let mut nobody = Fake::default();
    assert!(
        github::ensure_bot(&mut nobody, BOT)
            .unwrap_err()
            .contains("not the bot")
    );
    struct NoLogin;
    impl Api for NoLogin {
        fn preflight(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn call(&mut self, _: &str, _: &str, _: Option<&Value>) -> Result<Value, String> {
            Ok(json!({"id": 1}))
        }
    }
    assert!(
        github::ensure_bot(&mut NoLogin, BOT)
            .unwrap_err()
            .contains("did not say")
    );
    assert!(
        github::post_comment(&mut NoLogin, &s, 3, "x")
            .unwrap_err()
            .contains("unexpected comment URL")
    );
    assert!(
        github::open_or_update_pr(&mut NoLogin, &s, &text("wip/x", "main", false), &c)
            .unwrap_err()
            .contains("not a list")
    );
    assert!(github::open_or_update_pr(&mut f, &s, &text("main", "main", false), &c).is_err());
    assert!(github::open_or_update_pr(&mut f, &s, &text("wip/x", "a..b", false), &c).is_err());
    let pr = github::open_or_update_pr(&mut f, &s, &text("wip/x", "main", true), &c).unwrap();
    assert_eq!(
        pr,
        github::Pr {
            number: 5,
            url: format!("https://github.com/{UPSTREAM}/pull/5"),
            created: true
        }
    );
    assert_eq!(
        f.calls.last().unwrap().2.as_ref().unwrap()["draft"],
        json!(true)
    );
    let (id, url) = github::post_comment(&mut f, &s, 12, "t").unwrap();
    assert_eq!(id, 77);
    assert_eq!(
        url,
        format!("https://github.com/{UPSTREAM}/issues/12#issuecomment-77")
    );
    struct PullComment;
    impl Api for PullComment {
        fn preflight(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn call(&mut self, _: &str, _: &str, _: Option<&Value>) -> Result<Value, String> {
            Ok(
                json!({"id": 8, "html_url": format!("https://github.com/{UPSTREAM}/pull/4#issuecomment-8")}),
            )
        }
    }
    assert_eq!(
        github::post_comment(&mut PullComment, &s, 4, "x")
            .unwrap()
            .0,
        8
    );
    assert!(github::post_comment(&mut PullComment, &s, 5, "x").is_err());
}

#[test]
fn huge_objects_are_refused_before_scanning() {
    let w = World::new("huge");
    // 33 MiB of zeros: tiny in the bundle, too big to scan in memory.
    fs::write(w.agent.join("big.bin"), vec![0u8; 33 * 1024 * 1024]).unwrap();
    w.commit("big");
    w.pr("r", "wip/x", "X", "Body", "");
    let size = fs::metadata(w.layout.inbox().join("r.bundle"))
        .unwrap()
        .len();
    assert!(size < 1024 * 1024, "the bundle itself is small ({size})");
    expect_blocked(&w, &["the push adds an object larger than 33554432 bytes"]);
    w.cleanup();
}

#[test]
fn raw_byte_and_hidden_path_names_are_refused() {
    let w = World::new("rawname");
    w.write("a.md", "a\n");
    w.commit("a");
    w.commit_raw_name(b"bad-\xff-name.txt");
    w.pr("r", "wip/x", "X", "Body", "");
    expect_blocked(
        &w,
        &["hidden-char [REDACTED] (a path name is not valid UTF-8)"],
    );
    w.cleanup();

    let w = World::new("zwname");
    w.commit_raw_name("doc\u{200b}s.md".as_bytes());
    w.pr("r", "wip/x", "X", "Body", "");
    expect_blocked(&w, &["hidden-char [REDACTED] (U+200B in a path name)"]);
    w.cleanup();
}

#[test]
fn a_pr_that_does_not_show_the_scanned_commit_fails() {
    let w = World::new("prhead");
    w.write("a.md", "a\n");
    w.commit("a");
    w.pr("r", "wip/x", "X", "Body", "");
    let mut api = Fake::bot();
    api.head_sha = Some("0".repeat(40));
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.failed, 1, "{out}");
    assert!(
        out.contains("the PR's head commit is not the scanned commit"),
        "{out}"
    );
    w.cleanup();
}

#[test]
fn the_log_gets_the_append_only_flag_when_created() {
    use std::os::unix::fs::PermissionsExt;
    let w = World::new("chflags");
    let rec = w.root.join("chflags-args.txt");
    let fake = w.root.join("chflags");
    fs::write(
        &fake,
        format!("#!/bin/sh\necho \"$@\" >> {}\n", rec.display()),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    w.comment("c1", 1, "one");
    w.comment("c2", 2, "two");
    let mut out = Vec::new();
    let mut api = w.fake();
    let s = run(&w.ctx_with(false, Some(&fake)), &mut api, &mut out).unwrap();
    assert_eq!(s.published, 2);
    assert_eq!(
        fs::read_to_string(&rec).unwrap(),
        format!("uappend {}\n", w.layout.log().display()),
        "once, on creation"
    );
    w.cleanup();
}

/// The reviewer's PoCs (C-1, N-1): 5,000 candidates in one comment, or one
/// candidate per request. Neither a run nor a dry run may say which line or
/// which request hit: the batch freezes as a whole, and the inbox, the
/// outcome folders and status.txt stay exactly as they were.
#[test]
fn a_list_hit_is_not_an_oracle() {
    for dry_run in [false, true] {
        let w = World::new(if dry_run { "oracle-dry" } else { "oracle" });
        let text: String = (5000..10000).map(|n| format!("QX-{n}-PELL\n")).collect();
        let hit_line = text.lines().position(|l| l == SECRET_B).unwrap() + 1;
        assert_eq!(hit_line, 2732);
        w.comment("probe", 9, &text);
        let out = expect_list_hit(&w, dry_run);
        for leak in ["2732", "7731", "QX-", "comment:", "problem", "probe"] {
            assert!(!out.contains(leak), "{leak:?} leaked:\n{out}");
        }
        w.cleanup();
    }
    // One candidate per request, each with a structural leak so the misses
    // would be BLOCKED (not published) under the old per-request reports.
    for dry_run in [false, true] {
        let w = World::new(if dry_run {
            "oracle-many-dry"
        } else {
            "oracle-many"
        });
        for n in 7700..7800 {
            w.comment(
                &format!("q{n}"),
                9,
                &format!("QX-{n}-PELL {}", email_leak()),
            );
        }
        let out = expect_list_hit(&w, dry_run);
        assert!(!out.contains("q77"), "{out}");
        assert_eq!(w.inbox_names().len(), 100, "all 100 stay where they are");
        w.cleanup();
    }
}

#[test]
fn a_list_hit_holds_the_whole_batch_until_a_human_clears_it() {
    let w = World::new("freeze");
    w.comment("a-probe", 9, &format!("is it {SECRET_A}?"));
    w.comment("b-fine", 9, "fine");
    w.comment("c-leak", 9, &format!("mail {}", email_leak()));
    expect_list_hit(&w, false);
    assert_eq!(
        w.inbox_names(),
        ["a-probe.toml", "b-fine.toml", "c-leak.toml"]
    );
    assert!(!w.layout.status().exists(), "no notice for the agents");
    // Frozen: refused; still nothing written for the agents.
    let e = run(&w.ctx(false), &mut w.fake(), &mut Vec::new()).unwrap_err();
    assert!(e.contains("FROZEN"), "{e}");
    assert!(!w.layout.status().exists());
    // Joshua removes the probe and clears the freeze: the rest goes on.
    fs::remove_file(w.layout.inbox().join("a-probe.toml")).unwrap();
    fs::remove_file(w.layout.frozen()).unwrap();
    let (s, out) = w.go(&mut w.fake(), false);
    assert_eq!((s.published, s.blocked), (1, 1), "{out}");
    let st = w.status();
    assert!(
        st.contains("b-fine: published") && st.contains("c-leak: BLOCKED"),
        "{st}"
    );
    assert!(st.contains("request:comment:1: email"), "{st}");
    w.assert_no_secret(&out);
    w.cleanup();
}

/// N-6: structural values and allowed shapes in file names are reported by
/// location under the right rule; they never freeze the courier.
#[test]
fn structural_values_in_file_names_do_not_freeze() {
    let w = World::new("path-structural");
    w.write(&format!("docs/{}.md", email_leak()), "plain\n");
    w.write(
        "docs/other.md",
        &format!("see {}\n", ["TEST", "CANARY", "QUAIL", "4410"].join("-")),
    );
    w.commit("add");
    w.pr("r", "wip/x", "Path", "Body", "");
    let out = expect_blocked(
        &w,
        &[
            "<path-name>: email [REDACTED]",
            "docs/other.md:1: canary [REDACTED]",
        ],
    );
    assert!(
        !out.contains("mailhost") && !out.contains("private-identifier"),
        "{out}"
    );
    w.cleanup();
}

/// A freeze in the middle of a batch stops the run and says how many
/// requests are left: here the second of three (the first is blocked and
/// reported before the log breaks).
#[test]
fn a_freeze_mid_batch_counts_the_requests_left() {
    let w = World::new("mid-freeze");
    w.write("a.md", "a\n");
    w.commit("a");
    w.bundle("r0");
    w.comment("r0", 3, "a comment with a bundle");
    w.pr("r1", "wip/x", "X", "Body", "");
    w.comment("r2", 3, "later");
    let mut api = w.fake();
    api.sabotage = Some(courier::log::anchor_path(&w.layout.log()));
    let (s, out) = w.go(&mut api, false);
    assert_eq!((s.blocked, s.failed, s.published), (1, 1, 0), "{out}");
    assert!(
        out.contains("courier: frozen; 1 request(s) left in the inbox"),
        "{out}"
    );
    assert_eq!(w.inbox_names(), ["r2.toml"]);
    w.cleanup();
}

/// An empty inbox is reported in status.txt by a real run only; a dry run
/// writes nothing.
#[test]
fn an_empty_inbox_is_reported_by_a_real_run_only() {
    for dry_run in [true, false] {
        let w = World::new(if dry_run { "empty-dry" } else { "empty" });
        let (s, out) = w.go(&mut w.fake(), dry_run);
        assert_eq!(s, Summary::default(), "{out}");
        assert!(out.contains("courier: inbox empty"), "{out}");
        if dry_run {
            assert!(!w.layout.status().exists(), "a dry run writes nothing");
        } else {
            assert!(w.status().contains("inbox empty"), "{}", w.status());
        }
        w.cleanup();
    }
}

#[test]
fn a_log_that_fails_after_a_push_freezes_the_courier() {
    let w = World::new("unlogged");
    w.write("a.md", "a\n");
    let head = w.commit("a");
    w.pr("r1", "wip/x", "X", "Body", "");
    w.comment("r2", 3, "later");
    let mut api = w.fake();
    api.sabotage = Some(courier::log::anchor_path(&w.layout.log()));
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.failed, 1, "{out}");
    assert_eq!(
        w.fork_branch("wip/x").as_deref(),
        Some(head.as_str()),
        "the push did happen"
    );
    assert!(out.contains("but NOT logged"), "{out}");
    assert!(
        out.contains("ALERT: courier frozen: published.log could not be written"),
        "{out}"
    );
    assert!(
        !api.methods().iter().any(|m| m.starts_with("POST")),
        "no PR after an unlogged push"
    );
    assert!(w.frozen());
    assert_eq!(w.inbox_names(), ["r2.toml"], "the run stopped");
    assert!(!w.status().contains("frozen"), "no notice for the agents");
    w.cleanup();
}

/// N-7: when the freeze itself cannot be written, the run stops with an
/// error instead of carrying on unfrozen. A list hit needs the freeze file:
/// a folder in its place makes the write fail.
#[test]
fn a_freeze_that_cannot_be_written_stops_the_run() {
    let w = World::new("nofreeze");
    w.comment("a", 9, &format!("is it {SECRET_A}?"));
    w.comment("b", 9, "fine");
    let mut api = w.fake();
    // The bot-login check runs only when publishing; this run never gets
    // there, so stage the failure through the held/ folder's sibling: make
    // FROZEN impossible to create by turning the private root read-only
    // after the run's own checks is not portable, so use the library call.
    let mut o = Vec::new();
    let r = courier::freeze::freeze_and_alert(
        &courier::layout::Layout::under_home(&w.root.join("missing-home")),
        NOW,
        "x",
        &mut o,
    );
    assert!(r.unwrap_err().contains("stopping"));
    // And end to end: FROZEN as a dangling symlink is refused at the start.
    std::os::unix::fs::symlink(w.root.join("nowhere"), w.layout.frozen()).unwrap();
    let e = run(&w.ctx(false), &mut api, &mut Vec::new()).unwrap_err();
    assert!(e.contains("freeze file"), "{e}");
    assert_eq!(w.inbox_names(), ["a.toml", "b.toml"]);
    w.cleanup();
}

#[test]
fn bot_pr_body_edits_do_not_freeze_the_courier() {
    // N-6: the PR-body trailer is informational; the courier never reads it.
    let w = World::new("body-edit");
    w.write("a.md", "a\n");
    w.commit("a");
    w.pr("r1", "wip/x", "X", "Body", "");
    let mut api = w.fake();
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.published, 1, "{out}");
    let body = api.calls[3].2.as_ref().unwrap()["body"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(courier::log::parse_trailer(&body).unwrap().0, 1);
    // Someone edits a bot PR body to a bogus anchor: nothing reads it.
    w.comment("r2", 3, "ok");
    let mut api = w.fake();
    api.open_prs = vec![
        json!({ "user": { "login": BOT }, "body": "<!-- courier-log seq=999999 head=00 -->" }),
    ];
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.published, 1, "{out}");
    assert!(!w.frozen());
    assert!(!api.methods().iter().any(|m| m.contains("state=all")));
    w.cleanup();

    // Only the log deleted: the local anchor refuses the run.
    let w = World::new("local-anchor");
    w.comment("r1", 3, "one");
    let (s, _) = w.go(&mut w.fake(), false);
    assert_eq!(s.published, 1);
    fs::remove_file(w.layout.log()).unwrap();
    w.comment("r2", 3, "two");
    let e = run(&w.ctx(false), &mut w.fake(), &mut Vec::new()).unwrap_err();
    assert!(e.contains("missing") && e.contains("deleted"), "{e}");
    assert_eq!(w.inbox_names(), ["r2.toml"]);
    w.cleanup();
}

#[test]
fn publishing_needs_a_live_flynn_lives() {
    let w = World::new("watchdog");
    w.comment("r1", 3, "hello");
    let tip = git(&w.upstream, &["rev-parse", "main"]);
    // Stale (27 h), red, or on another commit: nothing goes out, an alert.
    let mut stale = green_run(&tip, 27 * 3600);
    let mut red = green_run(&tip, 60);
    red["conclusion"] = json!("failure");
    let mut other = green_run(&tip, 60);
    other["head_sha"] = json!("e".repeat(40));
    for runs in [vec![stale.clone()], vec![red], vec![other], vec![]] {
        let mut api = w.fake();
        api.watchdog_runs = Some(json!({ "workflow_runs": runs }));
        let (s, out) = w.go(&mut api, false);
        assert_eq!(s.failed, 1, "{out}");
        assert!(
            out.contains("ALERT: publishing stopped: FLYNN LIVES is not alive"),
            "{out}"
        );
        assert!(
            !api.methods().iter().any(|m| m.starts_with("POST")),
            "{:?}",
            api.methods()
        );
        assert!(
            !w.frozen(),
            "a dead watchdog stops publishing; it does not freeze"
        );
        // Back into the inbox for the next try.
        let d = w.outcome_dir(&w.layout.failed());
        fs::rename(d.join("r1.toml"), w.layout.inbox().join("r1.toml")).unwrap();
        fs::remove_dir_all(d).unwrap();
    }
    // A short human waiver lets it through, loudly.
    fs::write(
        w.layout.waiver(),
        format!("until={}\n", courier::util::utc_rfc3339(NOW + 86_400)),
    )
    .unwrap();
    fs::set_permissions(
        w.layout.waiver(),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let mut api = w.fake();
    stale["conclusion"] = json!("failure");
    api.watchdog_runs = Some(json!({ "workflow_runs": [stale] }));
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.published, 1, "{out}");
    assert!(
        out.contains("ALERT: the FLYNN LIVES check is WAIVED until 2027-01-16T08:00:00Z"),
        "{out}"
    );
    assert!(
        fs::read_to_string(w.layout.alerts())
            .unwrap()
            .contains("WAIVED")
    );
    w.cleanup();
}

/// Push a commit straight to the test upstream's main (what a merge, or a
/// ruleset-off push, does) and return it.
fn upstream_commit(w: &World, date: &str, files: &[(&str, &str)], msg: &str) -> String {
    git_at(&w.agent, date, &["fetch", "-q", "origin"]);
    git_at(
        &w.agent,
        date,
        &["checkout", "-q", "-B", "up", "origin/main"],
    );
    for (f, c) in files {
        w.write(f, c);
    }
    let c = w.commit_at(msg, date);
    git_at(&w.agent, date, &["push", "-q", "origin", "up:main"]);
    git_at(&w.agent, date, &["checkout", "-q", "main"]);
    c
}

/// N-12: right after a merge, FLYNN LIVES has not run on the new tip yet.
/// The courier waits quietly (no alert, nothing failed) for a bounded time.
#[test]
fn a_new_tip_is_waited_for_quietly() {
    let w = World::new("grace");
    let recent = format!("@{} +0000", NOW - 600);
    upstream_commit(&w, &recent, &[("NEWS.md", "merged\n")], "merge");
    w.comment("r1", 3, "hello");
    let mut api = w.fake();
    api.watchdog_runs = Some(json!({ "workflow_runs": [] }));
    let (s, out) = w.go(&mut api, false);
    assert_eq!((s.waiting, s.failed, s.published), (1, 0, 0), "{out}");
    assert!(!out.contains("ALERT"), "{out}");
    assert_eq!(w.inbox_names(), ["r1.toml"], "left in the inbox");
    assert!(
        w.status()
            .contains("waiting for the FLYNN LIVES run on the new main tip")
    );
    // Once the run is there, it goes out.
    let (s, out) = w.go(&mut w.fake(), false);
    assert_eq!(s.published, 1, "{out}");
    w.cleanup();
}

/// W-1a: FLYNN LIVES's workflow and crate are pinned; a change that did not
/// come through a SAILER merge with a green SAILER ci-ok stops publishing.
#[test]
fn flynn_lives_changes_need_a_carded_sailer_merge() {
    let w = World::new("pin");
    w.comment("r1", 3, "first");
    let (s, out) = w.go(&mut w.fake(), false);
    assert_eq!(s.published, 1, "{out}");
    assert!(
        out.contains("ALERT: the FLYNN LIVES pin is set for the first time"),
        "{out}"
    );
    assert!(w.layout.pin().exists());
    // A direct push edits the workflow: refused, alert, nothing published.
    upstream_commit(
        &w,
        DATE,
        &[(".github/workflows/flynn-lives.yml", "name: weakened\n")],
        "edit",
    );
    w.comment("r2", 3, "second");
    let mut api = w.fake();
    api.sailer_ok = true;
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.failed, 1, "{out}");
    assert!(
        out.contains("changed FLYNN LIVES but is not a SAILER merge"),
        "{out}"
    );
    assert!(out.contains("ALERT: publishing stopped"), "{out}");
    // The same change as a proper SAILER merge passes (once main's history
    // is the merge, the pin moves on).
    let w = World::new("pin-merge");
    w.comment("r1", 3, "first");
    w.go(&mut w.fake(), false);
    git_at(&w.agent, DATE, &["fetch", "-q", "origin"]);
    git_at(
        &w.agent,
        DATE,
        &["checkout", "-q", "-B", "feature", "origin/main"],
    );
    w.write(
        ".github/workflows/flynn-lives.yml",
        "name: FLYNN LIVES v2\n",
    );
    let head = w.commit("change the watchdog");
    git_at(
        &w.agent,
        DATE,
        &["checkout", "-q", "-B", "up", "origin/main"],
    );
    git_at(
        &w.agent,
        DATE,
        &[
            "merge",
            "-q",
            "--no-ff",
            "-m",
            &format!("Merge PR #7 ({head})"),
            "feature",
        ],
    );
    git_at(&w.agent, DATE, &["push", "-q", "origin", "up:main"]);
    git_at(&w.agent, DATE, &["checkout", "-q", "main"]);
    w.comment("r2", 3, "second");
    let mut api = w.fake();
    api.sailer_ok = false; // not authored by SAILER / ci-ok not green
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.failed, 1, "{out}");
    assert!(out.contains("not merged by the SAILER App"), "{out}");
    let d = w.outcome_dir(&w.layout.failed());
    fs::rename(d.join("r2.toml"), w.layout.inbox().join("r2.toml")).unwrap();
    fs::remove_dir_all(d).unwrap();
    let mut api = w.fake();
    api.sailer_ok = true;
    let (s, out) = w.go(&mut api, false);
    assert_eq!(s.published, 1, "{out}");
    let pin = courier::pin::parse(&fs::read_to_string(w.layout.pin()).unwrap()).unwrap();
    assert_eq!(pin.commit, git(&w.upstream, &["rev-parse", "main"]));
    assert_ne!(pin.workflow, courier::pin::ABSENT);
    w.cleanup();
}

/// N-3: the FLYNN LIVES ledger is anchored on the Mac; a ledger branch that
/// goes back (an older attested ledger restored) stops publishing.
#[test]
fn the_ledger_may_not_go_back() {
    let w = World::new("ledger");
    let ledger_commit = |text: &str| {
        let blob = git_stdin(
            &w.upstream,
            &["hash-object", "-w", "--stdin"],
            text.as_bytes(),
        );
        let tree = git_stdin(
            &w.upstream,
            &["mktree"],
            format!("100644 blob {blob}\tledger.jsonl\n").as_bytes(),
        );
        let c = git(&w.upstream, &["commit-tree", &tree, "-m", "ledger"]);
        git(&w.upstream, &["update-ref", "refs/heads/flynn-ledger", &c]);
    };
    let one = "{\"kind\":\"baseline\",\"serial\":2}\n";
    let two = format!("{one}{{\"kind\":\"verdict\"}}\n");
    ledger_commit(&two);
    w.comment("r1", 3, "first");
    let (s, out) = w.go(&mut w.fake(), false);
    assert_eq!(s.published, 1, "{out}");
    let pin = courier::pin::parse(&fs::read_to_string(w.layout.pin()).unwrap()).unwrap();
    assert_eq!((pin.ledger_lines, pin.serial_floor), (2, 2));
    // Restored to the older (shorter) ledger: refused.
    ledger_commit(one);
    w.comment("r2", 3, "second");
    let (s, out) = w.go(&mut w.fake(), false);
    assert_eq!(s.failed, 1, "{out}");
    assert!(out.contains("fewer than the 2 last seen"), "{out}");
    w.cleanup();
}

/// N-4: a FIFO in the inbox does not hang the courier.
#[test]
fn a_fifo_in_the_inbox_does_not_hang_the_run() {
    let w = World::new("fifo");
    w.write("a.md", "a\n");
    w.commit("a");
    let sha = "ab".repeat(32);
    w.pr_with_sha("r", "wip/x", "X", "Body", "", &sha);
    let fifo = w.layout.inbox().join("r.bundle");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let t = std::time::Instant::now();
    let (s, out) = w.go(&mut w.fake(), false);
    assert!(t.elapsed() < std::time::Duration::from_secs(60));
    assert_eq!(s.failed, 1, "{out}");
    assert!(out.contains("not a regular file"), "{out}");
    w.cleanup();
}

/// N-8: the outcome folder holds the courier's own copies of what it read;
/// an agent that kept the inbox file open cannot rewrite the evidence.
#[test]
fn outcome_folders_hold_the_couriers_own_copies() {
    use std::io::Write as _;
    let w = World::new("evidence");
    w.comment("r", 3, &format!("mail {}", email_leak()));
    let original = fs::read(w.layout.inbox().join("r.toml")).unwrap();
    let mut handle = fs::OpenOptions::new()
        .append(true)
        .open(w.layout.inbox().join("r.toml"))
        .unwrap();
    expect_blocked(&w, &["request:comment:1: email"]);
    handle.write_all(b"\nrewritten = true\n").unwrap();
    let d = w.outcome_dir(&w.layout.blocked());
    assert_eq!(fs::read(d.join("r.toml")).unwrap(), original);
    use std::os::unix::fs::MetadataExt;
    let me = fs::metadata(&w.layout.root).unwrap().uid();
    assert_eq!(fs::metadata(d.join("r.toml")).unwrap().uid(), me);
    assert_eq!(
        fs::metadata(d.join("r.toml")).unwrap().mode() & 0o777,
        0o600
    );
    w.cleanup();
}
