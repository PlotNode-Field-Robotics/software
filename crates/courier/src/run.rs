//! One `courier run`: every request in the inbox, once.

use crate::Settings;
use crate::freeze;
use crate::gate::{self, CONFIG_FILES, LOCATION_POLICY};
use crate::git::Git;
use crate::github::{self, Api};
use crate::layout::{self, Layout, fresh_dir, read_regular, write_new_private};
use crate::log::{self, Event};
use crate::publish;
use crate::request::{self, Action, MAX_REQUEST_BYTES, Request, check_bundle_ref};
use crate::util::{clean, sha256_hex, utc_compact, utc_rfc3339};
use crate::watchdog;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Largest bundle the courier accepts.
pub const MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;
/// Largest single object, and largest total, a push may add (the gate reads
/// every new object into memory; a small bundle can inflate enormously).
pub const MAX_OBJECT_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_NEW_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_NEW_OBJECTS: usize = 100_000;

/// None if the new objects are small enough to scan, else why not.
pub fn size_verdict(sizes: &[u64]) -> Option<String> {
    if sizes.len() > MAX_NEW_OBJECTS {
        return Some(format!("the push adds more than {MAX_NEW_OBJECTS} objects"));
    }
    if sizes.iter().any(|&n| n > MAX_OBJECT_BYTES) {
        return Some(format!(
            "the push adds an object larger than {MAX_OBJECT_BYTES} bytes"
        ));
    }
    if sizes.iter().sum::<u64>() > MAX_NEW_BYTES {
        return Some(format!(
            "the push adds more than {MAX_NEW_BYTES} bytes of objects"
        ));
    }
    None
}

/// Where the incoming commit is held in the scratch repository.
pub const INCOMING: &str = "refs/courier/incoming";
pub const UPSTREAM_MAIN: &str = "refs/upstream/main";

pub struct Ctx<'a> {
    pub settings: &'a Settings,
    pub layout: &'a Layout,
    /// `~/.config/grid/private-identifiers.txt`. Read only by the gate's matcher.
    pub private_ids: &'a Path,
    /// Scan and report, publish nothing, move nothing, log nothing.
    pub dry_run: bool,
    /// Seconds since the epoch (UTC) for names and the log.
    pub now: u64,
    /// `chflags` for the log's append-only flag (macOS), None where absent.
    pub chflags: Option<&'a Path>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// What was published (one line each).
    Published(Vec<String>),
    /// Why it was refused: findings (locations only) and policy refusals.
    Blocked(Vec<String>),
    /// An error; nothing was published unless the message says so.
    Failed(String),
    /// Dry run: clean, and what would be published.
    WouldPublish(Vec<String>),
    /// A private-list or canary hit: one fixed line, no location, no count,
    /// and the courier freezes (C-1).
    ListHit,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub published: usize,
    pub blocked: usize,
    pub failed: usize,
    pub would_publish: usize,
}

impl Summary {
    /// 0: nothing blocked or failed; 1: something blocked; 2: something failed.
    pub fn exit_code(&self) -> u8 {
        if self.failed > 0 {
            2
        } else if self.blocked > 0 {
            1
        } else {
            0
        }
    }
}

/// The private list must be the courier's alone (C-2, C-5): a plain file
/// owned by `uid`, mode 0600 or tighter, opened without following a symlink,
/// in a folder nobody else can write to; and it must list at least one
/// identifier. Its content is counted, never shown.
pub fn check_private_list(p: &Path, uid: u32) -> Result<(), String> {
    use std::io::Read;
    let dir = p
        .parent()
        .ok_or("the private identifier list has no folder")?;
    layout::check_not_shared_writable(dir, "the private identifier list's folder")?;
    let mut f = layout::open_private_file(p, uid, "private identifier list")?;
    let mut text = String::new();
    f.read_to_string(&mut text).map_err(|e| {
        format!(
            "cannot read the private identifier list {}: {e}",
            p.display()
        )
    })?;
    let any = text
        .lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && !l.starts_with('#'));
    if !any {
        return Err(format!(
            "the private identifier list {} lists no identifiers",
            p.display()
        ));
    }
    Ok(())
}

/// Request ids waiting in the inbox (`<id>.toml`, a regular file), sorted.
/// Returns (ids, number of names ignored).
pub fn pending(inbox: &Path) -> Result<(Vec<String>, usize), String> {
    let mut ids = Vec::new();
    let mut ignored = 0;
    let rd = fs::read_dir(inbox).map_err(|e| format!("cannot list the inbox: {e}"))?;
    for e in rd {
        let e = e.map_err(|e| format!("cannot list the inbox: {e}"))?;
        // A name that is not UTF-8 becomes U+FFFD here and fails `valid_id`.
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name.ends_with(".bundle") {
            continue; // uploads in progress, bundles (read with their request)
        }
        let is_file = e.file_type().map(|t| t.is_file()).unwrap_or(false);
        match name.strip_suffix(".toml") {
            Some(id) if is_file && request::valid_id(id) => ids.push(id.to_string()),
            _ => ignored += 1,
        }
    }
    ids.sort();
    Ok((ids, ignored))
}

/// Release the run lock explicitly however the run ends. Dropping the file
/// alone is not enough while a child process forked by another thread still
/// holds a copy of the descriptor (the lock belongs to the open file).
struct Unlock(fs::File);

impl Drop for Unlock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Remove the run's scratch folder however the run ends.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `status.txt` in the shared folder: the only courier output the agents'
/// user can read (C-2). Replaced after every run that is not a dry run.
pub fn write_status(ctx: &Ctx, lines: &[String]) -> Result<(), String> {
    let mut text = format!("courier run {}\n", utc_rfc3339(ctx.now));
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    layout::replace_private(&ctx.layout.status(), text.as_bytes(), 0o644)
}

/// Run once. Errors before any request is looked at (lock, freeze, private
/// list, broken log, network) leave the inbox untouched and return Err.
pub fn run(ctx: &Ctx, api: &mut dyn Api, out: &mut dyn Write) -> Result<Summary, String> {
    ctx.settings.validate()?;
    ctx.layout.ensure()?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(ctx.layout.lock())
        .map_err(|e| format!("cannot open the lock file: {e}"))?;
    lock.try_lock()
        .map_err(|_| "another courier run holds the lock; try again later".to_string())?;
    let _lock = Unlock(lock);
    let uid = layout::current_uid(&ctx.layout.root)?;
    if let Err(e) = freeze::check(ctx.layout, uid) {
        if !ctx.dry_run {
            let _ = write_status(
                ctx,
                &[
                    "the courier is frozen: requests wait in the inbox until Joshua clears it"
                        .into(),
                ],
            );
        }
        return Err(e);
    }
    check_private_list(ctx.private_ids, uid)?;
    let logp = ctx.layout.log();
    layout::check_private_if_present(&logp, uid, "published.log")?;
    layout::check_private_if_present(&log::anchor_path(&logp), uid, "published.head")?;
    log::verify(&logp)?;
    if ctx.dry_run {
        let _ = writeln!(
            out,
            "courier: dry run: nothing is published, moved or logged"
        );
    }
    let (ids, ignored) = pending(&ctx.layout.inbox())?;
    if ignored > 0 {
        let _ = writeln!(
            out,
            "courier: ignored {ignored} inbox name(s) that are not <id>.toml requests"
        );
    }
    if ids.is_empty() {
        let _ = writeln!(out, "courier: inbox empty");
        if !ctx.dry_run {
            write_status(ctx, &["inbox empty".into()])?;
        }
        return Ok(Summary::default());
    }
    let run_dir = fresh_dir(
        &ctx.layout.work(),
        &format!("run-{}-{}", utc_compact(ctx.now), std::process::id()),
    )?;
    let _scratch = Scratch(run_dir.clone());
    let cache = run_dir.join("cache.git");
    build_cache(ctx.settings, &cache)?;
    let cfg_dir = run_dir.join("privacy");
    gate_config(&cache, &cfg_dir)?;
    let tip = Git::bare(&cache).commit(UPSTREAM_MAIN)?;

    let mut sum = Summary::default();
    let mut ready: Option<Result<(), String>> = None;
    let mut status = Vec::new();
    let total = ids.len();
    for (n, id) in ids.iter().enumerate() {
        let req_dir = run_dir.join(format!("req-{id}"));
        let job = Job {
            ctx,
            cache: &cache,
            cfg_dir: &cfg_dir,
            req_dir: &req_dir,
            id,
            uid,
            tip: &tip,
        };
        let (outcome, request_sha) = match layout::make_private_dir(&req_dir) {
            Ok(()) => process(&job, api, &mut ready, out),
            Err(e) => (Outcome::Failed(e), sha256_hex(b"")),
        };
        status.extend(report(ctx, id, &outcome, &request_sha, out, &mut sum));
        if ctx.layout.frozen().exists() {
            let left = total - n - 1;
            let _ = writeln!(out, "courier: frozen; {left} request(s) left in the inbox");
            status.push(format!(
                "the courier is frozen: {left} request(s) wait in the inbox until Joshua clears it"
            ));
            break;
        }
    }
    if !ctx.dry_run {
        write_status(ctx, &status)?;
    }
    Ok(sum)
}

/// The run's read-only view of GitHub: upstream `main` and every fork branch.
pub fn build_cache(s: &Settings, cache: &Path) -> Result<(), String> {
    let p = cache.to_str().ok_or("scratch path is not UTF-8")?;
    Git::none().run(&["init", "--bare", "-q", p])?;
    let g = Git::bare(cache);
    g.run(&[
        "fetch",
        "--no-tags",
        "--no-write-fetch-head",
        "-q",
        "--end-of-options",
        &s.upstream_url,
        &format!("+refs/heads/main:{UPSTREAM_MAIN}"),
    ])
    .map_err(|e| format!("cannot fetch upstream main: {e}"))?;
    g.run(&[
        "fetch",
        "--no-tags",
        "--no-write-fetch-head",
        "-q",
        "--end-of-options",
        &s.fork_url,
        "+refs/heads/*:refs/fork/*",
    ])
    .map_err(|e| format!("cannot fetch the bot fork: {e}"))?;
    Ok(())
}

/// `privacy/` from upstream `main` into `dir` (never from a bundle).
pub fn gate_config(cache: &Path, dir: &Path) -> Result<(), String> {
    layout::make_private_dir(dir)?;
    let g = Git::bare(cache);
    for f in CONFIG_FILES {
        if let Some(b) = g.file_at(UPSTREAM_MAIN, &format!("privacy/{f}"))? {
            write_new_private(&dir.join(f), &b)?;
        }
    }
    Ok(())
}

/// Which bundle ref to publish: the one the request names, else the bundle's
/// only commit (several refs at one commit are fine).
pub fn choose_ref(heads: &[(String, String)], wanted: Option<&str>) -> Result<String, String> {
    if let Some(w) = wanted {
        return heads
            .iter()
            .find(|(_, n)| n == w)
            .map(|(_, n)| n.clone())
            .ok_or("request:bundle_ref: the bundle has no such ref".to_string());
    }
    let first = heads.first().ok_or("the bundle has no refs")?;
    if heads.iter().all(|(o, _)| *o == first.0) {
        check_bundle_ref(&first.1)
            .map_err(|_| "the bundle's ref name is not usable; set bundle_ref".to_string())?;
        Ok(first.1.clone())
    } else {
        Err("the bundle has several refs at different commits; set bundle_ref".into())
    }
}

/// Everything the push half needs, after the bundle is in the scratch repo.
struct Incoming {
    repo: PathBuf,
    head: String,
    upstream: String,
    lease: Option<String>,
    ref_names: String,
}

enum Step<T> {
    Go(T),
    Stop(Outcome),
}

fn failed(e: String) -> Outcome {
    Outcome::Failed(e)
}

fn blocked(e: String) -> Outcome {
    Outcome::Blocked(vec![e])
}

/// Bundle file: present, regular, not too big, and the sha256 the request names.
fn load_bundle(ctx: &Ctx, req_dir: &Path, id: &str, want_sha: &str) -> Step<(PathBuf, String)> {
    let src = ctx.layout.inbox().join(format!("{id}.bundle"));
    let bytes = match read_regular(&src, MAX_BUNDLE_BYTES) {
        Ok(b) => b,
        Err(e) => return Step::Stop(failed(format!("bundle: {e}"))),
    };
    let sha = sha256_hex(&bytes);
    if sha != want_sha {
        return Step::Stop(failed(
            "bundle sha256 does not match request:bundle_sha256 (upload incomplete or wrong file)"
                .into(),
        ));
    }
    // Work on a private copy, so the inbox file cannot change under the checks.
    let copy = req_dir.join("in.bundle");
    match write_new_private(&copy, &bytes) {
        Ok(()) => Step::Go((copy, sha)),
        Err(e) => Step::Stop(failed(e)),
    }
}

fn receive(
    cache: &Path,
    req_dir: &Path,
    bundle: &Path,
    push: &request::PushSpec,
) -> Step<Incoming> {
    let repo = req_dir.join("repo.git");
    let (Some(cache_s), Some(repo_s), Some(bundle_s)) =
        (cache.to_str(), repo.to_str(), bundle.to_str())
    else {
        return Step::Stop(failed("scratch path is not UTF-8".into()));
    };
    // Its own repository, sharing the cache's objects: one request's bundle
    // never sits next to another's.
    if let Err(e) = Git::none().run(&["clone", "--mirror", "--shared", "-q", "--", cache_s, repo_s])
    {
        return Step::Stop(failed(e));
    }
    let g = Git::bare(&repo);
    if let Err(e) = g.run(&["bundle", "verify", "-q", bundle_s]) {
        return Step::Stop(failed(format!(
            "bundle does not verify against upstream main and the fork: {e}"
        )));
    }
    let heads = match g
        .run(&["bundle", "list-heads", bundle_s])
        .and_then(|o| crate::git::parse_heads(&o))
    {
        Ok(h) => h,
        Err(e) => return Step::Stop(failed(e)),
    };
    let ref_names: String = heads.iter().map(|(_, n)| format!("{n}\n")).collect();
    let chosen = match choose_ref(&heads, push.bundle_ref.as_deref()) {
        Ok(r) => r,
        Err(e) => return Step::Stop(blocked(e)),
    };
    let spec = format!("+{chosen}:{INCOMING}");
    if let Err(e) = g.run(&[
        "fetch",
        "--no-tags",
        "--no-write-fetch-head",
        "-q",
        "--end-of-options",
        bundle_s,
        &spec,
    ]) {
        return Step::Stop(failed(format!("cannot fetch from the bundle: {e}")));
    }
    let head = match (g.oid(INCOMING), g.commit(INCOMING)) {
        (Ok(Some(o)), Ok(c)) if o == c => c,
        _ => {
            return Step::Stop(blocked(
                "the bundle ref is not a commit (tags are not published)".into(),
            ));
        }
    };
    let upstream = match g.commit(UPSTREAM_MAIN) {
        Ok(c) => c,
        Err(e) => return Step::Stop(failed(e)),
    };
    match g.is_ancestor(&head, &upstream) {
        Ok(true) => {
            return Step::Stop(blocked(
                "nothing to publish: the commit is already on upstream main".into(),
            ));
        }
        Ok(false) => {}
        Err(e) => return Step::Stop(failed(e)),
    }
    let sized = g
        .new_object_ids(&format!("{upstream}..{head}"))
        .and_then(|ids| g.sizes(&ids));
    match sized.map(|v| size_verdict(&v)) {
        Ok(None) => {}
        Ok(Some(why)) => return Step::Stop(blocked(why)),
        Err(e) => return Step::Stop(failed(e)),
    }
    let fork = match g.oid(&format!("refs/fork/{}", push.branch)) {
        Ok(f) => f,
        Err(e) => return Step::Stop(failed(e)),
    };
    let lease = match (&fork, push.force) {
        (None, false) => None,
        (None, true) => Some(String::new()),
        (Some(f), true) => Some(f.clone()),
        (Some(f), false) => match g.is_ancestor(f, &head) {
            Ok(true) => None,
            Ok(false) => {
                return Step::Stop(blocked(
                    "non-fast-forward update of the fork branch; set force = true to replace it"
                        .into(),
                ));
            }
            Err(e) => return Step::Stop(failed(e)),
        },
    };
    Step::Go(Incoming {
        repo,
        head,
        upstream,
        lease,
        ref_names,
    })
}

fn process(
    job: &Job,
    api: &mut dyn Api,
    ready: &mut Option<Result<(), String>>,
    out: &mut dyn Write,
) -> (Outcome, String) {
    let req_path = job.ctx.layout.inbox().join(format!("{}.toml", job.id));
    let raw = match read_regular(&req_path, MAX_REQUEST_BYTES as u64) {
        Ok(b) => b,
        Err(e) => return (failed(format!("request: {e}")), sha256_hex(b"")),
    };
    let request_sha = sha256_hex(&raw);
    let o = check_and_publish(job, api, ready, &raw, &request_sha, out);
    (o, request_sha)
}

/// One request's place in the run.
struct Job<'a> {
    ctx: &'a Ctx<'a>,
    cache: &'a Path,
    cfg_dir: &'a Path,
    req_dir: &'a Path,
    id: &'a str,
    /// The courier user's uid (owner of everything private).
    uid: u32,
    /// Upstream `main` as fetched in this run.
    tip: &'a str,
}

/// Everything that must hold before the first publish of a run (checked once
/// per run): the trusted `gh`, the bot login, a live FLYNN LIVES (W-1), and
/// GitHub's newest log anchor matching the local log (C-4).
fn get_ready(job: &Job, api: &mut dyn Api, out: &mut dyn Write) -> Result<(), String> {
    let ctx = job.ctx;
    api.preflight()?;
    github::ensure_bot(api, &ctx.settings.bot_login)?;
    match watchdog::read_waiver(ctx.layout, job.uid, ctx.now) {
        Ok(Some(until)) => freeze::alert(
            ctx.layout,
            ctx.now,
            &format!(
                "the FLYNN LIVES check is WAIVED until {} (watchdog-waiver)",
                utc_rfc3339(until)
            ),
            out,
        ),
        Ok(None) => match watchdog::check(api, &ctx.settings.upstream_repo, job.tip, ctx.now) {
            Ok(line) => {
                let _ = writeln!(out, "courier: {line}");
            }
            Err(e) => {
                freeze::alert(
                    ctx.layout,
                    ctx.now,
                    &format!("publishing stopped, FLYNN LIVES is not alive: {e}"),
                    out,
                );
                return Err(e);
            }
        },
        Err(e) => {
            freeze::alert(
                ctx.layout,
                ctx.now,
                &format!("publishing stopped: {e}"),
                out,
            );
            return Err(e);
        }
    }
    if let Some((seq, head)) = github::remote_anchor(api, ctx.settings)?
        && let Err(e) = log::check_point(&ctx.layout.log(), seq, &head)
    {
        freeze::freeze_and_alert(ctx.layout, ctx.now, &format!("log anchor: {e}"), out);
        return Err(e);
    }
    Ok(())
}

fn check_and_publish(
    job: &Job,
    api: &mut dyn Api,
    ready: &mut Option<Result<(), String>>,
    raw: &[u8],
    request_sha: &str,
    out: &mut dyn Write,
) -> Outcome {
    let (ctx, cache, cfg_dir, req_dir, id) = (job.ctx, job.cache, job.cfg_dir, job.req_dir, job.id);
    let req = match request::parse(id, raw, &ctx.settings.upstream_repo) {
        Ok(r) => r,
        Err(e) => return blocked(e),
    };
    let bundle_in_inbox = ctx.layout.inbox().join(format!("{id}.bundle"));
    let mut incoming = None;
    let mut bundle_sha = String::new();
    if let Some(p) = req.push() {
        let (copy, sha) = match load_bundle(ctx, req_dir, id, &p.bundle_sha256) {
            Step::Go(x) => x,
            Step::Stop(o) => return o,
        };
        bundle_sha = sha;
        incoming = match receive(cache, req_dir, &copy, p) {
            Step::Go(i) => Some(i),
            Step::Stop(o) => return o,
        };
    } else if fs::symlink_metadata(&bundle_in_inbox).is_ok() {
        return blocked("a comment request must not come with a bundle".into());
    }

    // The gate: every new object, the commit metadata, every public text.
    let mut texts: Vec<(String, &str)> = req.texts();
    if let Some(i) = &incoming {
        texts.push(("bundle:refs".into(), i.ref_names.as_str()));
    }
    let range = incoming
        .as_ref()
        .map(|i| format!("{}..{}", i.upstream, i.head));
    let scope = incoming
        .as_ref()
        .zip(range.as_deref())
        .map(|(i, r)| (i.repo.as_path(), r));
    let findings = match gate::scan(cfg_dir, ctx.private_ids, scope, &texts) {
        Ok(f) => f,
        Err(e) => return failed(format!("privacy gate error: {e}")),
    };
    match gate::report_lines(&findings, LOCATION_POLICY) {
        Ok(lines) if lines.is_empty() => {}
        Ok(lines) => return Outcome::Blocked(lines),
        Err(_) => return Outcome::ListHit,
    }

    if ctx.dry_run {
        return Outcome::WouldPublish(plan_lines(ctx.settings, &req, incoming.as_ref()));
    }
    let ready_now = ready.get_or_insert_with(|| get_ready(job, api, out));
    if let Err(e) = ready_now {
        return failed(format!("not publishing: {e}"));
    }
    publish_request(
        ctx,
        api,
        &req,
        incoming.as_ref(),
        request_sha,
        &bundle_sha,
        out,
    )
}

fn plan_lines(s: &Settings, req: &Request, inc: Option<&Incoming>) -> Vec<String> {
    let mut v = Vec::new();
    if let (Some(p), Some(i)) = (req.push(), inc) {
        let how = if i.lease.is_some() {
            "force-with-lease push"
        } else {
            "push"
        };
        v.push(format!(
            "would {how} {} to {}:{}",
            i.head, s.fork_repo, p.branch
        ));
    }
    match &req.action {
        Action::Pr { base, .. } => v.push(format!(
            "would open or update the PR into {}:{base}",
            s.upstream_repo
        )),
        Action::Comment { issue, .. } => {
            v.push(format!("would comment on {}#{issue}", s.upstream_repo))
        }
        Action::Push(_) => {}
    }
    v
}

/// Something was published but could not be logged (C-4): a hard stop.
/// The courier freezes; the request is FAILED with what did go out.
fn unlogged(ctx: &Ctx, done: &[String], e: &str, out: &mut dyn Write) -> Outcome {
    let why = freeze::freeze_and_alert(
        ctx.layout,
        ctx.now,
        &format!("published.log could not be written after a publish: {e}"),
        out,
    );
    failed(format!(
        "{}; but NOT logged ({why}); the courier is frozen",
        done.join("; ")
    ))
}

fn publish_request(
    ctx: &Ctx,
    api: &mut dyn Api,
    req: &Request,
    inc: Option<&Incoming>,
    request_sha: &str,
    bundle_sha: &str,
    out: &mut dyn Write,
) -> Outcome {
    let s = ctx.settings;
    let logp = ctx.layout.log();
    let mut done = Vec::new();
    // Ok(None): logged; Ok(Some(w)): logged, with a warning; Err: not logged.
    let log_it = |ev: &Event, done: &mut Vec<String>| -> Result<(), String> {
        match log::append(&logp, ctx.now, ev, ctx.chflags) {
            Ok(None) => Ok(()),
            Ok(Some(w)) => {
                done.push(format!("warning: {w}"));
                Ok(())
            }
            Err(e) => Err(e),
        }
    };
    if let (Some(p), Some(i)) = (req.push(), inc) {
        if let Err(e) = publish::push(
            &Git::bare(&i.repo),
            s,
            &i.head,
            &p.branch,
            i.lease.as_deref(),
        ) {
            return failed(format!("push failed: {e}"));
        }
        done.push(format!("pushed {} to {}:{}", i.head, s.fork_repo, p.branch));
        let ev = Event::Push {
            repo: &s.fork_repo,
            commit: &i.head,
            branch: &p.branch,
            request_sha256: request_sha,
            bundle_sha256: bundle_sha,
            forced: i.lease.is_some(),
        };
        if let Err(e) = log_it(&ev, &mut done) {
            return unlogged(ctx, &done, &e, out);
        }
    }
    match &req.action {
        Action::Pr {
            push,
            base,
            title,
            body,
            draft,
        } => {
            let commit = inc.map(|i| i.head.as_str()).unwrap_or("");
            // The body carries the log's head as GitHub's copy of the anchor.
            let body = match log::verify(&logp) {
                Ok(h) => format!("{body}{}", log::trailer(&h)),
                Err(e) => return unlogged(ctx, &done, &e, out),
            };
            let body = body.as_str();
            let text = github::PrText {
                branch: &push.branch,
                base,
                title,
                body,
                draft: *draft,
            };
            let pr = match github::open_or_update_pr(api, s, &text, commit) {
                Ok(pr) => pr,
                Err(e) => return failed(format!("{}; the PR step failed: {e}", done.join("; "))),
            };
            let verb = if pr.created { "opened" } else { "updated" };
            done.push(format!("{verb} PR #{} {}", pr.number, pr.url));
            let ev = Event::Pr {
                created: pr.created,
                repo: &s.upstream_repo,
                number: pr.number,
                commit,
                title,
                body,
                request_sha256: request_sha,
            };
            if let Err(e) = log_it(&ev, &mut done) {
                return unlogged(ctx, &done, &e, out);
            }
        }
        Action::Comment { issue, text } => {
            let (cid, url) = match github::post_comment(api, s, *issue, text) {
                Ok(x) => x,
                Err(e) => return failed(format!("comment failed: {e}")),
            };
            done.push(format!("commented {url}"));
            let ev = Event::Comment {
                repo: &s.upstream_repo,
                issue: *issue,
                comment_id: cid,
                text,
                request_sha256: request_sha,
            };
            if let Err(e) = log_it(&ev, &mut done) {
                return unlogged(ctx, &done, &e, out);
            }
        }
        Action::Push(_) => {}
    }
    Outcome::Published(done)
}

/// Print, count, and (unless dry run) move the request into its outcome
/// folder. A list hit freezes the courier, dry run or not. Returns the lines
/// for `status.txt`.
fn report(
    ctx: &Ctx,
    id: &str,
    o: &Outcome,
    request_sha: &str,
    out: &mut dyn Write,
    sum: &mut Summary,
) -> Vec<String> {
    let (tag, lines, dest, file): (&str, Vec<String>, PathBuf, &str) = match o {
        Outcome::Published(l) => {
            sum.published += 1;
            ("published", l.clone(), ctx.layout.done(), "result.txt")
        }
        Outcome::Blocked(l) => {
            sum.blocked += 1;
            let mut l = l.clone();
            l.push(format!("{} problem(s); nothing was published", l.len()));
            ("BLOCKED", l, ctx.layout.blocked(), "report.txt")
        }
        Outcome::Failed(e) => {
            sum.failed += 1;
            (
                "FAILED",
                vec![clean(e, 2000)],
                ctx.layout.failed(),
                "error.txt",
            )
        }
        Outcome::WouldPublish(l) => {
            sum.would_publish += 1;
            ("dry run, clean", l.clone(), PathBuf::new(), "")
        }
        Outcome::ListHit => {
            sum.blocked += 1;
            (
                "BLOCKED",
                vec![gate::WITHHELD.to_string()],
                ctx.layout.blocked(),
                "report.txt",
            )
        }
    };
    let _ = writeln!(out, "{id}: {tag}");
    for l in &lines {
        let _ = writeln!(out, "  {l}");
    }
    let mut status: Vec<String> = std::iter::once(format!("{id}: {tag}"))
        .chain(lines.iter().map(|l| format!("  {l}")))
        .collect();
    if *o == Outcome::ListHit {
        // C-1: no second try, dry run included (a dry run is an oracle too).
        freeze::freeze_and_alert(
            ctx.layout,
            ctx.now,
            &format!(
                "request {} hit the private identifier list or a canary",
                clean(id, 80)
            ),
            out,
        );
        status.push("  the courier is now frozen".into());
    }
    if ctx.dry_run || file.is_empty() {
        return status;
    }
    let found = match o {
        Outcome::Blocked(found) => Some(found.len()),
        Outcome::ListHit => Some(1),
        _ => None,
    };
    if let Some(findings) = found {
        let ev = Event::Blocked {
            findings,
            request_sha256: request_sha,
        };
        if let Err(e) = log::append(&ctx.layout.log(), ctx.now, &ev, ctx.chflags) {
            freeze::freeze_and_alert(
                ctx.layout,
                ctx.now,
                &format!("published.log could not be written: {e}"),
                out,
            );
        }
    }
    let moved = fresh_dir(&dest, &format!("{id}-{}", utc_compact(ctx.now))).and_then(|d| {
        let inbox = ctx.layout.inbox();
        for ext in ["toml", "bundle"] {
            let from = inbox.join(format!("{id}.{ext}"));
            if fs::symlink_metadata(&from).is_ok() {
                fs::rename(&from, d.join(format!("{id}.{ext}")))
                    .map_err(|e| format!("cannot move {id}.{ext}: {e}"))?;
            }
        }
        let mut text = format!("{id}: {tag}\n");
        for l in &lines {
            text.push_str(l);
            text.push('\n');
        }
        write_new_private(&d.join(file), text.as_bytes())?;
        Ok(d)
    });
    match moved {
        Ok(d) => {
            let _ = writeln!(out, "  -> {}", d.display());
        }
        Err(e) => {
            let _ = writeln!(out, "  warning: {e}");
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes() {
        assert_eq!(Summary::default().exit_code(), 0);
        let p = Summary {
            published: 3,
            would_publish: 1,
            ..Default::default()
        };
        assert_eq!(p.exit_code(), 0);
        let b = Summary {
            blocked: 1,
            published: 1,
            ..Default::default()
        };
        assert_eq!(b.exit_code(), 1);
        let f = Summary {
            blocked: 1,
            failed: 1,
            ..Default::default()
        };
        assert_eq!(f.exit_code(), 2);
    }

    #[test]
    fn limits_are_what_the_readme_says() {
        assert_eq!(MAX_BUNDLE_BYTES, 67_108_864);
        assert_eq!(MAX_OBJECT_BYTES, 33_554_432);
        assert_eq!(MAX_NEW_BYTES, 268_435_456);
        assert_eq!(MAX_NEW_OBJECTS, 100_000);
    }

    #[test]
    fn size_limits() {
        assert_eq!(size_verdict(&[]), None);
        assert_eq!(size_verdict(&[MAX_OBJECT_BYTES]), None);
        assert!(
            size_verdict(&[MAX_OBJECT_BYTES + 1])
                .unwrap()
                .contains("larger than")
        );
        let eight = vec![MAX_OBJECT_BYTES; 8];
        assert_eq!(size_verdict(&eight), None, "exactly the total limit");
        let mut nine = eight.clone();
        nine.push(1);
        assert!(size_verdict(&nine).unwrap().contains("bytes of objects"));
        assert_eq!(size_verdict(&vec![1; MAX_NEW_OBJECTS]), None);
        assert!(
            size_verdict(&vec![0; MAX_NEW_OBJECTS + 1])
                .unwrap()
                .contains("objects")
        );
    }

    #[test]
    fn ref_choice() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let h = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter()
                .map(|(o, n)| (o.to_string(), n.to_string()))
                .collect()
        };
        assert_eq!(choose_ref(&h(&[(&a, "HEAD")]), None).unwrap(), "HEAD");
        assert_eq!(
            choose_ref(&h(&[(&a, "HEAD"), (&a, "refs/heads/x")]), None).unwrap(),
            "HEAD"
        );
        assert!(
            choose_ref(&h(&[(&a, "HEAD"), (&b, "refs/heads/x")]), None)
                .unwrap_err()
                .contains("several")
        );
        assert_eq!(
            choose_ref(
                &h(&[(&a, "HEAD"), (&b, "refs/heads/x")]),
                Some("refs/heads/x")
            )
            .unwrap(),
            "refs/heads/x"
        );
        assert!(
            choose_ref(&h(&[(&a, "HEAD")]), Some("refs/heads/y"))
                .unwrap_err()
                .starts_with("request:bundle_ref")
        );
        assert!(choose_ref(&[], None).unwrap_err().contains("no refs"));
        assert!(
            choose_ref(&h(&[(&a, "refs/heads/a:b")]), None)
                .unwrap_err()
                .contains("not usable")
        );
    }

    #[test]
    fn private_list_checks_never_show_content() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("courier-list-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = layout::current_uid(&d).unwrap();
        let p = d.join("ids.txt");
        assert!(check_private_list(&p, uid).is_err());
        fs::write(&p, "# only a comment\n\n   \n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        let e = check_private_list(&p, uid).unwrap_err();
        assert!(e.contains("lists no identifiers"));
        fs::write(&p, "# c\nzq-synthetic-marker-1\n").unwrap();
        assert!(check_private_list(&p, uid).is_ok());
        // C-5: readable by group or others, or writable, is refused.
        for mode in [0o666, 0o640, 0o604, 0o644, 0o620] {
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            let e = check_private_list(&p, uid).unwrap_err();
            assert!(
                e.contains("chmod 600") && !e.contains("zq-synthetic"),
                "{mode:o}: {e}"
            );
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(check_private_list(&p, uid).is_ok());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        // Owned by someone else, a symlink, or in a folder others can write.
        assert!(
            check_private_list(&p, uid + 1)
                .unwrap_err()
                .contains("not owned")
        );
        let link = d.join("link.txt");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(check_private_list(&link, uid).is_err());
        fs::set_permissions(&d, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_private_list(&p, uid).unwrap_err().contains("folder"));
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check_private_list(Path::new("/"), uid).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn inbox_listing() {
        let d = std::env::temp_dir().join(format!("courier-inbox-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        for n in [
            "b.toml",
            "a.toml",
            "a.bundle",
            ".c.toml.tmp",
            "orphan.bundle",
            "notes.txt",
            "-x.toml",
        ] {
            fs::write(d.join(n), b"").unwrap();
        }
        fs::create_dir(d.join("dir.toml")).unwrap();
        std::os::unix::fs::symlink(d.join("a.toml"), d.join("link.toml")).unwrap();
        let (ids, ignored) = pending(&d).unwrap();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(ignored, 4, "notes.txt, -x.toml, dir.toml, link.toml");
        assert!(pending(&d.join("missing")).is_err());
        fs::remove_dir_all(&d).unwrap();
    }
}
