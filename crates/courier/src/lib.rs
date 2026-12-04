//! COURIER: the only path by which anything reaches a public GitHub repository
//! (D-050, D-055). It runs only on Joshua's Mac.
//!
//! Cloud agents drop a git bundle and a sidecar request (TOML) into the inbox.
//! For each request the courier verifies the bundle, fetches it into a scratch
//! repository next to the upstream `main` and the bot fork, runs the privacy
//! gate (as a library) over every new object, the commit metadata and every
//! text that would become public, and only when all of that is clean pushes
//! to the bot fork and opens or updates the PR, or posts the comment.
//!
//! Invariants:
//! - A hit blocks. A structural hit (an email, a phone number shape, a hidden
//!   character) names its location. A private-list or canary hit names
//!   nothing and freezes the courier until a human clears it (C-1).
//!   Nothing is ever stripped or rewritten.
//! - The courier runs as its own macOS user (C-2). Only that user can read
//!   the private identifier list, the bot's `gh` login and the log; Joshua's
//!   user (and every agent using it) can only drop requests into the shared
//!   inbox and read `status.txt`. The list is read by the gate's matcher
//!   only, never printed, logged or copied.
//! - Pushes go only to the bot fork, never to `main` or any org repository;
//!   PRs go only into `main` (C-6).
//! - Nothing is published while FLYNN LIVES is stale or red (W-1), or when
//!   the log cannot record it (C-4).
//! - Token values are never handled: `gh` (with the bot's own config
//!   directory) talks to GitHub and serves git's credential requests.

pub mod env;
pub mod freeze;
pub mod gate;
pub mod git;
pub mod github;
pub mod hidden;
pub mod identity;
pub mod layout;
pub mod log;
pub mod pin;
pub mod publish;
pub mod request;
pub mod run;
pub mod util;
pub mod watchdog;

use std::path::Path;

/// The upstream (org) repository: PR and comment target. Never pushed to.
pub const UPSTREAM_REPO: &str = "PlotNode-Field-Robotics/software";
/// The bot account that owns the fork and posts PRs and comments.
pub const BOT_LOGIN: &str = "plotnode-grid-bot";
/// The bot's fork: the only repository the courier pushes to.
pub const FORK_REPO: &str = "plotnode-grid-bot/software";
/// The only `gh` the courier runs: GitHub's signed, root-owned `.pkg` install
/// (tools/flynn/README.md: Homebrew's folder is writable by the user).
pub const GH: &str = "/usr/local/bin/gh";
/// The bot's `gh` login, kept apart from Joshua's own (log 2026-12-01).
pub const GH_CONFIG_SUBDIR: &str = ".config/gh-grid-bot";
/// The private identifier list (never committed, never leaves the Mac).
pub const PRIVATE_IDS_SUBPATH: &str = ".config/grid/private-identifiers.txt";

/// Where the courier reads from and publishes to. The binary only ever uses
/// [`Settings::production`]; tests build their own with local repositories.
#[derive(Clone, Debug)]
pub struct Settings {
    /// `owner/name` of the PR/comment target.
    pub upstream_repo: String,
    /// Fetch URL of the upstream repository (read-only use).
    pub upstream_url: String,
    /// `owner/name` of the bot fork.
    pub fork_repo: String,
    /// Fetch and push URL of the bot fork.
    pub fork_url: String,
    /// Login `gh` must be authenticated as before anything is published.
    pub bot_login: String,
    /// Extra `-c key=value` for `git push` only (the credential helper).
    pub push_config: Vec<String>,
    /// Extra environment for `git push` only (what the helper needs).
    pub push_env: Vec<(String, String)>,
}

impl Settings {
    /// The real thing: constants only, nothing read from flags, files or the
    /// environment except `$HOME` (the bot's `gh` config directory lives there).
    pub fn production(home: &Path) -> Settings {
        let gh_dir = home.join(GH_CONFIG_SUBDIR);
        Settings {
            upstream_repo: UPSTREAM_REPO.into(),
            upstream_url: format!("https://github.com/{UPSTREAM_REPO}.git"),
            fork_repo: FORK_REPO.into(),
            fork_url: format!("https://github.com/{FORK_REPO}.git"),
            bot_login: BOT_LOGIN.into(),
            // An empty value first resets any helper list, then only `gh` (bot
            // login) answers git's credential request. The token passes from gh
            // to git directly; the courier never sees it.
            push_config: vec![
                "credential.helper=".into(),
                format!("credential.helper=!{GH} auth git-credential"),
            ],
            push_env: vec![
                ("HOME".into(), home.display().to_string()),
                ("GH_CONFIG_DIR".into(), gh_dir.display().to_string()),
                ("GH_PROMPT_DISABLED".into(), "1".into()),
                ("GH_NO_UPDATE_NOTIFIER".into(), "1".into()),
            ],
        }
    }

    /// Owner part of `owner/name`.
    pub fn fork_owner(&self) -> &str {
        self.fork_repo.split('/').next().unwrap_or("")
    }

    pub fn upstream_owner(&self) -> &str {
        self.upstream_repo.split('/').next().unwrap_or("")
    }

    /// Structural sanity: the fork is a different repository, owned by the
    /// bot, and not reachable through the upstream URL.
    pub fn validate(&self) -> Result<(), String> {
        let repo_ok = |r: &str| {
            let p: Vec<&str> = r.split('/').collect();
            p.len() == 2 && p.iter().all(|s| !s.is_empty() && util::safe_name(s))
        };
        if !repo_ok(&self.upstream_repo) || !repo_ok(&self.fork_repo) {
            return Err("settings: repositories must be owner/name".into());
        }
        if self.fork_owner() != self.bot_login {
            return Err("settings: the fork must be owned by the bot".into());
        }
        if self
            .fork_owner()
            .eq_ignore_ascii_case(self.upstream_owner())
        {
            return Err("settings: the fork owner must differ from the upstream owner".into());
        }
        if self.fork_url == self.upstream_url {
            return Err("settings: fork and upstream URLs are the same".into());
        }
        publish::check_push_url(self, &self.fork_url)
    }
}

/// A per-test scratch path (not created), unique to this test process. These
/// tests write and run stand-in programs (gh, id, chflags), so the root must
/// allow exec: `<target>/<profile>/test-tmp` when that is writable (the test
/// binary itself runs from the target dir), else `std::env::temp_dir()` (the
/// sealed test room mounts the target read-only and gives tests an exec `/tmp`).
#[cfg(test)]
pub(crate) fn test_dir(name: &str) -> std::path::PathBuf {
    let exe = std::env::current_exe().expect("test binary path");
    // <target>/<profile>/deps/<test binary>
    let profile = exe.parent().and_then(Path::parent).expect("target dir");
    let t = profile.join("test-tmp");
    let probe_ok = std::fs::create_dir_all(&t).is_ok() && {
        let p = t.join(format!(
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
    let root = if probe_ok { t } else { std::env::temp_dir() };
    root.join(format!("{name}-{}", std::process::id()))
}

/// Test bodies that spawn programs run under a time limit (D-058): a mutant
/// that makes a retry loop retry forever then fails the test fast instead
/// of keeping the test binary, and so the mutation run, from ending.
#[cfg(test)]
pub(crate) mod bounded {
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Duration;

    /// Far above what a bounded body needs (under a second), below the
    /// mutation run's test timeout (cargo-mutants' floor is 20 s; the
    /// courier's runs on GitHub used 23 s).
    pub const LIMIT: Duration = Duration::from_secs(5);

    /// Run `body` on its own thread; fail if it has not finished within
    /// `LIMIT`. A panic in `body` (a failed assertion) is passed on as is.
    pub fn run<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
        run_within(LIMIT, body)
    }

    /// [`run`] with another limit.
    pub fn run_within<T: Send + 'static>(
        limit: Duration,
        body: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = mpsc::channel();
        let h = std::thread::spawn(move || {
            let _ = tx.send(body());
        });
        match rx.recv_timeout(limit) {
            Ok(v) => v,
            Err(RecvTimeoutError::Timeout) => {
                panic!("did not finish within {limit:?}: a loop that never ends")
            }
            Err(RecvTimeoutError::Disconnected) => match h.join() {
                Err(p) => std::panic::resume_unwind(p),
                Ok(()) => panic!("the body ended without a result"),
            },
        }
    }

    #[test]
    fn passes_values_and_panics_through() {
        assert_eq!(LIMIT, Duration::from_secs(5));
        assert_eq!(run(|| 7), 7);
        let p = std::panic::catch_unwind(|| run(|| -> u8 { panic!("inner") })).unwrap_err();
        assert_eq!(p.downcast_ref::<&str>(), Some(&"inner"));
    }

    #[test]
    fn a_body_that_never_ends_fails() {
        let p = std::panic::catch_unwind(|| {
            run_within(Duration::from_millis(200), || {
                loop {
                    std::thread::sleep(Duration::from_millis(50));
                }
            })
        })
        .unwrap_err();
        let msg = p.downcast_ref::<String>().unwrap();
        assert_eq!(msg, "did not finish within 200ms: a loop that never ends");
    }
}
