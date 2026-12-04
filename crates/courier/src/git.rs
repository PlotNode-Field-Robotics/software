//! Hermetic git: always `/usr/bin/git`, a cleared environment, no hooks, no
//! user or system config, no fsmonitor, no submodule recursion, no protocol
//! but https and local files, and every fetched object fsck-checked.

use crate::util::clean;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// The only git the courier runs (Apple's on macOS, the distribution's on Linux).
pub const GIT: &str = "/usr/bin/git";

/// `-c` settings on every git call.
pub const BASE_CONFIG: [&str; 18] = [
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.askPass=",
    "credential.helper=",
    "protocol.allow=never",
    "protocol.https.allow=always",
    "protocol.file.allow=always",
    "http.followRedirects=false",
    "transfer.fsckObjects=true",
    "fetch.fsckObjects=true",
    "receive.fsckObjects=true",
    "submodule.recurse=false",
    "fetch.recurseSubmodules=false",
    "push.recurseSubmodules=no",
    "push.followTags=false",
    "gc.auto=0",
    "maintenance.auto=false",
    "log.showSignature=false",
];

/// A bare repository the courier owns (or no repository, for `init`).
pub struct Git {
    dir: Option<PathBuf>,
}

impl Git {
    pub fn bare(dir: &Path) -> Git {
        Git {
            dir: Some(dir.to_path_buf()),
        }
    }

    /// No repository (`git init`, `git clone`, `git ls-remote`).
    pub fn none() -> Git {
        Git { dir: None }
    }

    /// The command for `args`, with extra `-c` settings and environment.
    pub fn command(&self, args: &[&str], config: &[String], env: &[(String, String)]) -> Command {
        let mut c = Command::new(GIT);
        c.env_clear();
        c.envs(crate::env::CHILD_ENV);
        for (k, v) in env {
            c.env(k, v);
        }
        if let Some(d) = &self.dir {
            c.arg("--git-dir").arg(d);
        }
        for cfg in BASE_CONFIG {
            c.args(["-c", cfg]);
        }
        for cfg in config {
            c.args(["-c", cfg]);
        }
        c.args(args).stdin(Stdio::null());
        c
    }

    fn output(
        &self,
        args: &[&str],
        config: &[String],
        env: &[(String, String)],
    ) -> Result<Output, String> {
        self.command(args, config, env)
            .output()
            .map_err(|e| format!("cannot run {GIT}: {e}"))
    }

    /// Run; stdout on success, a short inert error otherwise.
    pub fn run(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        self.run_with(args, &[], &[])
    }

    pub fn run_with(
        &self,
        args: &[&str],
        config: &[String],
        env: &[(String, String)],
    ) -> Result<Vec<u8>, String> {
        let out = self.output(args, config, env)?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(format!(
                "git {} failed: {}",
                args.first().unwrap_or(&""),
                clean(String::from_utf8_lossy(&out.stderr).trim(), 300)
            ))
        }
    }

    /// Run for its exit status only: Ok(true) on 0, Ok(false) on 1, Err otherwise.
    pub fn status(&self, args: &[&str]) -> Result<bool, String> {
        let out = self.output(args, &[], &[])?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(format!(
                "git {} failed: {}",
                args.first().unwrap_or(&""),
                clean(String::from_utf8_lossy(&out.stderr).trim(), 300)
            )),
        }
    }

    /// Full commit id of `rev`, which must name a commit.
    pub fn commit(&self, rev: &str) -> Result<String, String> {
        if rev.starts_with('-') {
            return Err("bad revision".into());
        }
        let spec = format!("{rev}^{{commit}}");
        let out = self
            .run(&[
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &spec,
            ])
            .map_err(|_| "not a commit in the scratch repository".to_string())?;
        let id = String::from_utf8_lossy(&out).trim().to_string();
        if !crate::util::is_oid(&id) {
            return Err("unexpected commit id from git rev-parse".into());
        }
        Ok(id)
    }

    /// The object id `rev` names, without peeling (a tag stays a tag).
    pub fn oid(&self, rev: &str) -> Result<Option<String>, String> {
        if rev.starts_with('-') {
            return Err("bad revision".into());
        }
        let out = self.output(
            &["rev-parse", "--verify", "--quiet", "--end-of-options", rev],
            &[],
            &[],
        )?;
        if !out.status.success() {
            return Ok(None);
        }
        let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !crate::util::is_oid(&id) {
            return Err("unexpected object id from git rev-parse".into());
        }
        Ok(Some(id))
    }

    /// Is `a` an ancestor of (or equal to) `b`?
    pub fn is_ancestor(&self, a: &str, b: &str) -> Result<bool, String> {
        self.status(&["merge-base", "--is-ancestor", "--end-of-options", a, b])
    }

    /// The bytes of `<rev>:<path>`, or None if the path does not exist there.
    pub fn file_at(&self, rev: &str, path: &str) -> Result<Option<Vec<u8>>, String> {
        let spec = format!("{rev}:{path}");
        if !self
            .status(&["cat-file", "-e", "--end-of-options", &spec])
            .unwrap_or(false)
        {
            return Ok(None);
        }
        self.run(&["cat-file", "blob", "--end-of-options", &spec])
            .map(Some)
    }
}

impl Git {
    /// Every object `range` adds (`rev-list --objects`), ids only.
    pub fn new_object_ids(&self, range: &str) -> Result<Vec<String>, String> {
        if range.starts_with('-') {
            return Err("bad range".into());
        }
        let out = self.run(&["rev-list", "--objects", "--end-of-options", range, "--"])?;
        let mut v = Vec::new();
        for l in String::from_utf8_lossy(&out).lines() {
            let id = l.split(' ').next().unwrap_or("");
            if crate::util::is_oid(id) {
                v.push(id.to_string());
            }
        }
        Ok(v)
    }

    /// Sizes of objects (`cat-file --batch-check`), in order.
    pub fn sizes(&self, oids: &[String]) -> Result<Vec<u64>, String> {
        use std::io::Write;
        let mut c = self.command(&["cat-file", "--batch-check=%(objectsize)"], &[], &[]);
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().map_err(|e| format!("cannot run {GIT}: {e}"))?;
        let input: String = oids.iter().map(|o| format!("{o}\n")).collect();
        let mut stdin = child.stdin.take().ok_or("git cat-file: no stdin")?;
        let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
        let out = child
            .wait_with_output()
            .map_err(|e| format!("git cat-file: {e}"))?;
        let wrote = writer
            .join()
            .map_err(|_| "git cat-file: writer panicked".to_string())?;
        if !out.status.success() {
            return Err("git cat-file --batch-check failed".into());
        }
        wrote.map_err(|e| format!("git cat-file: {e}"))?;
        let sizes: Result<Vec<u64>, _> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::parse::<u64>)
            .collect();
        let sizes =
            sizes.map_err(|_| "git cat-file: unexpected output (missing object?)".to_string())?;
        if sizes.len() != oids.len() {
            return Err("git cat-file: wrong number of answers".into());
        }
        Ok(sizes)
    }
}

/// Parse `git bundle list-heads` / `git ls-remote` output: `<oid> <ref>` lines.
pub fn parse_heads(out: &[u8]) -> Result<Vec<(String, String)>, String> {
    let mut v = Vec::new();
    for l in String::from_utf8_lossy(out).lines() {
        if l.is_empty() {
            continue;
        }
        let (oid, name) = l
            .split_once([' ', '\t'])
            .ok_or("unexpected ref listing from git")?;
        if !crate::util::is_oid(oid) || name.is_empty() {
            return Err("unexpected ref listing from git".into());
        }
        v.push((oid.to_string(), name.to_string()));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_is_hermetic() {
        let g = Git::bare(Path::new("/tmp/x.git"));
        let c = g.command(
            &["fetch", "u"],
            &["credential.helper=!h".to_string()],
            &[("GH_CONFIG_DIR".into(), "/d".into())],
        );
        assert_eq!(c.get_program(), GIT);
        let args: Vec<String> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(&args[..2], ["--git-dir", "/tmp/x.git"]);
        for cfg in BASE_CONFIG {
            assert!(
                args.windows(2).any(|w| w[0] == "-c" && w[1] == cfg),
                "{cfg}"
            );
        }
        // Base settings come before the caller's, so an empty helper resets first.
        let reset = args.iter().position(|a| a == "credential.helper=").unwrap();
        let mine = args
            .iter()
            .position(|a| a == "credential.helper=!h")
            .unwrap();
        assert!(reset < mine);
        assert_eq!(&args[args.len() - 2..], ["fetch", "u"]);
        let envs: Vec<(String, Option<String>)> = c
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let get = |k: &str| {
            envs.iter()
                .find(|(x, _)| x == k)
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(get("PATH").as_deref(), Some("/usr/bin:/bin"));
        assert_eq!(get("GIT_CONFIG_GLOBAL").as_deref(), Some("/dev/null"));
        assert_eq!(get("GIT_CONFIG_NOSYSTEM").as_deref(), Some("1"));
        assert_eq!(get("GH_CONFIG_DIR").as_deref(), Some("/d"));
        assert_eq!(get("HOME"), None, "no HOME unless the caller passes one");
        assert!(
            envs.iter().all(|(k, _)| [
                "PATH",
                "LC_ALL",
                "TZ",
                "GIT_CONFIG_NOSYSTEM",
                "GIT_CONFIG_GLOBAL",
                "GIT_TERMINAL_PROMPT",
                "GH_CONFIG_DIR"
            ]
            .contains(&k.as_str())),
            "{envs:?}"
        );
        let none = Git::none().command(&["init"], &[], &[]);
        let a: Vec<String> = none
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!a.contains(&"--git-dir".to_string()));
    }

    #[test]
    fn heads_parse_and_reject_junk() {
        let a = "a".repeat(40);
        let out = format!("{a} HEAD\n{a} refs/heads/x\n");
        assert_eq!(
            parse_heads(out.as_bytes()).unwrap(),
            vec![
                (a.clone(), "HEAD".to_string()),
                (a.clone(), "refs/heads/x".to_string())
            ]
        );
        let tabbed = format!("{a}\trefs/heads/y\n");
        assert_eq!(parse_heads(tabbed.as_bytes()).unwrap()[0].1, "refs/heads/y");
        assert!(parse_heads(b"zz HEAD\n").is_err());
        assert!(parse_heads(format!("{a}\n").as_bytes()).is_err());
        assert!(parse_heads(format!("{a} \n").as_bytes()).is_err());
        assert!(parse_heads(b"").unwrap().is_empty());
    }

    /// `git <args>` on the bare repository `dir`, `input` on stdin; stdout,
    /// trimmed.
    fn git_in(dir: &Path, args: &[&str], input: &str) -> String {
        use std::io::Write;
        let mut c = Command::new(GIT)
            .env_clear()
            .envs(crate::env::CHILD_ENV)
            .envs([
                ("GIT_AUTHOR_NAME", "Test"),
                ("GIT_AUTHOR_EMAIL", "test@example.com"),
                ("GIT_AUTHOR_DATE", "@1000000 +0000"),
                ("GIT_COMMITTER_NAME", "Test"),
                ("GIT_COMMITTER_EMAIL", "test@example.com"),
                ("GIT_COMMITTER_DATE", "@1000000 +0000"),
            ])
            .arg("--git-dir")
            .arg(dir)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success(), "git {args:?}");
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    }

    /// The ids and sizes the size check reads, against a real repository.
    /// Here, in the library's unit tests, a wrong answer fails fast: cargo
    /// test stops at the first failing test binary, before the integration
    /// test that refuses a 33 MiB object would scan it for minutes (D-058).
    #[test]
    fn new_objects_and_their_sizes_come_from_git() {
        let d = crate::test_dir("courier-git-sizes");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let dir = d.join("r.git");
        Git::none()
            .run(&["init", "-q", "--bare", dir.to_str().unwrap()])
            .unwrap();
        let g = Git::bare(&dir);
        let blob = git_in(&dir, &["hash-object", "-w", "--stdin"], "hello\n");
        let empty = git_in(&dir, &["hash-object", "-w", "--stdin"], "");
        let t0 = git_in(&dir, &["mktree"], "");
        let t1 = git_in(
            &dir,
            &["mktree"],
            &format!("100644 blob {blob}\thello.txt\n"),
        );
        let c0 = git_in(&dir, &["commit-tree", &t0, "-m", "base"], "");
        let c1 = git_in(&dir, &["commit-tree", &t1, "-p", &c0, "-m", "one"], "");
        assert_eq!(
            g.new_object_ids(&format!("{c0}..{c1}")).unwrap(),
            vec![c1.clone(), t1.clone(), blob.clone()]
        );
        assert_eq!(
            g.new_object_ids(&format!("{c1}..{c1}")).unwrap(),
            Vec::<String>::new()
        );
        // "100644 hello.txt\0" and a 20-byte id: 37 bytes of tree.
        assert_eq!(g.sizes(&[blob.clone(), empty, t1]).unwrap(), vec![6, 0, 37]);
        assert_eq!(g.sizes(&[blob]).unwrap(), vec![6]);
        assert_eq!(g.sizes(&[]).unwrap(), Vec::<u64>::new());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
