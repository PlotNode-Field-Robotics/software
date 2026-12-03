//! Read-only git plumbing with a hermetic configuration: no hooks, no
//! external diff drivers, no rename detection, no user/system config, always
//! `/usr/bin/git` with a cleared environment. Used the
//! same way on Joshua's Mac (`flynn manifest`) and in the judge (`xtask`),
//! so both compute identical manifests.

use std::process::Command;

const MAX_BLOB: u64 = 64 * 1024 * 1024;

/// The only git flynn runs (Apple's on macOS, the distribution's on Linux).
pub const GIT: &str = "/usr/bin/git";

pub struct Git {
    prefix: Vec<String>,
}

/// One entry of `git diff --raw`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawChange {
    pub old_mode: String,
    pub new_mode: String,
    pub old_oid: String,
    pub new_oid: String,
    /// `A`, `M`, `D` or `T` (renames and copies are disabled).
    pub status: char,
    pub path: String,
}

pub const NULL_MODE: &str = "000000";

impl Git {
    /// Operate on the repository whose work tree is `dir` (`git -C dir`).
    pub fn work_tree(dir: &str) -> Git {
        Git {
            prefix: vec!["-C".into(), dir.into()],
        }
    }

    /// Operate on a git directory only (`--git-dir`), e.g. the judge's
    /// `.git` with the PR's objects fetched in as data.
    pub fn git_dir(dir: &str) -> Git {
        Git {
            prefix: vec!["--git-dir".into(), dir.into()],
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        // Absolute path and a cleared environment: no `git` earlier on PATH,
        // no injected config, no other repository, index or object store
        // can steer what flynn and the judge read.
        let mut c = Command::new(GIT);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0");
        c.args(&self.prefix);
        for cfg in [
            "core.hooksPath=/dev/null",
            "core.fsmonitor=false",
            "core.quotePath=true",
            "diff.external=",
            "diff.renames=false",
            "log.showSignature=false",
        ] {
            c.args(["-c", cfg]);
        }
        c.args(args);
        c
    }

    fn run(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        let out = self
            .command(args)
            .output()
            .map_err(|e| format!("cannot run git: {e}"))?;
        if !out.status.success() {
            // Name the subcommand, not a leading `-c key=value`.
            let mut sub = args.iter();
            let mut name = "";
            while let Some(a) = sub.next() {
                if *a == "-c" {
                    sub.next();
                } else {
                    name = a;
                    break;
                }
            }
            return Err(format!(
                "git {name} failed: {}",
                crate::util::clean(String::from_utf8_lossy(&out.stderr).trim(), 300)
            ));
        }
        Ok(out.stdout)
    }

    /// Resolve `rev` to a full commit id.
    pub fn commit(&self, rev: &str) -> Result<String, String> {
        if rev.starts_with('-') {
            return Err(format!("bad revision {rev:?}"));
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
            .map_err(|_| format!("{rev:?} is not a commit in this repository"))?;
        let id = String::from_utf8_lossy(&out).trim().to_string();
        if !crate::util::is_commit(&id) {
            return Err(format!("unexpected commit id {id:?}"));
        }
        Ok(id)
    }

    pub fn is_ancestor(&self, a: &str, b: &str) -> Result<bool, String> {
        let st = self
            .command(&["merge-base", "--is-ancestor", a, b])
            .status()
            .map_err(|e| format!("cannot run git: {e}"))?;
        match st.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err("git merge-base --is-ancestor failed".into()),
        }
    }

    /// The root tree id of a commit (full id): its content, not its history.
    pub fn tree_id(&self, rev: &str) -> Result<String, String> {
        let c = self.commit(rev)?;
        let spec = format!("{c}^{{tree}}");
        let out = self.run(&["rev-parse", "--verify", "--end-of-options", &spec])?;
        let id = String::from_utf8_lossy(&out).trim().to_string();
        if !crate::util::is_commit(&id) {
            return Err(format!("unexpected tree id {id:?}"));
        }
        Ok(id)
    }

    /// The merge base of two commits (full id).
    pub fn merge_base(&self, a: &str, b: &str) -> Result<String, String> {
        let (a, b) = (self.commit(a)?, self.commit(b)?);
        let out = self.run(&["merge-base", &a, &b])?;
        let id = String::from_utf8_lossy(&out).trim().to_string();
        if !crate::util::is_commit(&id) {
            return Err(format!("unexpected merge base {id:?}"));
        }
        Ok(id)
    }

    /// Every changed path between two commits (`diff --raw`, no renames).
    pub fn raw_diff(&self, base: &str, head: &str) -> Result<Vec<RawChange>, String> {
        let out = self.run(&[
            "diff",
            "--no-ext-diff",
            "--no-renames",
            "--no-abbrev",
            "--raw",
            "-z",
            base,
            head,
            "--",
        ])?;
        parse_raw(&out)
    }

    /// Content of the blob `oid` (size-capped).
    pub fn blob(&self, oid: &str) -> Result<Vec<u8>, String> {
        self.blob_capped(oid, MAX_BLOB)
    }

    /// Content of the blob `oid`, refused (before reading) if larger than `cap`.
    pub fn blob_capped(&self, oid: &str, cap: u64) -> Result<Vec<u8>, String> {
        let ty = self.run(&["cat-file", "-t", oid])?;
        if String::from_utf8_lossy(&ty).trim() != "blob" {
            return Err(format!("{oid} is not a blob"));
        }
        let size = self.run(&["cat-file", "-s", oid])?;
        let size: u64 = String::from_utf8_lossy(&size)
            .trim()
            .parse()
            .map_err(|_| "bad blob size".to_string())?;
        if size > cap.min(MAX_BLOB) {
            return Err(format!(
                "{oid}: blob larger than {} bytes",
                cap.min(MAX_BLOB)
            ));
        }
        self.run(&["cat-file", "blob", oid])
    }

    /// Content of `path` at commit `rev`, or `None` if it does not exist there.
    pub fn file_at(&self, rev: &str, path: &str) -> Result<Option<Vec<u8>>, String> {
        let spec = format!("{rev}:{path}");
        let Ok(out) = self.run(&[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ]) else {
            return Ok(None);
        };
        let oid = String::from_utf8_lossy(&out).trim().to_string();
        self.blob(&oid).map(Some)
    }

    /// Create a fresh, empty bare repository at `dir` (which must not exist)
    /// with no templates, and operate on it.
    pub fn init_bare(dir: &std::path::Path) -> Result<Git, String> {
        if dir.exists() {
            return Err(format!("{} already exists", dir.display()));
        }
        let d = dir
            .to_str()
            .ok_or("temporary directory path is not UTF-8")?
            .to_string();
        if !dir.is_absolute() {
            return Err(format!("{d}: not an absolute path"));
        }
        let none = Git { prefix: vec![] };
        none.run(&[
            "-c",
            "init.defaultBranch=main",
            "init",
            "--bare",
            "--quiet",
            "--template=",
            &d,
        ])?;
        Ok(Git::git_dir(&d))
    }

    /// Fetch `refspecs` from `remote` (https or a local path only; no other
    /// transport, no credential helper, no tags, no submodules).
    pub fn fetch(&self, remote: &str, refspecs: &[String]) -> Result<(), String> {
        if remote.is_empty() || remote.starts_with('-') || remote.contains("::") {
            return Err(format!("refusing remote {:?}", crate::util::escape(remote)));
        }
        let mut args: Vec<&str> = vec![
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "protocol.file.allow=always",
            "-c",
            "credential.helper=",
            "-c",
            "fetch.recurseSubmodules=false",
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--end-of-options",
            remote,
        ];
        args.extend(refspecs.iter().map(String::as_str));
        self.run(&args).map(|_| ())
    }

    /// `(object id, ref name)` for every ref under `prefix` (e.g. `refs/flynn/`).
    pub fn refs(&self, prefix: &str) -> Result<Vec<(String, String)>, String> {
        let out = self.run(&["for-each-ref", "--format=%(objectname) %(refname)", prefix])?;
        let text = String::from_utf8(out).map_err(|_| "ref names are not UTF-8".to_string())?;
        let mut v = Vec::new();
        for l in text.lines() {
            let (oid, name) = l.split_once(' ').ok_or("bad for-each-ref line")?;
            if !crate::util::is_commit(oid) {
                return Err(format!(
                    "unexpected object id {:?}",
                    crate::util::escape(oid)
                ));
            }
            v.push((oid.to_string(), name.to_string()));
        }
        Ok(v)
    }

    /// Tracked paths (index), for `flynn miracle` over a work tree.
    pub fn ls_files(&self) -> Result<Vec<String>, String> {
        let out = self.run(&["ls-files", "-z", "--cached"])?;
        split_paths(&out)
    }

    /// Index entries: (mode, blob id, path).
    pub fn index_entries(&self) -> Result<Vec<Entry>, String> {
        let out = self.run(&["ls-files", "-z", "--stage"])?;
        parse_entries(&out, false)
    }

    /// Every file of commit `rev`'s tree: (mode, blob id, path).
    pub fn tree_entries(&self, rev: &str) -> Result<Vec<Entry>, String> {
        let c = self.commit(rev)?;
        let out = self.run(&["ls-tree", "-r", "-z", "--full-tree", &c])?;
        parse_entries(&out, true)
    }

    /// Paths whose work-tree content differs from the index.
    pub fn unstaged(&self) -> Result<Vec<String>, String> {
        let out = self.run(&["diff", "--no-ext-diff", "--name-only", "-z"])?;
        split_paths(&out)
    }

    /// The newest commit reachable from `rev` that touched `path`, if any.
    pub fn last_touch(&self, rev: &str, path: &str) -> Result<Option<String>, String> {
        let c = self.commit(rev)?;
        let out = self.run(&["log", "-1", "--format=%H", &c, "--", path])?;
        let id = String::from_utf8_lossy(&out).trim().to_string();
        Ok(if id.is_empty() { None } else { Some(id) })
    }
}

/// One file entry from the index or a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub mode: String,
    pub oid: String,
    pub path: String,
}

/// `ls-tree -r -z` (`mode type oid\tpath`) or `ls-files -s -z`
/// (`mode oid stage\tpath`) output.
fn parse_entries(raw: &[u8], tree: bool) -> Result<Vec<Entry>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "git output is not UTF-8".to_string())?;
    let mut v = Vec::new();
    for rec in text.split('\0').filter(|r| !r.is_empty()) {
        let (meta, path) = rec.split_once('\t').ok_or("bad git entry")?;
        let f: Vec<&str> = meta.split(' ').collect();
        let (mode, oid) = match (tree, f.as_slice()) {
            (true, [m, "blob", o]) => (*m, *o),
            (false, [m, o, "0"]) => (*m, *o),
            _ => {
                return Err(format!(
                    "unsupported git entry for {path:?} (submodule or conflict)"
                ));
            }
        };
        if path.contains('\n') || path.contains('\r') {
            return Err("path contains a newline".into());
        }
        v.push(Entry {
            mode: mode.into(),
            oid: oid.into(),
            path: path.into(),
        });
    }
    Ok(v)
}

fn split_paths(raw: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "path is not UTF-8".to_string())?;
    let mut v = Vec::new();
    for p in text.split('\0').filter(|p| !p.is_empty()) {
        if p.contains('\n') || p.contains('\r') {
            return Err("path contains a newline".into());
        }
        v.push(p.to_string());
    }
    Ok(v)
}

/// Parse `git diff --raw -z --no-abbrev` output:
/// `:<old mode> <new mode> <old oid> <new oid> <status>\0<path>\0` repeated.
pub fn parse_raw(raw: &[u8]) -> Result<Vec<RawChange>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "diff output is not UTF-8".to_string())?;
    let mut it = text.split('\0');
    let mut out = Vec::new();
    while let Some(meta) = it.next() {
        if meta.is_empty() {
            continue;
        }
        let meta = meta
            .strip_prefix(':')
            .ok_or("bad --raw line (no leading colon)")?;
        let f: Vec<&str> = meta.split(' ').collect();
        if f.len() != 5 || f[4].len() != 1 {
            return Err("bad --raw line".into());
        }
        let status = f[4].chars().next().unwrap_or('?');
        if !matches!(status, 'A' | 'M' | 'D' | 'T') {
            return Err(format!("unexpected diff status {status:?}"));
        }
        for m in &f[..2] {
            if m.len() != 6 || !m.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return Err("bad mode in --raw line".into());
            }
        }
        let path = it.next().ok_or("--raw line without path")?;
        if path.is_empty() || path.contains('\n') || path.contains('\r') {
            return Err("bad path in --raw output".into());
        }
        out.push(RawChange {
            old_mode: f[0].into(),
            new_mode: f[1].into(),
            old_oid: f[2].into(),
            new_oid: f[3].into(),
            status,
            path: path.into(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_raw_entries() {
        let z = "0".repeat(40);
        let a = "a".repeat(40);
        let raw =
            format!(":000000 100644 {z} {a} A\0new file.txt\0:100644 000000 {a} {z} D\0old\0");
        let v = parse_raw(raw.as_bytes()).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].status, 'A');
        assert_eq!(v[0].path, "new file.txt");
        assert_eq!(v[1].new_mode, NULL_MODE);
        assert!(parse_raw(b"junk\0x\0").is_err());
        assert!(parse_raw(format!(":100644 100644 {a} {a} R100\0x\0").as_bytes()).is_err());
        assert!(parse_raw(b"").unwrap().is_empty());
    }

    /// Judge round 1 (mutants): the tree id is the commit's own root tree,
    /// and an id that is not one fails.
    #[test]
    fn tree_id_is_the_root_tree() {
        let dir = std::env::temp_dir().join(format!("flynn-git-tree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let run = |args: &[&str]| {
            let o = std::process::Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .env("GIT_CEILING_DIRECTORIES", std::env::temp_dir())
                .output()
                .unwrap();
            assert!(o.status.success(), "{args:?}");
            String::from_utf8(o.stdout).unwrap().trim().to_string()
        };
        run(&["init", "-q"]);
        std::fs::write(dir.join("a.txt"), "a\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "a"]);
        let head = run(&["rev-parse", "HEAD"]);
        let tree = run(&["rev-parse", "HEAD^{tree}"]);
        let g = Git::work_tree(dir.to_str().unwrap());
        assert_eq!(g.tree_id(&head), Ok(tree));
        assert!(g.tree_id("no-such-rev").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_paths_rejects_newlines() {
        assert_eq!(split_paths(b"a\0b c\0").unwrap(), vec!["a", "b c"]);
        assert!(split_paths(b"a\nb\0").is_err());
    }
}
