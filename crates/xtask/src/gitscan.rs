//! `xtask prepare-scan`: resolve the scan base and the exact ranges that
//! privacy-gate scans, plus the changed-path list for the protected-path
//! check, with one fixed set of git arguments. The untrusted evidence run and
//! the judge both use this, so they scan identical ranges.
//!
//! The judge runs it on main's checkout after fetching the PR's objects: PR
//! content is only ever read as git data, never checked out or executed.

use std::process::Command;

/// The empty tree object: the base when the target branch does not exist yet.
pub const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Options that neutralise config-driven behaviour (hooks, external diff
/// drivers, textconv, fsmonitor) and pin output formatting.
pub fn base_args(git_dir: &str) -> Vec<String> {
    let mut v: Vec<String> = vec!["--git-dir".into(), git_dir.into()];
    for c in [
        "core.hooksPath=/dev/null",
        "core.fsmonitor=false",
        "core.quotePath=true",
        "diff.external=",
        "diff.noprefix=false",
        "diff.mnemonicPrefix=false",
        "diff.renames=false",
        "log.showSignature=false",
    ] {
        v.push("-c".into());
        v.push(c.into());
    }
    v
}

pub fn names_args(base: &str, head: &str) -> Vec<String> {
    [
        "diff",
        "--no-ext-diff",
        "--no-renames",
        "--name-only",
        "-z",
        base,
        head,
        "--",
    ]
    .map(String::from)
    .to_vec()
}

/// privacy-gate ranges: (`scan --diff`, `meta --commits`). With no base
/// branch the commit range is the head alone (every reachable commit).
pub fn ranges(base: &str, head: &str) -> (String, String) {
    let diff = format!("{base}..{head}");
    let commits = if base == EMPTY_TREE {
        head.to_string()
    } else {
        diff.clone()
    };
    (diff, commits)
}

/// NUL-separated `--name-only -z` output -> one path per line. Paths with a
/// newline (or invalid UTF-8) are rejected: they would make the list ambiguous.
pub fn names_to_lines(raw: &[u8]) -> Result<String, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "changed path is not UTF-8".to_string())?;
    let mut out = String::new();
    for p in text.split('\0').filter(|p| !p.is_empty()) {
        if p.contains('\n') || p.contains('\r') {
            return Err("changed path contains a newline".into());
        }
        out.push_str(p);
        out.push('\n');
    }
    Ok(out)
}

pub(crate) fn git(what: &str, args: &[String]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git {what} failed (exit {:?}): {}",
            out.status.code(),
            crate::util::truncate(err.trim(), 300)
        ));
    }
    Ok(out.stdout)
}

/// Resolve the scan base: merge-base(base_ref, head), or the empty tree when
/// `base_ref` does not exist. Returns the base as a hex id.
pub fn resolve_base(git_dir: &str, base_ref: &str, head: &str) -> Result<String, String> {
    let mut probe = base_args(git_dir);
    probe.extend([
        "rev-parse".into(),
        "--verify".into(),
        "--quiet".into(),
        format!("{base_ref}^{{commit}}"),
    ]);
    if git("rev-parse", &probe).is_err() {
        return Ok(EMPTY_TREE.to_string());
    }
    let mut mb = base_args(git_dir);
    mb.extend(["merge-base".into(), base_ref.into(), head.into()]);
    let out = git("merge-base", &mb)
        .map_err(|e| format!("{base_ref} and the head share no history ({e})"))?;
    let base = String::from_utf8_lossy(&out).trim().to_string();
    crate::util::Sha::parse(&base).map(|s| s.to_string())
}

/// Write changed.txt, base.txt, diff-range.txt and commit-range.txt into `out_dir`.
pub fn prepare(git_dir: &str, base_ref: &str, head: &str, out_dir: &str) -> Result<String, String> {
    let base = resolve_base(git_dir, base_ref, head)?;
    let w = |name: &str, data: &[u8]| {
        std::fs::write(format!("{out_dir}/{name}"), data)
            .map_err(|e| format!("{out_dir}/{name}: {e}"))
    };
    let mut names = base_args(git_dir);
    names.extend(names_args(&base, head));
    let (diff_range, commit_range) = ranges(&base, head);
    w(
        "changed.txt",
        names_to_lines(&git("diff --name-only", &names)?)?.as_bytes(),
    )?;
    w("base.txt", format!("{base}\n").as_bytes())?;
    w("diff-range.txt", diff_range.as_bytes())?;
    w("commit-range.txt", commit_range.as_bytes())?;
    Ok(base)
}

/// R7: tracked files that the repo's own ignore rules say should not be
/// tracked (`git ls-files -ci --exclude-standard -z` output -> paths).
pub fn parse_ignored_tracked(raw: &[u8]) -> Vec<String> {
    raw.split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect()
}

/// R7 guard over a work tree: every tracked file that is also gitignored.
/// Global/system git config (core.excludesFile) is ignored on purpose, so
/// only the repository's own `.gitignore` files and `.git/info/exclude` count.
pub fn ignored_tracked(work_tree: &str) -> Result<Vec<String>, String> {
    let args: Vec<String> = [
        "-C",
        work_tree,
        "-c",
        "core.hooksPath=/dev/null",
        "ls-files",
        "-z",
        "--cached",
        "--ignored",
        "--exclude-standard",
    ]
    .map(String::from)
    .to_vec();
    Ok(parse_ignored_tracked(&git("ls-files", &args)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ignored_tracked_splits_nul() {
        assert!(parse_ignored_tracked(b"").is_empty());
        assert_eq!(
            parse_ignored_tracked(b"target/x\0a b.log\0"),
            vec!["target/x", "a b.log"]
        );
    }

    #[test]
    fn ignored_tracked_finds_force_added_files() {
        let d = std::env::temp_dir().join(format!("xtask-r7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("target")).unwrap();
        let dir = d.to_str().unwrap();
        let g = |args: &[&str]| {
            let mut a: Vec<String> = vec!["-C".into(), dir.into()];
            a.extend(args.iter().map(|s| s.to_string()));
            git("test", &a).unwrap();
        };
        g(&["init", "-q"]);
        std::fs::write(d.join(".gitignore"), "target/\n").unwrap();
        std::fs::write(d.join("keep.rs"), "x\n").unwrap();
        std::fs::write(d.join("target/out.bin"), "y\n").unwrap();
        g(&["add", ".gitignore", "keep.rs"]);
        assert!(ignored_tracked(dir).unwrap().is_empty());
        g(&["add", "-f", "target/out.bin"]);
        assert_eq!(ignored_tracked(dir).unwrap(), vec!["target/out.bin"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn base_args_disable_hooks_and_drivers() {
        let a = base_args("/x.git");
        assert_eq!(&a[..2], &["--git-dir".to_string(), "/x.git".to_string()]);
        assert!(a.contains(&"core.hooksPath=/dev/null".to_string()));
        assert!(a.contains(&"diff.external=".to_string()));
    }

    #[test]
    fn names_args_end_with_double_dash() {
        let n = names_args("b", "h");
        assert!(n.contains(&"--no-renames".to_string()) && n.contains(&"-z".to_string()));
        assert_eq!(n.last().map(String::as_str), Some("--"));
    }

    #[test]
    fn ranges_handle_empty_base() {
        assert_eq!(ranges("b", "h"), ("b..h".to_string(), "b..h".to_string()));
        assert_eq!(
            ranges(EMPTY_TREE, "h"),
            (format!("{EMPTY_TREE}..h"), "h".to_string())
        );
    }

    #[test]
    fn names_to_lines_converts_and_rejects_newlines() {
        assert_eq!(
            names_to_lines(b"a.rs\0dir/b c.rs\0").unwrap(),
            "a.rs\ndir/b c.rs\n"
        );
        assert_eq!(names_to_lines(b"").unwrap(), "");
        assert!(names_to_lines(b"evil\nname\0").is_err());
        assert!(names_to_lines(&[0xff, 0]).is_err());
    }
}
