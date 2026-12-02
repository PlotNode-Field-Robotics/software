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
        // A gitlink is a change too, whatever `.gitmodules` (ignore=all) says.
        "--ignore-submodules=none",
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

/// Size in bytes of a blob, from `git cat-file -s` (nothing is read).
pub fn blob_size(git_dir: &str, oid: &str) -> Result<u64, String> {
    let mut c = base_args(git_dir);
    c.extend(["cat-file", "-s", oid].map(String::from));
    String::from_utf8_lossy(&git("cat-file -s", &c)?)
        .trim()
        .parse()
        .map_err(|_| "bad cat-file -s output".to_string())
}

/// Largest blob `export_tree` writes (workflow and lock files are small).
const MAX_EXPORT_BLOB: usize = 16 * 1024 * 1024;

/// Write the files under `prefixes` at commit `rev` into `out` as plain
/// regular files, straight from the object store: no checkout, so no
/// .gitattributes, filters, hooks or symlinks apply. A symlink or submodule
/// under a prefix is refused (fail closed), as is any path that is not a
/// plain relative path. Returns the number of files written.
pub fn export_tree(
    git_dir: &str,
    rev: &str,
    prefixes: &[&str],
    out: &std::path::Path,
) -> Result<usize, String> {
    let mut a = base_args(git_dir);
    a.extend(
        [
            "--literal-pathspecs",
            "ls-tree",
            "-r",
            "-z",
            "--full-tree",
            rev,
            "--",
        ]
        .map(String::from),
    );
    a.extend(prefixes.iter().map(|p| p.to_string()));
    let raw = git("ls-tree", &a)?;
    let mut n = 0;
    for entry in raw.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let entry = std::str::from_utf8(entry).map_err(|_| "tree path is not UTF-8".to_string())?;
        let (meta, path) = entry.split_once('\t').ok_or("bad ls-tree line")?;
        let f: Vec<&str> = meta.split(' ').collect();
        if f.len() != 3 {
            return Err("bad ls-tree line".into());
        }
        let shown = crate::util::truncate(path, 200);
        if f[1] != "blob" || f[0] == "120000" {
            return Err(format!(
                "{shown}: not a regular file (mode {}); refused",
                f[0]
            ));
        }
        if path.starts_with('/')
            || path
                .split('/')
                .any(|c| c.is_empty() || c == "." || c == ".." || c.eq_ignore_ascii_case(".git"))
            || path.contains(['\n', '\r', '\\'])
        {
            return Err(format!("{shown}: unsafe path; refused"));
        }
        if blob_size(git_dir, f[2])? > MAX_EXPORT_BLOB as u64 {
            return Err(format!("{shown}: file too large"));
        }
        let mut c = base_args(git_dir);
        c.extend(["cat-file", "blob", f[2]].map(String::from));
        let data = git("cat-file", &c)?;
        let dst = out.join(path);
        if let Some(d) = dst.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        std::fs::write(&dst, data).map_err(|e| format!("{}: {e}", dst.display()))?;
        n += 1;
    }
    Ok(n)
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
    fn export_tree_writes_plain_files_and_refuses_symlinks() {
        let d = std::env::temp_dir().join(format!("xtask-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("repo/.github/workflows")).unwrap();
        let repo = d.join("repo");
        let dir = repo.to_str().unwrap();
        let g = |args: &[&str]| {
            let mut a: Vec<String> = vec!["-C".into(), dir.into()];
            a.extend(args.iter().map(|s| s.to_string()));
            git("test", &a).unwrap()
        };
        g(&["init", "-q"]);
        std::fs::write(repo.join(".github/workflows/a.yml"), "x: 1\n").unwrap();
        std::fs::write(repo.join(".gitattributes"), ".github/** export-ignore\n").unwrap();
        std::fs::write(repo.join("other.txt"), "o\n").unwrap();
        g(&["add", "-A"]);
        g(&[
            "-c",
            "user.name=F",
            "-c",
            "user.email=f@example.com",
            "commit",
            "-qm",
            "one",
        ]);
        let rev = String::from_utf8(g(&["rev-parse", "HEAD"])).unwrap();
        let rev = rev.trim();
        let gd = repo.join(".git");
        let out = d.join("out");
        // export-ignore and other attributes do not apply: the object store is read directly.
        let n = export_tree(gd.to_str().unwrap(), rev, &[".github"], &out).unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            std::fs::read_to_string(out.join(".github/workflows/a.yml")).unwrap(),
            "x: 1\n"
        );
        assert!(!out.join("other.txt").exists());

        std::os::unix::fs::symlink("/etc/hostname", repo.join(".github/workflows/b.yml")).unwrap();
        g(&["add", "-A"]);
        g(&[
            "-c",
            "user.name=F",
            "-c",
            "user.email=f@example.com",
            "commit",
            "-qm",
            "two",
        ]);
        let rev = String::from_utf8(g(&["rev-parse", "HEAD"])).unwrap();
        let err = export_tree(
            gd.to_str().unwrap(),
            rev.trim(),
            &[".github"],
            &d.join("out2"),
        )
        .unwrap_err();
        assert!(err.contains("refused"), "{err}");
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
    fn gitlinks_are_listed_even_with_gitmodules_ignore_all() {
        let d = std::env::temp_dir().join(format!("xtask-gitlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let dir = d.to_str().unwrap();
        let g = |args: &[&str]| {
            let mut a: Vec<String> = vec![
                "-C".into(),
                dir.into(),
                "-c".into(),
                "user.name=F".into(),
                "-c".into(),
                "user.email=f@example.com".into(),
            ];
            a.extend(args.iter().map(|s| s.to_string()));
            String::from_utf8(git("test", &a).unwrap()).unwrap()
        };
        g(&["init", "-q"]);
        std::fs::write(d.join("README"), "x\n").unwrap();
        g(&["add", "-A"]);
        g(&["commit", "-qm", "base"]);
        let base = g(&["rev-parse", "HEAD"]).trim().to_string();
        std::fs::write(
            d.join(".gitmodules"),
            "[submodule \"sub\"]\n\tpath = locks/sub\n\turl = https://example.com/x.git\n\tignore = all\n",
        )
        .unwrap();
        g(&["add", ".gitmodules"]);
        g(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{base},locks/sub"),
        ]);
        g(&["commit", "-qm", "gitlink"]);
        let head = g(&["rev-parse", "HEAD"]).trim().to_string();
        let mut a = base_args(&d.join(".git").to_string_lossy());
        a.extend(names_args(&base, &head));
        let names = String::from_utf8(git("diff", &a).unwrap()).unwrap();
        assert!(names.split('\0').any(|n| n == "locks/sub"), "{names:?}");
        let _ = std::fs::remove_dir_all(&d);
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
