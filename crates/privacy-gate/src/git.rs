//! Thin wrapper over the `git` binary (no network subcommands are ever invoked).

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

pub struct Commit {
    pub sha: String,
    pub author_name: String,
    pub author_email: String,
    pub committer_name: String,
    pub committer_email: String,
    pub message: String,
}

fn run(repo: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("--literal-pathspecs")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.quotepath=off"])
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        let msg = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "git {} failed: {}",
            args.first().unwrap_or(&""),
            msg.lines().next().unwrap_or("")
        ))
    }
}

fn check_rev(r: &str) -> Result<(), String> {
    if r.is_empty() || r.starts_with('-') || r.contains('\0') || r.contains('\n') {
        return Err("invalid revision or range".into());
    }
    Ok(())
}

/// Head side of `base..head` / `base...head`; a bare revision is its own head.
pub fn range_head(range: &str) -> &str {
    let head = range.rsplit_once("..").map_or(range, |(_, h)| h);
    if head.is_empty() { "HEAD" } else { head }
}

pub fn list_tree(repo: &Path) -> Result<Vec<String>, String> {
    let out = run(
        repo,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    )?;
    let set: BTreeSet<String> = out
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    Ok(set.into_iter().collect())
}

/// Added/modified/copied/renamed paths in the range (renames reported as additions).
pub fn diff_files(repo: &Path, range: &str) -> Result<Vec<String>, String> {
    check_rev(range)?;
    let out = run(
        repo,
        &[
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--diff-filter=ACMR",
            range,
        ],
    )?;
    Ok(out
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect())
}

pub fn read_blob(repo: &Path, rev: &str, path: &str) -> Result<Vec<u8>, String> {
    check_rev(rev)?;
    run(repo, &["cat-file", "blob", &format!("{rev}:{path}")])
}

/// New-side line numbers added by the range for one file.
pub fn added_lines(repo: &Path, range: &str, path: &str) -> Result<BTreeSet<usize>, String> {
    check_rev(range)?;
    let out = run(
        repo,
        &[
            "diff",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-renames",
            range,
            "--",
            path,
        ],
    )?;
    Ok(parse_hunks(&String::from_utf8_lossy(&out)))
}

pub fn parse_hunks(diff: &str) -> BTreeSet<usize> {
    let mut set = BTreeSet::new();
    for l in diff.lines().filter(|l| l.starts_with("@@ ")) {
        let Some(plus) = l.split_whitespace().find(|t| t.starts_with('+')) else {
            continue;
        };
        let spec = &plus[1..];
        let (start, count) = spec.split_once(',').unwrap_or((spec, "1"));
        if let (Ok(s), Ok(c)) = (start.parse::<usize>(), count.parse::<usize>()) {
            set.extend(s..s + c);
        }
    }
    set
}

pub fn log_commits(repo: &Path, range: &str) -> Result<Vec<Commit>, String> {
    check_rev(range)?;
    let fmt = "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e";
    let out = run(repo, &["log", "--no-color", fmt, range])?;
    let text = String::from_utf8_lossy(&out);
    let mut v = Vec::new();
    for rec in text
        .split('\x1e')
        .map(|r| r.trim_start_matches('\n'))
        .filter(|r| !r.trim().is_empty())
    {
        let f: Vec<&str> = rec.splitn(6, '\x1f').collect();
        if f.len() != 6 {
            return Err("unexpected git log output".into());
        }
        v.push(Commit {
            sha: f[0].to_string(),
            author_name: f[1].to_string(),
            author_email: f[2].to_string(),
            committer_name: f[3].to_string(),
            committer_email: f[4].to_string(),
            message: f[5].to_string(),
        });
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hunks_and_ranges() {
        let d = "@@ -1,2 +3,2 @@ x\n@@ -9 +20 @@\n@@ -5,3 +7,0 @@\n";
        assert_eq!(
            parse_hunks(d).into_iter().collect::<Vec<_>>(),
            vec![3, 4, 20]
        );
        assert_eq!(range_head("a..b"), "b");
        assert_eq!(range_head("a...b"), "b");
        assert_eq!(range_head("abc"), "abc");
        assert_eq!(range_head("a.."), "HEAD");
        assert!(check_rev("--output=x").is_err());
    }

    // ---- mutation-hardening tests ----

    #[test]
    fn check_rev_rejects_each_hazard_alone() {
        for bad in ["", "-x", "--output=x", "a\0b", "a\nb"] {
            assert!(check_rev(bad).is_err(), "{bad:?}");
        }
        for ok in ["HEAD", "main..HEAD", "a...b", "abc~1", "x-y"] {
            assert!(check_rev(ok).is_ok(), "{ok:?}");
        }
    }
}
