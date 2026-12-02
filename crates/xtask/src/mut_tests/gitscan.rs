use crate::gitscan::{EMPTY_TREE, export_tree, prepare, resolve_base};
use flynn_testkit::{git, tempdir};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn write(dir: &Path, p: &str, s: &[u8]) {
    let f = dir.join(p);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(f, s).unwrap();
}

fn sparse(dir: &Path, p: &str, len: u64) {
    let f = dir.join(p);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::File::create(f).unwrap().set_len(len).unwrap();
}

fn gd(dir: &Path) -> String {
    dir.join(".git").to_str().unwrap().to_string()
}

fn commit_all(dir: &Path, msg: &str) -> String {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

const MIB: u64 = 1024 * 1024;

#[test]
fn blob_size_limit_is_sixteen_mebibytes_inclusive() {
    let d = tempdir("xt-mut-export-size");
    git(&d, &["init", "-q"]);
    sparse(&d, "small/two", 2 * MIB);
    sparse(&d, "exact/max", 16 * MIB);
    sparse(&d, "over/max1", 16 * MIB + 1);
    let rev = commit_all(&d, "blobs");
    let out = tempdir("xt-mut-export-size-out");
    assert_eq!(export_tree(&gd(&d), &rev, &["small"], &out), Ok(1));
    assert_eq!(
        std::fs::metadata(out.join("small/two")).unwrap().len(),
        2 * MIB
    );
    assert_eq!(export_tree(&gd(&d), &rev, &["exact"], &out), Ok(1));
    assert_eq!(
        std::fs::metadata(out.join("exact/max")).unwrap().len(),
        16 * MIB
    );
    let e = export_tree(&gd(&d), &rev, &["over"], &out).unwrap_err();
    assert!(e.contains("file too large"), "{e}");
    assert!(!out.join("over").exists());
}

/// Commit a root tree built with `git mktree`, which (unlike `git add`) accepts
/// any entry name and type. Each entry is (mode, type, oid, name).
fn commit_raw_tree(dir: &Path, entries: &[(&str, &str, &str, &str)]) -> String {
    let mut input = Vec::new();
    for (mode, ty, oid, name) in entries {
        write!(input, "{mode} {ty} {oid}\t{name}\0").unwrap();
    }
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(dir)
        .args(["mktree", "-z", "--missing"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let tree = String::from_utf8(out.stdout).unwrap().trim().to_string();
    git(dir, &["commit-tree", "-m", "raw", &tree])
}

fn blob(dir: &Path) -> String {
    let p = dir.join("seed.txt");
    std::fs::write(&p, "hello\n").unwrap();
    git(dir, &["hash-object", "-w", "seed.txt"])
}

#[test]
fn unsafe_tree_entries_are_each_refused() {
    let d = tempdir("xt-mut-export-unsafe");
    git(&d, &["init", "-q"]);
    let b = blob(&d);
    let missing_commit = "1111111111111111111111111111111111111111";
    // Entry kinds that are not plain files.
    let symlink = commit_raw_tree(&d, &[("120000", "blob", &b, "link")]);
    let submodule = commit_raw_tree(&d, &[("160000", "commit", missing_commit, "sub")]);
    for (what, rev) in [("symlink", symlink), ("submodule", submodule)] {
        let e = export_tree(&gd(&d), &rev, &[], &tempdir("xt-mut-out")).unwrap_err();
        assert!(e.contains("not a regular file"), "{what}: {e}");
    }
    // Names that could escape the output directory or hide a git directory.
    for name in [".", "..", ".git", ".GIT", ".Git", "a\\b", "a\nb", "a\rb"] {
        let rev = commit_raw_tree(&d, &[("100644", "blob", &b, name)]);
        let out = tempdir("xt-mut-out");
        let e = export_tree(&gd(&d), &rev, &[], &out).unwrap_err();
        assert!(e.contains("unsafe path"), "{name:?}: {e}");
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0, "{name:?}");
    }
    // Ordinary dotted names are fine.
    let rev = commit_raw_tree(
        &d,
        &[
            ("100644", "blob", &b, ".gitignore"),
            ("100644", "blob", &b, ".github"),
            ("100644", "blob", &b, "a.b-c_d"),
        ],
    );
    let out = tempdir("xt-mut-out");
    assert_eq!(export_tree(&gd(&d), &rev, &[], &out), Ok(3));
    assert!(out.join(".gitignore").is_file() && out.join("a.b-c_d").is_file());
}

fn two_commit_repo() -> (PathBuf, String, String) {
    let d = tempdir("xt-mut-prepare");
    git(&d, &["init", "-q", "-b", "main"]);
    write(&d, "a.txt", b"one\n");
    let base = commit_all(&d, "one");
    git(&d, &["checkout", "-q", "-b", "feature"]);
    write(&d, "b/c.txt", b"two\n");
    write(&d, "a.txt", b"one changed\n");
    let head = commit_all(&d, "two");
    // main moves on, so the merge base is `base`, not main's tip.
    git(&d, &["checkout", "-q", "main"]);
    write(&d, "other.txt", b"x\n");
    commit_all(&d, "main moves");
    (d, base, head)
}

#[test]
fn resolve_base_is_the_merge_base_or_the_empty_tree() {
    let (d, base, head) = two_commit_repo();
    assert_eq!(resolve_base(&gd(&d), "main", &head), Ok(base));
    // A target branch that does not exist yet: the empty tree.
    assert_eq!(
        resolve_base(&gd(&d), "refs/heads/nope", &head),
        Ok(EMPTY_TREE.to_string())
    );
}

#[test]
fn prepare_writes_the_scan_inputs() {
    let (d, base, head) = two_commit_repo();
    let out = tempdir("xt-mut-prepare-out");
    let o = out.to_str().unwrap();
    assert_eq!(prepare(&gd(&d), "main", &head, o), Ok(base.clone()));
    let rd = |n: &str| std::fs::read_to_string(out.join(n)).unwrap();
    assert_eq!(rd("base.txt"), format!("{base}\n"));
    assert_eq!(rd("diff-range.txt"), format!("{base}..{head}"));
    assert_eq!(rd("commit-range.txt"), format!("{base}..{head}"));
    assert_eq!(rd("changed.txt"), "a.txt\nb/c.txt\n");
    // No base branch: the empty tree is the base and the commit range is the head alone.
    let out2 = tempdir("xt-mut-prepare-out2");
    let o2 = out2.to_str().unwrap();
    assert_eq!(
        prepare(&gd(&d), "refs/heads/nope", &head, o2),
        Ok(EMPTY_TREE.to_string())
    );
    let rd2 = |n: &str| std::fs::read_to_string(out2.join(n)).unwrap();
    assert_eq!(rd2("base.txt"), format!("{EMPTY_TREE}\n"));
    assert_eq!(rd2("commit-range.txt"), head);
    assert_eq!(rd2("diff-range.txt"), format!("{EMPTY_TREE}..{head}"));
    assert_eq!(rd2("changed.txt"), "a.txt\nb/c.txt\n");
}
