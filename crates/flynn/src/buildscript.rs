//! D-061: a FLYNN KEY guard card is needed for any new or changed Cargo build
//! script, anywhere in the workspace.
//!
//! `locks/protected-paths.txt` already guards the conventional `build.rs`
//! file names. That is not enough: a manifest can point `build = "x.rs"` at
//! any file, switch the script off or on (`build = false`), or name several
//! scripts. This module reads every `Cargo.toml` at both ends of a PR and adds
//! to the protected set, independent of the list file:
//!
//! - every `Cargo.toml` whose `[package] build` (or `[workspace.package]
//!   build`) key differs between base and head (added, removed, changed),
//!   including a manifest that is added or deleted while holding such a key;
//! - every changed path that is a build script at base or at head: the file a
//!   manifest's `build` key names, or the implicit `build.rs` next to a
//!   manifest, in any case spelling.
//!
//! A rename is a delete plus an add (the judge diffs with `--no-renames`), so
//! both sides are caught. A manifest that cannot be parsed counts as changed
//! whenever its bytes changed (fail closed).

use crate::git::Git;
use std::collections::{BTreeMap, BTreeSet};

/// Is this a Cargo manifest path (any directory, any letter case)?
pub fn is_manifest(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|n| n.eq_ignore_ascii_case("cargo.toml"))
}

/// The directory part of a manifest path (`""` for the root manifest).
fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

/// `dir/rel` with `.` and `..` resolved lexically; `None` if it leaves the repo.
fn resolve(dir: &str, rel: &str) -> Option<String> {
    let rel = rel.replace('\\', "/");
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// What one manifest says about its build script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Canonical text of the `build` keys: equal text means an unchanged key.
    pub key: String,
    /// Repo-relative build script paths this manifest implies.
    pub scripts: Vec<String>,
}

fn key_text(v: Option<&toml::Value>) -> String {
    v.map_or_else(|| "absent".to_string(), |v| v.to_string())
}

/// Read the build keys of the manifest at `path` with content `text`.
pub fn info(path: &str, text: &[u8]) -> Info {
    let dir = dir_of(path);
    let unparseable = || Info {
        key: format!("unparseable:{}", String::from_utf8_lossy(text)),
        scripts: vec![],
    };
    let Ok(s) = std::str::from_utf8(text) else {
        return unparseable();
    };
    let Ok(doc) = s.parse::<toml::Table>() else {
        return unparseable();
    };
    let pkg_build = doc.get("package").and_then(|p| p.get("build"));
    let ws_build = doc
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("build"));
    let key = format!(
        "package={};workspace.package={}",
        key_text(pkg_build),
        key_text(ws_build)
    );
    let mut scripts: Vec<String> = vec![];
    let implicit = resolve(dir, "build.rs");
    match pkg_build {
        // Cargo's default: a `build.rs` beside the manifest.
        None | Some(toml::Value::Boolean(true)) => scripts.extend(implicit),
        Some(toml::Value::Boolean(false)) => {}
        Some(toml::Value::String(p)) => scripts.extend(resolve(dir, p)),
        Some(toml::Value::Array(a)) => {
            for v in a {
                if let Some(p) = v.as_str() {
                    scripts.extend(resolve(dir, p));
                }
            }
        }
        // Any other shape: be conservative and watch the implicit name too.
        Some(_) => scripts.extend(implicit),
    }
    if let Some(toml::Value::String(p)) = ws_build {
        scripts.extend(resolve(dir, p));
    }
    Info { key, scripts }
}

/// The extra protected paths for `base..head`: a subset of `changed`.
/// `changed` is the PR's changed path list (renames split into delete + add).
pub fn hits(
    git: &Git,
    base: &str,
    head: &str,
    changed: &[&str],
) -> Result<BTreeSet<String>, String> {
    if changed.is_empty() {
        return Ok(BTreeSet::new());
    }
    let manifests = |rev: &str| -> Result<BTreeMap<String, String>, String> {
        Ok(git
            .tree_entries(rev)?
            .into_iter()
            .filter(|e| is_manifest(&e.path))
            .map(|e| (e.path, e.oid))
            .collect())
    };
    let (mb, mh) = (manifests(base)?, manifests(head)?);
    let paths: BTreeSet<&String> = mb.keys().chain(mh.keys()).collect();
    let mut out = BTreeSet::new();
    let mut scripts: BTreeSet<String> = BTreeSet::new();
    for p in paths {
        let read = |m: &BTreeMap<String, String>| -> Result<Option<Info>, String> {
            m.get(p)
                .map(|oid| git.blob(oid).map(|t| info(p, &t)))
                .transpose()
        };
        let (ib, ih) = (read(&mb)?, read(&mh)?);
        let key = |i: &Option<Info>| i.as_ref().map(|i| i.key.clone());
        let absent = |i: Option<String>| i.unwrap_or_else(|| info(p, b"").key);
        if mb.get(p) != mh.get(p) && absent(key(&ib)) != absent(key(&ih)) {
            out.insert(p.clone());
        }
        for i in [ib, ih].into_iter().flatten() {
            scripts.extend(i.scripts.iter().map(|s| s.to_ascii_lowercase()));
        }
    }
    for c in changed {
        if scripts.contains(&c.to_ascii_lowercase()) {
            out.insert((*c).to_string());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn run(dir: &Path, args: &[&str]) -> String {
        let o = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "git {args:?}: {o:?}");
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    }

    fn put(dir: &Path, p: &str, s: &str) {
        let f = dir.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, s).unwrap();
    }

    const CRATE_A: &str = "[package]\nname = \"a\"\nedition = \"2024\"\n";

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Base: crate `a` (no build script) and crate `b` (`build = "gen.rs"`).
    /// `edit` changes the work tree; returns the extra protected hits.
    fn case(tag: &str, edit: impl FnOnce(&Path)) -> Vec<String> {
        let dir = std::env::temp_dir().join(format!("bs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _g = Scratch(dir.clone());
        run(&dir, &["init", "-q"]);
        put(&dir, "crates/a/Cargo.toml", CRATE_A);
        put(&dir, "crates/a/src/lib.rs", "// a\n");
        put(
            &dir,
            "crates/b/Cargo.toml",
            "[package]\nname = \"b\"\nbuild = \"gen.rs\"\n",
        );
        put(&dir, "crates/b/gen.rs", "fn main() {}\n");
        put(&dir, "crates/b/src/lib.rs", "// b\n");
        run(&dir, &["add", "-A"]);
        run(&dir, &["commit", "-q", "-m", "base"]);
        let base = run(&dir, &["rev-parse", "HEAD"]);
        edit(&dir);
        run(&dir, &["add", "-A"]);
        run(&dir, &["commit", "-q", "-m", "head", "--allow-empty"]);
        let head = run(&dir, &["rev-parse", "HEAD"]);
        let changed = run(&dir, &["diff", "--no-renames", "--name-only", &base, &head]);
        let changed: Vec<&str> = changed.lines().collect();
        let g = Git::work_tree(dir.to_str().unwrap());
        hits(&g, &base, &head, &changed)
            .unwrap()
            .into_iter()
            .collect()
    }

    #[test]
    fn unrelated_change_is_free() {
        let h = case("free", |d| put(d, "crates/a/src/lib.rs", "// a2\n"));
        assert!(h.is_empty(), "{h:?}");
        // A new crate without any build script is free too.
        let h = case("newfree", |d| {
            put(d, "crates/c/Cargo.toml", "[package]\nname = \"c\"\n");
            put(d, "crates/c/src/lib.rs", "");
        });
        assert!(h.is_empty(), "{h:?}");
    }

    #[test]
    fn new_build_rs_in_new_crate() {
        let h = case("newcrate", |d| {
            put(d, "crates/c/Cargo.toml", "[package]\nname = \"c\"\n");
            put(d, "crates/c/build.rs", "fn main() {}\n");
        });
        assert_eq!(h, ["crates/c/build.rs"]);
    }

    #[test]
    fn changed_build_script_named_by_manifest() {
        // gen.rs is not named build.rs: only the manifest key makes it a script.
        let h = case("changed", |d| put(d, "crates/b/gen.rs", "fn main() { }\n"));
        assert_eq!(h, ["crates/b/gen.rs"]);
        let h = case("changed-implicit", |d| {
            put(d, "crates/a/build.rs", "fn main() {}\n")
        });
        assert_eq!(h, ["crates/a/build.rs"]);
    }

    #[test]
    fn build_key_added_or_pointed_elsewhere() {
        let h = case("key-add", |d| {
            put(
                d,
                "crates/a/Cargo.toml",
                &format!("{CRATE_A}build = \"other.rs\"\n"),
            );
            put(d, "crates/a/other.rs", "fn main() {}\n");
        });
        assert_eq!(h, ["crates/a/Cargo.toml", "crates/a/other.rs"]);
        // Only the manifest changes, pointing at an existing, unchanged file.
        let h = case("key-point", |d| {
            put(
                d,
                "crates/b/Cargo.toml",
                "[package]\nname = \"b\"\nbuild = \"src/lib.rs\"\n",
            );
        });
        assert_eq!(h, ["crates/b/Cargo.toml"]);
        // `../` escapes resolve against the manifest directory.
        let h = case("key-dotdot", |d| {
            put(d, "tools-shared/x.rs", "fn main() {}\n");
            put(
                d,
                "crates/a/Cargo.toml",
                &format!("{CRATE_A}build = \"../../tools-shared/x.rs\"\n"),
            );
        });
        assert_eq!(h, ["crates/a/Cargo.toml", "tools-shared/x.rs"]);
    }

    #[test]
    fn build_false_removed_or_changed() {
        let h = case("false-added", |d| {
            put(
                d,
                "crates/a/Cargo.toml",
                &format!("{CRATE_A}build = false\n"),
            );
        });
        assert_eq!(h, ["crates/a/Cargo.toml"]);
        let h = case("key-removed", |d| {
            put(d, "crates/b/Cargo.toml", "[package]\nname = \"b\"\n");
        });
        assert_eq!(h, ["crates/b/Cargo.toml"]);
        let h = case("false-to-true", |d| {
            put(
                d,
                "crates/b/Cargo.toml",
                "[package]\nname = \"b\"\nbuild = true\n",
            );
        });
        assert_eq!(h, ["crates/b/Cargo.toml"]);
        let h = case("dotted-key", |d| {
            put(
                d,
                "crates/a/Cargo.toml",
                "package.name = \"a\"\npackage.build = \"z.rs\"\n",
            );
        });
        assert_eq!(h, ["crates/a/Cargo.toml"]);
    }

    #[test]
    fn manifest_edit_without_build_key_change_is_free() {
        let h = case("manifest-other", |d| {
            put(
                d,
                "crates/b/Cargo.toml",
                "[package]\nname = \"b\"\nversion = \"0.2.0\"\nbuild = \"gen.rs\"\n",
            );
        });
        assert!(h.is_empty(), "{h:?}");
    }

    #[test]
    fn renamed_build_script() {
        // Rename gen.rs -> tools.rs and repoint the key: old, new and manifest.
        let h = case("rename", |d| {
            run(d, &["mv", "crates/b/gen.rs", "crates/b/tools.rs"]);
            put(
                d,
                "crates/b/Cargo.toml",
                "[package]\nname = \"b\"\nbuild = \"tools.rs\"\n",
            );
        });
        assert_eq!(
            h,
            [
                "crates/b/Cargo.toml",
                "crates/b/gen.rs",
                "crates/b/tools.rs"
            ]
        );
        // A new implicit build.rs next to a manifest without a build key.
        let h = case("added-implicit", |d| {
            put(d, "crates/a/build.rs", "fn main() {}\n");
        });
        assert_eq!(h, ["crates/a/build.rs"]);
    }

    #[test]
    fn case_variants_and_deleted_manifest() {
        let h = case("case", |d| {
            put(d, "crates/a/Build.rs", "fn main() {}\n");
        });
        assert_eq!(h, ["crates/a/Build.rs"]);
        let h = case("del", |d| {
            std::fs::remove_file(d.join("crates/b/Cargo.toml")).unwrap();
        });
        assert_eq!(h, ["crates/b/Cargo.toml"]);
    }

    #[test]
    fn unparseable_manifest_fails_closed_when_changed() {
        let h = case("bad", |d| {
            put(d, "crates/a/Cargo.toml", "[package\nname = ")
        });
        assert_eq!(h, ["crates/a/Cargo.toml"]);
    }

    #[test]
    fn workspace_package_build_key() {
        let h = case("ws", |d| {
            put(d, "Cargo.toml", "[workspace.package]\nbuild = \"w.rs\"\n");
        });
        assert_eq!(h, ["Cargo.toml"]);
    }

    #[test]
    fn info_parsing() {
        let i = info(
            "crates/a/Cargo.toml",
            b"[package]\nbuild = [\"x.rs\", \"y/z.rs\"]\n",
        );
        assert_eq!(i.scripts, ["crates/a/x.rs", "crates/a/y/z.rs"]);
        let i = info("Cargo.toml", b"[package]\nname = \"r\"\n");
        assert_eq!(i.scripts, ["build.rs"]);
        let i = info("Cargo.toml", b"[package]\nbuild = false\n");
        assert!(i.scripts.is_empty());
        assert_eq!(resolve("a", "../../x"), None);
        assert_eq!(resolve("a/b", "./c\\d.rs").as_deref(), Some("a/b/c/d.rs"));
        assert!(is_manifest("a/CARGO.toml") && !is_manifest("a/Cargo.toml.bak"));
    }
}
