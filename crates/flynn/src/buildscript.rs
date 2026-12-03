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
//!
//! What a build script can reach is protected too (review F4), at base and at
//! head:
//!
//! - the whole package directory of every package that has a build script
//!   (its `mod`s, `include!`s and the files it reads through
//!   `CARGO_MANIFEST_DIR` live there);
//! - every path a string literal in a build script names, resolved against
//!   the script's directory and the package directory, when it exists in the
//!   tree (a file, or a directory and everything under it);
//! - every path or workspace crate in a `[build-dependencies]` table
//!   (target-specific ones too), and transitively every path or workspace
//!   crate those depend on (normal and build dependencies): their whole
//!   package directories;
//! - a change to any `[build-dependencies]` table is a build-key change.
//!
//! Residual: a build script that computes a path outside its package at run
//! time (not a literal) is not followed; such a script needed a card when it
//! was added or changed.
//!
//! D-101 widens this to proc-macro crates, which also run code at compile
//! time. A package whose `[lib]` is a proc macro (`proc-macro = true`, the
//! old `proc_macro` spelling, or a `crate-type` naming `proc-macro`) gets the
//! same scope as a build script: its whole package directory, every path a
//! string literal in any of its `.rs` files names, and every in-repo crate
//! it depends on (normal and build dependencies), transitively. Adding,
//! removing or changing those `[lib]` keys is a build-key change too. So a
//! new proc-macro crate, a changed one, or a changed crate one reaches,
//! needs a card. Same residual as above for paths computed at run time.
//!
//! Review-final F1: a crate's target tables decide which program runs as
//! its tests. `[lib] harness = false` plus a `#[cfg(test)] fn main` replaces
//! libtest with code that lists every test name and exits 0, so the sealed
//! room's per-test verdict is forged without any exit call or protected
//! path. So:
//!
//! - every `[lib]`, `[[bin]]`, `[[test]]`, `[[bench]]` and `[[example]]`
//!   table, and the `[package]` target switches (`autolib`, `autobins`,
//!   `autotests`, `autobenches`, `autoexamples`), are build keys: any change
//!   to them (a `harness` key above all) needs a card;
//! - a package with any target whose `harness` is not `true` gets the build
//!   script scope (its whole package directory, and what it reaches), so a
//!   carded custom harness cannot change later without another card.
//!
//! Review-final F6: Cargo also reads the old underscore spellings
//! (`[build_dependencies]`, `[target.*.build_dependencies]`, and
//! `dev_dependencies`) on editions before 2024; both spellings are read
//! everywhere a table is read here.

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

/// A dependency that lives in this repository.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dep {
    /// `path = ".."`, resolved to a repo-relative package directory.
    Path(String),
    /// `workspace = true`: the root manifest's `[workspace.dependencies]` entry.
    Workspace(String),
}

/// What one manifest says about its build script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Canonical text of the `build` keys and every `[build-dependencies]`
    /// table: equal text means an unchanged key.
    pub key: String,
    /// Repo-relative build script paths this manifest implies.
    pub scripts: Vec<String>,
    /// The manifest has a `[package]` (a virtual workspace manifest builds
    /// nothing itself, so its directory is not a build package).
    pub is_package: bool,
    /// D-101: the `[lib]` target is a proc macro.
    pub proc_macro: bool,
    /// Review-final F1: some target sets `harness` to anything but `true`
    /// (a custom test runner: gets the build script scope).
    pub custom_harness: bool,
    /// In-repo `[build-dependencies]` (target-specific ones included).
    pub build_deps: Vec<Dep>,
    /// In-repo `[dependencies]` and `[dev-dependencies]`-free normal deps
    /// (target-specific ones included): followed from a build dependency.
    pub deps: Vec<Dep>,
    /// The root manifest's `[workspace.dependencies]` paths (name -> dir).
    pub ws_paths: BTreeMap<String, String>,
}

/// The in-repo dependencies of one dependency table.
fn deps_of(dir: &str, t: Option<&toml::Value>) -> Vec<Dep> {
    let Some(toml::Value::Table(t)) = t else {
        return vec![];
    };
    let mut out = vec![];
    for (name, v) in t {
        let Some(v) = v.as_table() else { continue };
        if let Some(p) = v.get("path").and_then(toml::Value::as_str) {
            out.extend(resolve(dir, p).map(Dep::Path));
        } else if v.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
            out.push(Dep::Workspace(name.clone()));
        }
    }
    out
}

/// The tables named `name` at the top level and under every `target.*`, in
/// both of Cargo's spellings (`build-dependencies` and the old
/// `build_dependencies`, review-final F6).
fn tables<'a>(doc: &'a toml::Table, name: &str) -> Vec<&'a toml::Value> {
    let under = name.replace('-', "_");
    let names: Vec<&str> = if under == name {
        vec![name]
    } else {
        vec![name, under.as_str()]
    };
    let mut v: Vec<&toml::Value> = names.iter().filter_map(|n| doc.get(*n)).collect();
    if let Some(toml::Value::Table(targets)) = doc.get("target") {
        for t in targets.values() {
            v.extend(names.iter().filter_map(|n| t.get(*n)));
        }
    }
    v
}

/// Cargo's target tables (review-final F1).
const TARGET_TABLES: [&str; 5] = ["lib", "bin", "test", "bench", "example"];
/// `[package]` switches that add or drop whole targets (review-final F1).
const TARGET_SWITCHES: [&str; 5] = [
    "autolib",
    "autobins",
    "autotests",
    "autobenches",
    "autoexamples",
];

/// Does some target table set `harness` to anything but `true`?
fn has_custom_harness(doc: &toml::Table) -> bool {
    let custom = |t: &toml::Value| t.get("harness").is_some_and(|h| h.as_bool() != Some(true));
    TARGET_TABLES.iter().any(|k| match doc.get(*k) {
        Some(toml::Value::Array(a)) => a.iter().any(custom),
        Some(t @ toml::Value::Table(_)) => custom(t),
        // Any other shape: be conservative.
        Some(_) => true,
        None => false,
    })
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
        is_package: false,
        proc_macro: false,
        custom_harness: false,
        build_deps: vec![],
        deps: vec![],
        ws_paths: BTreeMap::new(),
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
    let build_tables = tables(&doc, "build-dependencies");
    // D-101: the `[lib]` keys that make a proc macro (both spellings).
    let lib = doc.get("lib");
    let lib_key = |k: &str| lib.and_then(|l| l.get(k));
    let pm_keys = ["proc-macro", "proc_macro", "crate-type", "crate_type"];
    let proc_macro = pm_keys.iter().any(|k| match lib_key(k) {
        Some(toml::Value::Boolean(b)) => *b,
        Some(toml::Value::Array(a)) => a.iter().any(|v| {
            v.as_str()
                .is_some_and(|t| t.replace('_', "-") == "proc-macro")
        }),
        // Any other shape: be conservative.
        Some(_) => true,
        None => false,
    });
    // Review-final F1: the target tables and switches, whole.
    let targets: Vec<String> = TARGET_TABLES
        .iter()
        .map(|k| format!("{k}={}", key_text(doc.get(*k))))
        .chain(TARGET_SWITCHES.iter().map(|k| {
            format!(
                "package.{k}={}",
                key_text(doc.get("package").and_then(|p| p.get(*k)))
            )
        }))
        .collect();
    let key = format!(
        "package={};workspace.package={};build-dependencies={};proc-macro={};targets={}",
        key_text(pkg_build),
        key_text(ws_build),
        build_tables
            .iter()
            .map(|t| t.to_string())
            .collect::<Vec<_>>()
            .join("|"),
        // What Cargo builds, not its spelling: `proc-macro = false` is the
        // same as no key, and switching on or off is a change.
        doc.get("package").is_some() && proc_macro,
        targets.join(";")
    );
    let build_deps = build_tables
        .iter()
        .flat_map(|t| deps_of(dir, Some(t)))
        .collect();
    let deps = tables(&doc, "dependencies")
        .iter()
        .flat_map(|t| deps_of(dir, Some(t)))
        .collect();
    let ws_paths = match doc
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        Some(t) => t
            .iter()
            .filter_map(|(n, v)| {
                let p = v.as_table()?.get("path")?.as_str()?;
                Some((n.clone(), resolve(dir, p)?))
            })
            .collect(),
        None => BTreeMap::new(),
    };
    let is_package = doc.get("package").is_some();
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
    Info {
        key,
        scripts,
        is_package,
        proc_macro: is_package && proc_macro,
        custom_harness: is_package && has_custom_harness(&doc),
        build_deps,
        deps,
        ws_paths,
    }
}

/// Every string literal in Rust source (plain and raw strings; comments
/// skipped). Lexical, conservative: used only to widen the protected set.
pub fn string_literals(src: &str) -> Vec<String> {
    let c: Vec<char> = src.chars().collect();
    let mut out = vec![];
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '/' if c.get(i + 1) == Some(&'/') => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            '/' if c.get(i + 1) == Some(&'*') => {
                i += 2;
                while i + 1 < c.len() && !(c[i] == '*' && c[i + 1] == '/') {
                    i += 1;
                }
                i += 2;
            }
            '\'' => {
                // A char literal (`'"'`, `'\''`) or a lifetime: skip it.
                if c.get(i + 1) == Some(&'\\') {
                    i += 3;
                    while i < c.len() && c[i] != '\'' {
                        i += 1;
                    }
                    i += 1;
                } else if c.get(i + 2) == Some(&'\'') {
                    i += 3;
                } else {
                    i += 1;
                }
            }
            'r' if (i == 0 || !(c[i - 1].is_alphanumeric() || c[i - 1] == '_'))
                && matches!(c.get(i + 1), Some('"' | '#')) =>
            {
                let mut j = i + 1;
                let mut hashes = 0;
                while c.get(j) == Some(&'#') {
                    hashes += 1;
                    j += 1;
                }
                if c.get(j) != Some(&'"') {
                    i += 1;
                    continue;
                }
                let start = j + 1;
                let mut k = start;
                let mut found = None;
                while k < c.len() {
                    if c[k] == '"' && (0..hashes).all(|h| c.get(k + 1 + h) == Some(&'#')) {
                        found = Some(k);
                        break;
                    }
                    k += 1;
                }
                let end = found.unwrap_or(c.len());
                out.push(c[start..end].iter().collect());
                i = end + 1 + hashes;
            }
            '"' => {
                let mut s = String::new();
                i += 1;
                while i < c.len() && c[i] != '"' {
                    if c[i] == '\\' {
                        i += 1;
                        if let Some(&e) = c.get(i) {
                            s.push(match e {
                                'n' => '\n',
                                't' => '\t',
                                other => other,
                            });
                        }
                    } else {
                        s.push(c[i]);
                    }
                    i += 1;
                }
                out.push(s);
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// Add every existing path a string literal in the blob `oid` names,
/// resolved against each of `bases` (a file, or a directory as `dir/`).
fn follow_literals(
    git: &Git,
    files: &BTreeMap<String, String>,
    oid: &str,
    bases: [&str; 2],
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let text = String::from_utf8_lossy(&git.blob(oid)?).into_owned();
    for lit in string_literals(&text) {
        if lit.is_empty() || lit.len() > 300 || lit.contains(char::is_whitespace) {
            continue;
        }
        for base in bases {
            let Some(r) = resolve(base, &lit) else {
                continue;
            };
            if files.contains_key(&r) {
                out.insert(r.clone());
            }
            let d = format!("{r}/");
            if files.keys().any(|f| f.starts_with(&d)) {
                out.insert(d);
            }
        }
    }
    Ok(())
}

/// Repo paths (files, or directories ending in `/`) that the build scripts
/// and proc macros of one tree can reach: see the module docs.
fn reach(
    git: &Git,
    files: &BTreeMap<String, String>,
    infos: &BTreeMap<String, Info>,
) -> Result<BTreeSet<String>, String> {
    let dir_prefix = |d: &str| {
        if d.is_empty() {
            String::new()
        } else {
            format!("{d}/")
        }
    };
    let ws_paths: BTreeMap<String, String> = infos
        .get("Cargo.toml")
        .map(|i| i.ws_paths.clone())
        .unwrap_or_default();
    let by_dir: BTreeMap<&str, &Info> = infos.iter().map(|(p, i)| (dir_of(p), i)).collect();
    let dep_dir = |d: &Dep| match d {
        Dep::Path(p) => Some(p.clone()),
        Dep::Workspace(n) => ws_paths.get(n).cloned(),
    };
    let mut out: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<String> = vec![];
    for (path, i) in infos {
        // A build package: one of its scripts exists in this tree.
        if !i.is_package || !i.scripts.iter().any(|s| files.contains_key(s)) {
            continue;
        }
        let pkg = dir_of(path);
        out.insert(dir_prefix(pkg));
        queue.extend(i.build_deps.iter().filter_map(dep_dir));
        for script in &i.scripts {
            let Some(oid) = files.get(script) else {
                continue;
            };
            follow_literals(git, files, oid, [dir_of(script), pkg], &mut out)?;
        }
    }
    // D-101: proc-macro packages, and (review-final F1) packages with a
    // custom test harness, with the same scope as a build script.
    for (path, i) in infos {
        if !i.proc_macro && !i.custom_harness {
            continue;
        }
        let pkg = dir_of(path);
        let prefix = dir_prefix(pkg);
        out.insert(prefix.clone());
        queue.extend(i.deps.iter().chain(&i.build_deps).filter_map(dep_dir));
        for (f, oid) in files.range(prefix.clone()..) {
            if !f.starts_with(&prefix) {
                break;
            }
            if f.ends_with(".rs") {
                follow_literals(git, files, oid, [dir_of(f), pkg], &mut out)?;
            }
        }
    }
    // Build dependencies, then everything they depend on, transitively.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    while let Some(d) = queue.pop() {
        if !seen.insert(d.clone()) {
            continue;
        }
        out.insert(dir_prefix(&d));
        if let Some(i) = by_dir.get(d.as_str()) {
            queue.extend(i.deps.iter().chain(&i.build_deps).filter_map(dep_dir));
        }
    }
    Ok(out)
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
    let tree = |rev: &str| -> Result<BTreeMap<String, String>, String> {
        Ok(git
            .tree_entries(rev)?
            .into_iter()
            .map(|e| (e.path, e.oid))
            .collect())
    };
    let (tb, th) = (tree(base)?, tree(head)?);
    let manifests = |t: &BTreeMap<String, String>| -> BTreeMap<String, String> {
        t.iter()
            .filter(|(p, _)| is_manifest(p))
            .map(|(p, o)| (p.clone(), o.clone()))
            .collect()
    };
    let (mb, mh) = (manifests(&tb), manifests(&th));
    let infos = |m: &BTreeMap<String, String>| -> Result<BTreeMap<String, Info>, String> {
        m.iter()
            .map(|(p, oid)| Ok((p.clone(), info(p, &git.blob(oid)?))))
            .collect()
    };
    // Review F4: what the build scripts reach, at base and at head.
    let mut reached = reach(git, &tb, &infos(&mb)?)?;
    reached.extend(reach(git, &th, &infos(&mh)?)?);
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
        let in_reach = reached.iter().any(|r| {
            if r.ends_with('/') || r.is_empty() {
                c.starts_with(r.as_str())
            } else {
                c == r
            }
        });
        if scripts.contains(&c.to_ascii_lowercase()) || in_reach {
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

    /// Like `case`, with the base tree given.
    fn case_with(tag: &str, base_files: &[(&str, &str)], edit: impl FnOnce(&Path)) -> Vec<String> {
        let dir = std::env::temp_dir().join(format!("bs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _g = Scratch(dir.clone());
        run(&dir, &["init", "-q"]);
        for (p, t) in base_files {
            put(&dir, p, t);
        }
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

    const REACH_BASE: [(&str, &str); 9] = [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\n[workspace.dependencies]\nutil = { path = \"crates/util\" }\n",
        ),
        (
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\n[build-dependencies]\nhelper = { path = \"../helper\" }\n",
        ),
        (
            "crates/a/build.rs",
            "mod gen;\nfn main() { helper::run(include_str!(\"../../data/table.txt\")); let _ = std::fs::read(\"assets\"); }\n",
        ),
        ("crates/a/gen.rs", "pub fn x() {}\n"),
        ("crates/a/src/lib.rs", "// a\n"),
        (
            "crates/helper/Cargo.toml",
            "[package]\nname = \"helper\"\n[dependencies]\nutil = { workspace = true }\n",
        ),
        ("crates/helper/src/lib.rs", "pub fn run(_: &str) {}\n"),
        ("crates/util/Cargo.toml", "[package]\nname = \"util\"\n"),
        ("crates/util/src/lib.rs", "// util\n"),
    ];

    fn reach_base() -> Vec<(&'static str, &'static str)> {
        let mut v = REACH_BASE.to_vec();
        v.extend([
            ("data/table.txt", "1 2 3\n"),
            ("crates/a/assets/x.bin", "x"),
            ("crates/free/Cargo.toml", "[package]\nname = \"free\"\n"),
            ("crates/free/src/lib.rs", "// free\n"),
        ]);
        v
    }

    /// R7 (review F4): the build logic moved out of build.rs is still
    /// protected: a path build dependency, what it depends on (also through
    /// `workspace = true`), the script's own package, `mod`s and data files
    /// it names, and any `[build-dependencies]` change.
    #[test]
    fn what_a_build_script_reaches_needs_a_card() {
        let one = |tag: &str, p: &'static str| {
            case_with(tag, &reach_base(), |d| put(d, p, "// changed\n"))
        };
        // The reviewer's PoC: helper::run() changes, build.rs does not.
        assert_eq!(
            one("helper", "crates/helper/src/lib.rs"),
            ["crates/helper/src/lib.rs"]
        );
        // Transitively, through the workspace dependency table.
        assert_eq!(
            one("util", "crates/util/src/lib.rs"),
            ["crates/util/src/lib.rs"]
        );
        // `mod gen;` and any other file of the build script's package.
        assert_eq!(one("mod", "crates/a/gen.rs"), ["crates/a/gen.rs"]);
        assert_eq!(one("lib", "crates/a/src/lib.rs"), ["crates/a/src/lib.rs"]);
        // A data file the script names outside its package, and a directory.
        assert_eq!(one("data", "data/table.txt"), ["data/table.txt"]);
        assert_eq!(
            one("assets", "crates/a/assets/x.bin"),
            ["crates/a/assets/x.bin"]
        );
        // A crate no build script reaches stays free.
        assert!(one("free", "crates/free/src/lib.rs").is_empty());
        // Adding a build dependency to a crate is a build-key change.
        let h = case_with("bdep", &reach_base(), |d| {
            put(
                d,
                "crates/free/Cargo.toml",
                "[package]\nname = \"free\"\n[target.'cfg(unix)'.build-dependencies]\nutil = { path = \"../util\" }\n",
            )
        });
        assert_eq!(h, ["crates/free/Cargo.toml"]);
    }

    /// R7 (D-101): a proc macro runs at compile time, so it gets the build
    /// script scope: a new or changed proc-macro crate, a crate it reaches
    /// (also transitively and through `workspace = true`), a file one of its
    /// sources names, and any change to the `[lib]` keys that make it one.
    #[test]
    fn proc_macro_crates_need_a_card() {
        let pm_base = || {
            let mut v = REACH_BASE.to_vec();
            v.extend([
                (
                    "crates/pm/Cargo.toml",
                    "[package]\nname = \"pm\"\n[lib]\nproc-macro = true\n[dependencies]\npmcore = { path = \"../pmcore\" }\n",
                ),
                (
                    "crates/pm/src/lib.rs",
                    "mod expand;\nconst T: &str = include_str!(\"../../../data/pm.txt\");\n",
                ),
                ("crates/pm/src/expand.rs", "// expand\n"),
                (
                    "crates/pmcore/Cargo.toml",
                    "[package]\nname = \"pmcore\"\n[dependencies]\nutil = { workspace = true }\n",
                ),
                ("crates/pmcore/src/lib.rs", "// core\n"),
                ("data/pm.txt", "x\n"),
                ("data/other.txt", "y\n"),
                ("crates/free/Cargo.toml", "[package]\nname = \"free\"\n"),
                ("crates/free/src/lib.rs", "// free\n"),
            ]);
            v
        };
        let one =
            |tag: &str, p: &'static str| case_with(tag, &pm_base(), |d| put(d, p, "// changed\n"));
        // The proc macro's own files.
        assert_eq!(
            one("pm-lib", "crates/pm/src/lib.rs"),
            ["crates/pm/src/lib.rs"]
        );
        assert_eq!(
            one("pm-mod", "crates/pm/src/expand.rs"),
            ["crates/pm/src/expand.rs"]
        );
        // What it depends on, transitively (path, then workspace = true).
        assert_eq!(
            one("pm-core", "crates/pmcore/src/lib.rs"),
            ["crates/pmcore/src/lib.rs"]
        );
        assert_eq!(
            one("pm-util", "crates/util/src/lib.rs"),
            ["crates/util/src/lib.rs"]
        );
        // A file one of its sources names; a file none names stays free.
        assert_eq!(one("pm-data", "data/pm.txt"), ["data/pm.txt"]);
        assert!(one("pm-other", "data/other.txt").is_empty());
        assert!(one("pm-free", "crates/free/src/lib.rs").is_empty());
        // A new proc-macro crate, in every spelling Cargo accepts.
        for (tag, lib) in [
            ("new-dash", "proc-macro = true"),
            ("new-under", "proc_macro = true"),
            ("new-ctype", "crate-type = [\"proc-macro\"]"),
            ("new-ctype2", "crate_type = [\"proc_macro\"]"),
        ] {
            let manifest = format!("[package]\nname = \"n\"\n[lib]\n{lib}\n");
            let h = case_with(tag, &pm_base(), |d| {
                put(d, "crates/n/Cargo.toml", &manifest);
                put(d, "crates/n/src/lib.rs", "// n\n");
            });
            assert_eq!(h, ["crates/n/Cargo.toml", "crates/n/src/lib.rs"], "{tag}");
        }
        // A new plain library stays free; `[lib] proc-macro = false` is a
        // target table (review-final F1), so only its manifest needs a card.
        let h = case_with("new-plain", &pm_base(), |d| {
            put(d, "crates/n/Cargo.toml", "[package]\nname = \"n\"\n");
            put(d, "crates/n/src/lib.rs", "// n\n");
        });
        assert!(h.is_empty(), "{h:?}");
        let h = case_with("new-plain-lib", &pm_base(), |d| {
            put(
                d,
                "crates/n/Cargo.toml",
                "[package]\nname = \"n\"\n[lib]\nproc-macro = false\n",
            );
            put(d, "crates/n/src/lib.rs", "// n\n");
        });
        assert_eq!(h, ["crates/n/Cargo.toml"]);
        // Turning a crate into a proc macro, or back, is a key change.
        let h = case_with("pm-on", &pm_base(), |d| {
            put(
                d,
                "crates/free/Cargo.toml",
                "[package]\nname = \"free\"\n[lib]\nproc-macro = true\n",
            );
        });
        assert_eq!(h, ["crates/free/Cargo.toml"]);
        let h = case_with("pm-off", &pm_base(), |d| {
            put(
                d,
                "crates/pm/Cargo.toml",
                "[package]\nname = \"pm\"\n[dependencies]\npmcore = { path = \"../pmcore\" }\n",
            );
            put(d, "crates/pmcore/src/lib.rs", "// changed\n");
        });
        assert_eq!(h, ["crates/pm/Cargo.toml", "crates/pmcore/src/lib.rs"]);
        let i = info("crates/x/Cargo.toml", b"[lib]\nproc-macro = true\n");
        assert!(!i.proc_macro, "a manifest without [package] builds nothing");
        let i = info(
            "crates/x/Cargo.toml",
            b"[package]\n[lib]\nproc-macro = \"yes\"\n",
        );
        assert!(i.proc_macro, "an odd shape counts as a proc macro");
    }

    /// R7 (review-final F1): `[lib] harness = false` plus a fake `main`
    /// forges every test verdict. Any change to a target table or switch is
    /// a build-key change, and a package with a custom harness gets the
    /// build script scope, so its sources need a card too.
    #[test]
    fn target_tables_and_custom_harness_need_a_card() {
        // The review's PoC: harness = false on the lib, and a new fake main.
        let h = case("harness-lib", |d| {
            put(
                d,
                "crates/a/Cargo.toml",
                &format!("{CRATE_A}[lib]\nharness = false\n"),
            );
            put(d, "crates/a/src/lib.rs", "#[cfg(test)]\nfn main() {}\n");
        });
        assert_eq!(h, ["crates/a/Cargo.toml", "crates/a/src/lib.rs"]);
        // Every target table, every switch, any change in one.
        for (tag, extra) in [
            ("t-test", "[[test]]\nname = \"t\"\nharness = false\n"),
            ("t-bin", "[[bin]]\nname = \"b\"\ntest = false\n"),
            ("t-bench", "[[bench]]\nname = \"x\"\n"),
            ("t-example", "[[example]]\nname = \"x\"\n"),
            ("t-lib-test", "[lib]\ntest = false\n"),
            ("t-lib-harness-true", "[lib]\nharness = true\n"),
        ] {
            let h = case(tag, |d| {
                put(d, "crates/a/Cargo.toml", &format!("{CRATE_A}{extra}"));
            });
            assert_eq!(h, ["crates/a/Cargo.toml"], "{tag}");
        }
        for k in TARGET_SWITCHES {
            let h = case(&format!("sw-{k}"), |d| {
                put(d, "crates/a/Cargo.toml", &format!("{CRATE_A}{k} = false\n"));
            });
            assert_eq!(h, ["crates/a/Cargo.toml"], "{k}");
        }
        // A carded custom harness: later changes to the package need a card.
        let base = [
            ("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n"),
            (
                "crates/h/Cargo.toml",
                "[package]\nname = \"h\"\n[[test]]\nname = \"it\"\nharness = false\n",
            ),
            ("crates/h/src/lib.rs", "// h\n"),
            ("crates/h/tests/it.rs", "fn main() {}\n"),
            ("crates/free/Cargo.toml", "[package]\nname = \"free\"\n"),
            ("crates/free/src/lib.rs", "// free\n"),
        ];
        for p in ["crates/h/tests/it.rs", "crates/h/src/lib.rs"] {
            let h = case_with("harness-later", &base, |d| put(d, p, "// changed\n"));
            assert_eq!(h, [p]);
        }
        let h = case_with("harness-free", &base, |d| {
            put(d, "crates/free/src/lib.rs", "// changed\n")
        });
        assert!(h.is_empty(), "{h:?}");
        assert!(
            info(
                "c/Cargo.toml",
                b"[package]\n[[test]]\nname = \"t\"\nharness = \"no\"\n"
            )
            .custom_harness
        );
        assert!(
            !info(
                "c/Cargo.toml",
                b"[package]\n[[test]]\nname = \"t\"\nharness = true\n"
            )
            .custom_harness
        );
        assert!(!info("c/Cargo.toml", b"[[test]]\nname = \"t\"\nharness = false\n").custom_harness);
    }

    /// R7 (review-final F6): Cargo's old underscore spelling
    /// `[build_dependencies]` (also under `target.*`) is a build dependency
    /// table like the hyphen spelling.
    #[test]
    fn underscore_build_dependencies_are_read() {
        let mut base = REACH_BASE.to_vec();
        base.retain(|(p, _)| *p != "crates/a/Cargo.toml");
        base.push((
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\nedition = \"2021\"\n[build_dependencies]\nhelper = { path = \"../helper\" }\n",
        ));
        let h = case_with("under-helper", &base, |d| {
            put(d, "crates/helper/src/lib.rs", "// changed\n")
        });
        assert_eq!(h, ["crates/helper/src/lib.rs"]);
        // Adding one, top level or target-specific, is a build-key change.
        for (tag, t) in [
            (
                "under-add",
                "[build_dependencies]\nutil = { path = \"../util\" }\n",
            ),
            (
                "under-add-target",
                "[target.'cfg(unix)'.build_dependencies]\nutil = { path = \"../util\" }\n",
            ),
        ] {
            let h = case_with(tag, &reach_base(), |d| {
                put(
                    d,
                    "crates/free/Cargo.toml",
                    &format!("[package]\nname = \"free\"\n{t}"),
                )
            });
            assert_eq!(h, ["crates/free/Cargo.toml"], "{tag}");
        }
        let i = info(
            "crates/x/Cargo.toml",
            b"[package]\n[build_dependencies]\nh = { path = \"../h\" }\n[target.x.build_dependencies]\ng = { path = \"../g\" }\n",
        );
        assert_eq!(
            i.build_deps,
            [Dep::Path("crates/h".into()), Dep::Path("crates/g".into())]
        );
    }

    #[test]
    fn string_literals_are_read_lexically() {
        let src = "// \"no\"\n/* \"no\" */ let a = \"x/y.txt\"; let b = r#\"raw \"q\"\"#; let c = '\"'; let d = \"e\\\"s\";";
        assert_eq!(string_literals(src), ["x/y.txt", "raw \"q\"", "e\"s"]);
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
        // The whole package of a build script is in its reach (review F4).
        assert_eq!(h, ["crates/c/Cargo.toml", "crates/c/build.rs"]);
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
        // Crate a has no build script: a manifest edit there is free.
        let h = case("manifest-other", |d| {
            put(
                d,
                "crates/a/Cargo.toml",
                &format!("{CRATE_A}version = \"0.2.0\"\n"),
            );
        });
        assert!(h.is_empty(), "{h:?}");
        // In crate b, which has a build script, the whole package is reach.
        let h = case("manifest-b", |d| {
            put(
                d,
                "crates/b/Cargo.toml",
                "[package]\nname = \"b\"\nversion = \"0.2.0\"\nbuild = \"gen.rs\"\n",
            );
        });
        assert_eq!(h, ["crates/b/Cargo.toml"]);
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
