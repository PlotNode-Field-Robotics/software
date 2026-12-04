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
//!
//! D-147, D-149, D-153: the product workspace. A manifest whose path is
//! under [`protected::PRODUCT_ROOT`] (the exact first path component, see
//! [`protected::in_product`]) is a product manifest. For a product manifest
//! and the package it describes, the build-script and proc-macro rules above
//! do not ask for a card where they point inside the product root:
//!
//! - of its build key these parts are dropped: `[package] build`,
//!   `[workspace.package] build`, every `[build-dependencies]` table, and
//!   in the target tables (`[lib]`, `[[bin]]`, `[[test]]`, `[[bench]]`,
//!   `[[example]]`) every key but `harness`, `test`, `doctest`, `bench`,
//!   `required-features` and `path` ([`PRODUCT_TARGET_KEYS`]). So `name`,
//!   `edition` and `crate-type` are free, and a proc macro is free in both
//!   spellings (`proc-macro = true`, `crate-type = ["proc-macro"]`). The
//!   `[package]` target switches stay build keys when set to anything but
//!   `true` (design note v4; review S3);
//! - its build scripts, and what its build scripts and proc macros reach,
//!   need no card **inside the product root**. Outside the product root
//!   they count as before.
//!
//! What stays, for product manifests too:
//!
//! - a custom test harness (review B2): `harness` is part of the target
//!   tables above, and a package with a target whose `harness` is not
//!   `true` keeps the whole build script scope, in and out of the product
//!   root;
//! - a manifest that cannot be parsed counts as changed whenever its bytes
//!   changed;
//! - link arguments (D-153): a product build script whose text names
//!   `rustc-link-arg` (so `cargo::rustc-link-arg*` in both spellings) or
//!   the older `rustc-cdylib-link-arg`, at base or at head, needs a card
//!   when it changes; and a product manifest needs a card when "one of its
//!   build scripts names a link argument" changes between base and head (a
//!   `build` key pointed at an unchanged file). Only the script and the
//!   manifest: the rest of the package stays free. Residual: a directive
//!   put together at run time, or printed by a dependency, is not seen.
//!
//! Everything a manifest outside the product root reaches is protected as
//! before, also when it lies inside the product root (a gate build script
//! that names a product file, a gate build dependency on a product crate).
//! A `workspace = true` dependency of a product package is looked up in the
//! product workspace's root manifest as well as in the repository's.

use crate::git::Git;
use crate::protected;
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
    /// D-147: the manifest is under the product root.
    pub product: bool,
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

/// The target keys that stay build keys under the product root (D-149 as
/// amended in design note v4): the ones that switch tests off or redirect
/// a target. Every other key of a target table (`name`, `crate-type`,
/// `proc-macro`, `edition`, ...) is free there.
pub const PRODUCT_TARGET_KEYS: [&str; 6] = [
    "harness",
    "test",
    "doctest",
    "bench",
    "required-features",
    "path",
];

/// One target table, cut to [`PRODUCT_TARGET_KEYS`]; `None` if none is
/// set. A value of another shape than a table is kept whole (conservative).
fn product_target(v: &toml::Value) -> Option<toml::Value> {
    let Some(t) = v.as_table() else {
        return Some(v.clone());
    };
    let kept: toml::Table = t
        .iter()
        .filter(|(k, _)| PRODUCT_TARGET_KEYS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    (!kept.is_empty()).then_some(toml::Value::Table(kept))
}

/// The target part of a product manifest's build key (D-149, design note
/// v4): per target table, only [`PRODUCT_TARGET_KEYS`] (a `[[test]]` entry
/// that sets none of them is left out; the others keep their order), and
/// each `[package]` target switch only when it is not `true` (Cargo's
/// default: `autolib = false` drops the lib target and its unit tests).
fn product_targets(doc: &toml::Table) -> Vec<String> {
    let cut = |v: Option<&toml::Value>| -> Option<toml::Value> {
        match v? {
            toml::Value::Array(a) => {
                let kept: Vec<toml::Value> = a.iter().filter_map(product_target).collect();
                (!kept.is_empty()).then_some(toml::Value::Array(kept))
            }
            other => product_target(other),
        }
    };
    TARGET_TABLES
        .iter()
        .map(|k| format!("{k}={}", key_text(cut(doc.get(*k)).as_ref())))
        .chain(TARGET_SWITCHES.iter().map(|k| {
            let v = doc
                .get("package")
                .and_then(|p| p.get(*k))
                .filter(|v| v.as_bool() != Some(true));
            format!("package.{k}={}", key_text(v))
        }))
        .collect()
}

/// Text that marks a link-argument directive in a build script (D-153).
/// `rustc-link-arg` covers `cargo::rustc-link-arg`, `-bins`, `-tests` and
/// the rest of that family in both spellings; `rustc-cdylib-link-arg` is the
/// older name of `rustc-link-arg-cdylib`. The `cargo:` prefix is not part of
/// the mark, so a prefix kept in another string does not hide it.
const LINK_ARG_MARKS: [&str; 2] = ["rustc-link-arg", "rustc-cdylib-link-arg"];

/// Does this build script text name a link-argument directive?
pub fn names_link_arg(text: &[u8]) -> bool {
    let text = String::from_utf8_lossy(text);
    LINK_ARG_MARKS.iter().any(|m| text.contains(m))
}

/// Read the build keys of the manifest at `path` with content `text`.
pub fn info(path: &str, text: &[u8]) -> Info {
    let dir = dir_of(path);
    let product = protected::in_product(path);
    let unparseable = || Info {
        key: format!("unparseable:{}", String::from_utf8_lossy(text)),
        scripts: vec![],
        is_package: false,
        proc_macro: false,
        custom_harness: false,
        build_deps: vec![],
        deps: vec![],
        ws_paths: BTreeMap::new(),
        product,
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
    let key = if product {
        // D-149 frees build scripts and proc macros, nothing else: the
        // `build` keys, `[build-dependencies]` and the proc-macro switch
        // are dropped. The target tables and switches stay (review S3),
        // `harness` and every target `path` with them.
        format!("product;targets={}", product_targets(&doc).join(";"))
    } else {
        format!(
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
        )
    };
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
        product,
    }
}

/// Every word of Rust source that could name a path: the maximal runs of
/// characters other than whitespace, quotes, backticks, brackets, `,` and
/// `;`, whose last segment holds a letter or digit (so `..` and `/` alone,
/// which would name a parent directory, never count). Over-approximates
/// the string literals (comments, identifiers and escapes included):
/// used only to widen the protected set (judge round 1: the hand-written
/// lexer it replaces had dozens of mutants and could hang).
pub fn path_words(src: &str) -> Vec<String> {
    src.split(|c: char| c.is_whitespace() || "\"'`(){}[],;".contains(c))
        .filter(|w| {
            w.trim_end_matches('/')
                .rsplit('/')
                .next()
                .is_some_and(|last| last.chars().any(char::is_alphanumeric))
        })
        .map(str::to_string)
        .collect()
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
    for lit in path_words(&text) {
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

/// What the build scripts, proc macros and custom harnesses of one tree
/// reach: repo paths (files, or directories ending in `/`), see the module
/// docs.
#[derive(Default)]
struct Reach {
    /// Reached from a manifest outside the product root, or from a package
    /// with a custom test harness: protected wherever the path lies.
    kept: BTreeSet<String>,
    /// Reached only from a product build script or proc macro (D-149):
    /// protected outside the product root, free inside it.
    product: BTreeSet<String>,
}

impl Reach {
    fn set(&mut self, product: bool) -> &mut BTreeSet<String> {
        if product {
            &mut self.product
        } else {
            &mut self.kept
        }
    }

    /// Is the changed path `c` reached?
    fn holds(&self, c: &str) -> bool {
        let within = |set: &BTreeSet<String>| {
            set.iter().any(|r| {
                if r.ends_with('/') || r.is_empty() {
                    c.starts_with(r.as_str())
                } else {
                    c == r
                }
            })
        };
        within(&self.kept) || (!protected::in_product(c) && within(&self.product))
    }
}

fn reach(
    git: &Git,
    files: &BTreeMap<String, String>,
    infos: &BTreeMap<String, Info>,
) -> Result<Reach, String> {
    let dir_prefix = |d: &str| {
        if d.is_empty() {
            String::new()
        } else {
            format!("{d}/")
        }
    };
    let ws_of = |manifest: &str| -> BTreeMap<String, String> {
        infos
            .get(manifest)
            .map(|i| i.ws_paths.clone())
            .unwrap_or_default()
    };
    let ws_paths = ws_of("Cargo.toml");
    // D-147: the product workspace has its own root manifest.
    let product_ws = ws_of(&format!("{}/Cargo.toml", protected::PRODUCT_ROOT));
    let by_dir: BTreeMap<&str, &Info> = infos.iter().map(|(p, i)| (dir_of(p), i)).collect();
    // The package directories a dependency of the package `owner` names.
    let dep_dirs = |owner: &Info, d: &Dep| -> Vec<String> {
        match d {
            Dep::Path(p) => vec![p.clone()],
            Dep::Workspace(n) => {
                let mut dirs: Vec<String> = ws_paths.get(n).cloned().into_iter().collect();
                if owner.product {
                    dirs.extend(product_ws.get(n).cloned());
                }
                dirs
            }
        }
    };
    let mut out = Reach::default();
    // (package directory, reached only from a product build script or proc
    // macro).
    let mut queue: Vec<(String, bool)> = vec![];
    for (path, i) in infos {
        // A build package: one of its scripts exists in this tree.
        if !i.is_package || !i.scripts.iter().any(|s| files.contains_key(s)) {
            continue;
        }
        let pkg = dir_of(path);
        out.set(i.product).insert(dir_prefix(pkg));
        for d in &i.build_deps {
            queue.extend(dep_dirs(i, d).into_iter().map(|dir| (dir, i.product)));
        }
        for script in &i.scripts {
            let Some(oid) = files.get(script) else {
                continue;
            };
            follow_literals(git, files, oid, [dir_of(script), pkg], out.set(i.product))?;
        }
    }
    // D-101: proc-macro packages, and (review-final F1) packages with a
    // custom test harness, with the same scope as a build script.
    for (path, i) in infos {
        if !i.proc_macro && !i.custom_harness {
            continue;
        }
        // Review B2: a custom harness keeps its scope in the product too.
        let product = i.product && !i.custom_harness;
        let pkg = dir_of(path);
        let prefix = dir_prefix(pkg);
        out.set(product).insert(prefix.clone());
        for d in i.deps.iter().chain(&i.build_deps) {
            queue.extend(dep_dirs(i, d).into_iter().map(|dir| (dir, product)));
        }
        for (f, oid) in files.range(prefix.clone()..) {
            if !f.starts_with(&prefix) {
                break;
            }
            if f.ends_with(".rs") {
                follow_literals(git, files, oid, [dir_of(f), pkg], out.set(product))?;
            }
        }
    }
    // Build dependencies, then everything they depend on, transitively.
    let mut seen: BTreeSet<(String, bool)> = BTreeSet::new();
    while let Some((d, product)) = queue.pop() {
        if !seen.insert((d.clone(), product)) {
            continue;
        }
        out.set(product).insert(dir_prefix(&d));
        if let Some(i) = by_dir.get(d.as_str()) {
            for dep in i.deps.iter().chain(&i.build_deps) {
                queue.extend(dep_dirs(i, dep).into_iter().map(|dir| (dir, product)));
            }
        }
    }
    Ok(out)
}

/// Does one of the manifest's build scripts, as `files` holds them, name a
/// link-argument directive (D-153)?
fn script_names_link_arg(
    git: &Git,
    files: &BTreeMap<String, String>,
    i: &Info,
) -> Result<bool, String> {
    for script in &i.scripts {
        if let Some(oid) = files.get(script)
            && names_link_arg(&git.blob(oid)?)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Does the changed build script `c` of a product manifest need a card?
/// Outside the product root: yes, as before. Inside it (D-149): only if it
/// names a link argument at base or at head (D-153).
fn product_script_needs_card(
    git: &Git,
    base: &BTreeMap<String, String>,
    head: &BTreeMap<String, String>,
    c: &str,
) -> Result<bool, String> {
    if !protected::in_product(c) {
        return Ok(true);
    }
    for oid in [base.get(c), head.get(c)].into_iter().flatten() {
        if names_link_arg(&git.blob(oid)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The build key of the manifest `path` in one tree (`None`: no such
/// manifest there, which reads as an empty one). A product manifest's key
/// also says whether one of its build scripts names a link argument.
fn tree_key(
    git: &Git,
    files: &BTreeMap<String, String>,
    path: &str,
    i: Option<&Info>,
) -> Result<String, String> {
    let absent;
    let i = match i {
        Some(i) => i,
        None => {
            absent = info(path, b"");
            &absent
        }
    };
    if !i.product {
        return Ok(i.key.clone());
    }
    Ok(format!(
        "{};link-arg={}",
        i.key,
        script_names_link_arg(git, files, i)?
    ))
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
    let (ib, ih) = (infos(&mb)?, infos(&mh)?);
    // Review F4: what the build scripts reach, at base and at head.
    let (reached_base, reached_head) = (reach(git, &tb, &ib)?, reach(git, &th, &ih)?);
    let paths: BTreeSet<&String> = mb.keys().chain(mh.keys()).collect();
    let mut out = BTreeSet::new();
    // Build scripts (lower case) of manifests outside the product root, and
    // of product manifests.
    let mut scripts: BTreeSet<String> = BTreeSet::new();
    let mut product_scripts: BTreeSet<String> = BTreeSet::new();
    for p in paths {
        let (b, h) = (ib.get(p), ih.get(p));
        if mb.get(p) != mh.get(p) && tree_key(git, &tb, p, b)? != tree_key(git, &th, p, h)? {
            out.insert(p.clone());
        }
        for i in [b, h].into_iter().flatten() {
            let set = if i.product {
                &mut product_scripts
            } else {
                &mut scripts
            };
            set.extend(i.scripts.iter().map(|s| s.to_ascii_lowercase()));
        }
    }
    for c in changed {
        let lower = c.to_ascii_lowercase();
        let script = scripts.contains(&lower)
            || (product_scripts.contains(&lower) && product_script_needs_card(git, &tb, &th, c)?);
        if script || reached_base.holds(c) || reached_head.holds(c) {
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

    // ---- D-147: the product workspace -------------------------------

    /// Like `case_with`, with owned paths and texts.
    fn case_in(tag: &str, base: &[(String, String)], edit: impl FnOnce(&Path)) -> Vec<String> {
        let refs: Vec<(&str, &str)> = base.iter().map(|(p, t)| (p.as_str(), t.as_str())).collect();
        case_with(tag, &refs, edit)
    }

    /// A workspace under `root`: crate `a` has a build script that names
    /// `<root>/data/table.txt` and build-depends on `helper`, which depends
    /// on `util`; `pm` is a proc macro that names `<root>/data/pm.txt` and
    /// depends on `pmcore`; nothing reaches `free`.
    fn ws_files(root: &str) -> Vec<(String, String)> {
        let pkg = |name: &str, rest: &str| format!("[package]\nname = \"{name}\"\n{rest}");
        [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/*\"]\n[workspace.dependencies]\nutil = { path = \"crates/util\" }\n".to_string(),
            ),
            (
                "crates/a/Cargo.toml",
                pkg("a", "[build-dependencies]\nhelper = { path = \"../helper\" }\n"),
            ),
            (
                "crates/a/build.rs",
                "mod gen;\nfn main() { helper::run(include_str!(\"../../data/table.txt\")); }\n".to_string(),
            ),
            ("crates/a/gen.rs", "pub fn x() {}\n".to_string()),
            ("crates/a/src/lib.rs", "// a\n".to_string()),
            (
                "crates/helper/Cargo.toml",
                pkg("helper", "[dependencies]\nutil = { path = \"../util\" }\n"),
            ),
            ("crates/helper/src/lib.rs", "pub fn run(_: &str) {}\n".to_string()),
            ("crates/util/Cargo.toml", pkg("util", "")),
            ("crates/util/src/lib.rs", "// util\n".to_string()),
            (
                "crates/pm/Cargo.toml",
                pkg(
                    "pm",
                    "[lib]\nproc-macro = true\n[dependencies]\npmcore = { path = \"../pmcore\" }\n",
                ),
            ),
            (
                "crates/pm/src/lib.rs",
                "const T: &str = include_str!(\"../../../data/pm.txt\");\n".to_string(),
            ),
            ("crates/pmcore/Cargo.toml", pkg("pmcore", "")),
            ("crates/pmcore/src/lib.rs", "// core\n".to_string()),
            ("crates/free/Cargo.toml", pkg("free", "")),
            ("crates/free/src/lib.rs", "// free\n".to_string()),
            ("data/table.txt", "1 2 3\n".to_string()),
            ("data/pm.txt", "x\n".to_string()),
        ]
        .into_iter()
        .map(|(p, t)| (format!("{root}/{p}"), t))
        .collect()
    }

    /// One change inside the workspace under `root`: a tag, the files it
    /// writes (relative to `root`) and those of them that need a card under
    /// the rules for a manifest outside the product root.
    type Change = (
        &'static str,
        Vec<(&'static str, &'static str)>,
        Vec<&'static str>,
    );

    /// Every build-script, proc-macro and target-table trigger, each in a
    /// package of its own (so the changes can also be made together).
    fn ws_changes() -> Vec<Change> {
        let one = |tag: &'static str, p: &'static str| -> Change {
            (tag, vec![(p, "// changed\n")], vec![p])
        };
        vec![
            one("script", "crates/a/build.rs"),
            one("pkg", "crates/a/src/lib.rs"),
            one("mod", "crates/a/gen.rs"),
            one("bdep", "crates/helper/src/lib.rs"),
            one("bdep2", "crates/util/src/lib.rs"),
            one("data", "data/table.txt"),
            one("pm", "crates/pm/src/lib.rs"),
            one("pmdep", "crates/pmcore/src/lib.rs"),
            one("pmdata", "data/pm.txt"),
            (
                "free",
                vec![("crates/free/src/lib.rs", "// changed\n")],
                vec![],
            ),
            (
                "newbuild",
                vec![
                    ("crates/n/Cargo.toml", "[package]\nname = \"n\"\n"),
                    ("crates/n/build.rs", "fn main() {}\n"),
                    ("crates/n/src/lib.rs", "// n\n"),
                ],
                vec![
                    "crates/n/Cargo.toml",
                    "crates/n/build.rs",
                    "crates/n/src/lib.rs",
                ],
            ),
            (
                "newpm",
                vec![
                    (
                        "crates/m/Cargo.toml",
                        "[package]\nname = \"m\"\n[lib]\nproc-macro = true\n",
                    ),
                    ("crates/m/src/lib.rs", "// m\n"),
                ],
                vec!["crates/m/Cargo.toml", "crates/m/src/lib.rs"],
            ),
            (
                "newpm-ctype",
                vec![
                    (
                        "crates/m2/Cargo.toml",
                        "[package]\nname = \"m2\"\n[lib]\ncrate-type = [\"proc-macro\"]\n",
                    ),
                    ("crates/m2/src/lib.rs", "// m2\n"),
                ],
                vec!["crates/m2/Cargo.toml", "crates/m2/src/lib.rs"],
            ),
            (
                "lib",
                vec![
                    (
                        "crates/t1/Cargo.toml",
                        "[package]\nname = \"t1\"\n[lib]\nname = \"x\"\n",
                    ),
                    ("crates/t1/src/lib.rs", "// t1\n"),
                ],
                vec!["crates/t1/Cargo.toml"],
            ),
            (
                "key",
                vec![
                    (
                        "crates/t2/Cargo.toml",
                        "[package]\nname = \"t2\"\nbuild = \"gen.rs\"\n",
                    ),
                    ("crates/t2/gen.rs", "fn main() {}\n"),
                ],
                vec!["crates/t2/Cargo.toml", "crates/t2/gen.rs"],
            ),
            (
                "bdeptable",
                vec![(
                    "crates/t3/Cargo.toml",
                    "[package]\nname = \"t3\"\n[build-dependencies]\nutil = { path = \"../util\" }\n",
                )],
                vec!["crates/t3/Cargo.toml"],
            ),
            (
                "switch",
                vec![(
                    "crates/t4/Cargo.toml",
                    "[package]\nname = \"t4\"\nautotests = false\n",
                )],
                vec!["crates/t4/Cargo.toml"],
            ),
            (
                "targets",
                vec![(
                    "crates/t5/Cargo.toml",
                    "[package]\nname = \"t5\"\n[[bin]]\nname = \"b\"\n[[test]]\nname = \"it\"\nharness = true\n",
                )],
                vec!["crates/t5/Cargo.toml"],
            ),
            (
                "buildfalse",
                vec![(
                    "crates/t6/Cargo.toml",
                    "[package]\nname = \"t6\"\nbuild = false\n",
                )],
                vec!["crates/t6/Cargo.toml"],
            ),
        ]
    }

    /// Make every change of `ws_changes` at once under `root`.
    fn all_changes(root: &str, tag: &str) -> (Vec<String>, Vec<String>) {
        let hits = case_in(tag, &ws_files(root), |d| {
            for (_, files, _) in ws_changes() {
                for (p, t) in files {
                    put(d, &format!("{root}/{p}"), t);
                }
            }
        });
        let mut carded: Vec<String> = ws_changes()
            .into_iter()
            .flat_map(|(_, _, carded)| carded)
            .map(|p| format!("{root}/{p}"))
            .collect();
        carded.sort();
        (hits, carded)
    }

    /// D-149: under the product root, build scripts, proc macros, what they
    /// reach inside the root, `build` keys, `[build-dependencies]` and
    /// target tables need no card, each alone and all together.
    #[test]
    fn product_build_scripts_and_proc_macros_need_no_card() {
        let root = protected::PRODUCT_ROOT;
        // Review S3: target tables and switches stay build keys.
        let kept = ["switch", "targets"];
        let mut all_kept = vec![];
        for (tag, files, carded) in ws_changes() {
            let h = case_in(&format!("prod-{tag}"), &ws_files(root), |d| {
                for (p, t) in &files {
                    put(d, &format!("{root}/{p}"), t);
                }
            });
            let want: Vec<String> = carded
                .iter()
                .filter(|_| kept.contains(&tag))
                .map(|p| format!("{root}/{p}"))
                .collect();
            assert_eq!(h, want, "{tag}");
            all_kept.extend(want);
        }
        let (h, carded) = all_changes(root, "prod-all");
        assert_eq!(h, all_kept);
        assert_eq!(
            h,
            ["t4", "t5"].map(|c| format!("{root}/crates/{c}/Cargo.toml"))
        );
        assert_eq!(carded.len(), 23);
        // A whole new product workspace (PR 2 of D-147).
        let h = case("prod-new", |d| {
            for (p, t) in ws_files(root) {
                put(d, &p, &t);
            }
        });
        assert!(h.is_empty(), "{h:?}");
        // Deleting a product build script, proc macro or manifest is free too.
        let h = case_in("prod-del", &ws_files(root), |d| {
            for p in [
                "crates/a/build.rs",
                "crates/pm/Cargo.toml",
                "crates/a/Cargo.toml",
            ] {
                std::fs::remove_file(d.join(format!("{root}/{p}"))).unwrap();
            }
        });
        assert!(h.is_empty(), "{h:?}");
    }

    /// S2: the exemption is the exact first path component. The same
    /// changes under a look-alike root, a deeper directory of the same
    /// name, a fixture or another letter case need a card exactly as under
    /// `crates/`.
    #[test]
    fn product_exemption_does_not_leak_to_look_alikes() {
        let root = protected::PRODUCT_ROOT;
        let upper = root.to_ascii_uppercase();
        let roots = [
            format!("{root}-evil"),
            format!("{root}x"),
            format!("x{root}"),
            format!("crates/{root}"),
            format!("crates/xtask/tests/fixtures/ws/{root}"),
            format!("x/{root}"),
            format!("F{}", &root[1..]),
            upper,
            "crates".to_string(),
        ];
        for (n, r) in roots.iter().enumerate() {
            let (h, carded) = all_changes(r, &format!("alike-{n}"));
            assert_eq!(h, carded, "{r}");
            assert_eq!(h.len(), 23, "{r}");
        }
        // Each trigger alone, under the closest look-alike.
        let r = &roots[0];
        assert_eq!(r, "flynnos-evil");
        for (tag, files, carded) in ws_changes() {
            let h = case_in(&format!("evil-{tag}"), &ws_files(r), |d| {
                for (p, t) in &files {
                    put(d, &format!("{r}/{p}"), t);
                }
            });
            let mut want: Vec<String> = carded.iter().map(|p| format!("{r}/{p}")).collect();
            want.sort();
            assert_eq!(h, want, "{tag}");
        }
    }

    /// Review B2, D-153: a custom test harness under the product root needs
    /// a card like anywhere else, with the whole build script scope.
    #[test]
    fn product_custom_harness_still_needs_a_card() {
        let root = protected::PRODUCT_ROOT;
        let f = |p: &str| format!("{root}/{p}");
        let mut base = ws_files(root);
        base.extend([
            (
                f("crates/h/Cargo.toml"),
                "[package]\nname = \"h\"\n[dependencies]\nhdep = { path = \"../hdep\" }\nutil = { workspace = true }\n[[test]]\nname = \"it\"\nharness = false\n".to_string(),
            ),
            (f("crates/h/src/lib.rs"), "// h\n".to_string()),
            (f("crates/h/tests/it.rs"), "fn main() {}\n".to_string()),
            (f("crates/hdep/Cargo.toml"), "[package]\nname = \"hdep\"\n".to_string()),
            (f("crates/hdep/src/lib.rs"), "// hdep\n".to_string()),
            // A gate package with a custom harness and a `workspace = true`
            // dependency that only the product workspace's table names.
            (
                "crates/g/Cargo.toml".to_string(),
                "[package]\nname = \"g\"\n[dependencies]\npmcore = { workspace = true }\n[lib]\nharness = false\n".to_string(),
            ),
            ("crates/g/src/lib.rs".to_string(), "// g\n".to_string()),
        ]);
        // The product workspace's table names util and pmcore.
        base[0]
            .1
            .push_str("pmcore = { path = \"crates/pmcore\" }\n");
        let one = |tag: &str, p: &str| {
            let p = f(p);
            let h = case_in(&format!("ph-{tag}"), &base, |d| put(d, &p, "// changed\n"));
            (h, p)
        };
        // The carded harness, its package, and what it depends on: by path
        // and through the product workspace's own dependency table.
        for (tag, p) in [
            ("it", "crates/h/tests/it.rs"),
            ("lib", "crates/h/src/lib.rs"),
            ("dep", "crates/hdep/src/lib.rs"),
            ("wsdep", "crates/util/src/lib.rs"),
        ] {
            let (h, p) = one(tag, p);
            assert_eq!(h, [p], "{tag}");
        }
        // The gate package's `workspace = true` is the repository root's
        // table, not the product's: pmcore is reached only by the product
        // proc macro, which is exempt.
        for (tag, p) in [
            ("gate-ws", "crates/pmcore/src/lib.rs"),
            ("free", "crates/free/src/lib.rs"),
        ] {
            let (h, _) = one(tag, p);
            assert!(h.is_empty(), "{tag}: {h:?}");
        }
        // Any change to the manifest of a package with a custom harness.
        let h = case_in("ph-manifest", &base, |d| {
            put(
                d,
                &f("crates/h/Cargo.toml"),
                "[package]\nname = \"h\"\n[[test]]\nname = \"it\"\nharness = false\n[[test]]\nname = \"more\"\nharness = false\n",
            )
        });
        assert_eq!(h, [f("crates/h/Cargo.toml")]);
        // Switching the harness back on is a change of the key.
        let h = case_in("ph-off", &base, |d| {
            put(d, &f("crates/h/Cargo.toml"), "[package]\nname = \"h\"\n")
        });
        assert_eq!(h, [f("crates/h/Cargo.toml")]);
        // A new custom harness, in every shape that is not `true`.
        for (tag, table) in [
            ("lib", "[lib]\nharness = false\n"),
            ("test", "[[test]]\nname = \"t\"\nharness = false\n"),
            ("bench", "[[bench]]\nname = \"b\"\nharness = false\n"),
            ("odd", "[[test]]\nname = \"t\"\nharness = \"no\"\n"),
        ] {
            let h = case_in(&format!("ph-new-{tag}"), &base, |d| {
                put(
                    d,
                    &f("crates/free/Cargo.toml"),
                    &format!("[package]\nname = \"free\"\n{table}"),
                );
                put(
                    d,
                    &f("crates/free/src/lib.rs"),
                    "#[cfg(test)]\nfn main() {}\n",
                );
                put(d, &f("crates/pmcore/src/lib.rs"), "// changed\n");
            });
            assert_eq!(
                h,
                [f("crates/free/Cargo.toml"), f("crates/free/src/lib.rs")],
                "{tag}"
            );
        }
        // `harness = true` is libtest: no scope, but the table is a build
        // key (review S3), so the manifest alone is carded.
        let h = case_in("ph-true", &base, |d| {
            put(
                d,
                &f("crates/free/Cargo.toml"),
                "[package]\nname = \"free\"\n[lib]\nharness = true\n",
            );
            put(d, &f("crates/free/src/lib.rs"), "// changed\n");
        });
        assert_eq!(h, [f("crates/free/Cargo.toml")]);
        // A manifest without `[package]` builds nothing, but its target
        // tables are build keys all the same.
        let h = case_in("ph-virtual", &base, |d| {
            put(
                d,
                &f("Cargo.toml"),
                "[workspace]\nmembers = [\"crates/*\"]\n[[test]]\nname = \"t\"\nharness = false\n",
            )
        });
        assert_eq!(h, [f("Cargo.toml")]);
    }

    /// D-153: a product build script that names a link argument needs a
    /// card when it changes; so does a manifest whose `build` key starts or
    /// stops naming such a script. Nothing else of the package does.
    #[test]
    fn product_link_arg_build_script_needs_a_card() {
        let root = protected::PRODUCT_ROOT;
        let f = |p: &str| format!("{root}/{p}");
        // A new product crate whose build script emits a link argument, in
        // each spelling.
        for (n, line) in [
            "println!(\"cargo::rustc-link-arg=-nostartfiles\");",
            "println!(\"cargo:rustc-link-arg=-nostartfiles\");",
            "println!(\"cargo::rustc-link-arg-tests=-Wl,--wrap=main\");",
            "println!(\"cargo:rustc-link-arg-bins=-Tlink.x\");",
            "println!(\"cargo:rustc-cdylib-link-arg=-s\");",
            "println!(\"cargo::{}=-s\", \"rustc-link-arg\");",
        ]
        .iter()
        .enumerate()
        {
            let h = case_in(&format!("la-new-{n}"), &ws_files(root), |d| {
                put(d, &f("crates/l/Cargo.toml"), "[package]\nname = \"l\"\n");
                put(
                    d,
                    &f("crates/l/build.rs"),
                    &format!("fn main() {{ {line} }}\n"),
                );
                put(d, &f("crates/l/src/lib.rs"), "// l\n");
            });
            assert_eq!(
                h,
                [f("crates/l/Cargo.toml"), f("crates/l/build.rs")],
                "{line}"
            );
        }
        // Other link directives are not this rule.
        let h = case_in("la-lib", &ws_files(root), |d| {
            put(d, &f("crates/l/Cargo.toml"), "[package]\nname = \"l\"\n");
            put(
                d,
                &f("crates/l/build.rs"),
                "fn main() { println!(\"cargo::rustc-link-lib=static=x\"); println!(\"cargo::rustc-link-search=native=y\"); }\n",
            );
        });
        assert!(h.is_empty(), "{h:?}");
        // An existing script gains the directive: the script alone, even
        // when the rest of the package changes with it.
        let h = case_in("la-gain", &ws_files(root), |d| {
            put(
                d,
                &f("crates/a/build.rs"),
                "fn main() { println!(\"cargo::rustc-link-arg=-s\"); }\n",
            );
            put(d, &f("crates/a/src/lib.rs"), "// changed\n");
            put(d, &f("crates/a/gen.rs"), "// changed\n");
        });
        assert_eq!(h, [f("crates/a/build.rs")]);
        // A manifest edited in the same change is listed with it: "a build
        // script of this manifest names a link argument" changed.
        let h = case_in("la-gain-manifest", &ws_files(root), |d| {
            put(
                d,
                &f("crates/a/build.rs"),
                "fn main() { println!(\"cargo::rustc-link-arg=-s\"); }\n",
            );
            put(
                d,
                &f("crates/a/Cargo.toml"),
                "[package]\nname = \"a\"\nversion = \"0.2.0\"\n",
            );
        });
        assert_eq!(h, [f("crates/a/Cargo.toml"), f("crates/a/build.rs")]);
        // The text in a file that is no build script is free.
        let h = case_in("la-text", &ws_files(root), |d| {
            put(
                d,
                &f("crates/a/src/lib.rs"),
                "// cargo::rustc-link-arg=-s\n",
            );
            put(
                d,
                &f("crates/free/notes.rs"),
                "// cargo::rustc-link-arg=-s\n",
            );
        });
        assert!(h.is_empty(), "{h:?}");

        // Base: `a`'s script already emits one (carded when it was added),
        // and `free` holds a file with the directive that is no script yet.
        let mut base = ws_files(root);
        for (p, t) in base.iter_mut() {
            if *p == f("crates/a/build.rs") {
                *t = "fn main() { println!(\"cargo::rustc-link-arg=-s\"); }\n".to_string();
            }
        }
        base.push((
            f("crates/free/link.txt"),
            "fn main() { println!(\"cargo:rustc-link-arg=-nostartfiles\"); }\n".to_string(),
        ));
        base.push((f("crates/free/plain.txt"), "fn main() {}\n".to_string()));
        // Dropping the directive, or changing the script around it.
        for (tag, text) in [
            ("drop", "fn main() {}\n"),
            (
                "edit",
                "fn main() { println!(\"cargo::rustc-link-arg=-nostartfiles\"); }\n",
            ),
        ] {
            let h = case_in(&format!("la-{tag}"), &base, |d| {
                put(d, &f("crates/a/build.rs"), text)
            });
            assert_eq!(h, [f("crates/a/build.rs")], "{tag}");
        }
        let h = case_in("la-del", &base, |d| {
            std::fs::remove_file(d.join(f("crates/a/build.rs"))).unwrap()
        });
        assert_eq!(h, [f("crates/a/build.rs")]);
        // The rest of that package stays free (only the script is carded).
        let h = case_in("la-rest", &base, |d| {
            put(d, &f("crates/a/src/lib.rs"), "// changed\n");
            put(d, &f("crates/a/gen.rs"), "// changed\n");
            put(d, &f("data/table.txt"), "changed\n");
            put(d, &f("crates/helper/src/lib.rs"), "// changed\n");
        });
        assert!(h.is_empty(), "{h:?}");
        // The `build` key pointed at an unchanged file that names a link
        // argument: the manifest. At a file that names none: free.
        let h = case_in("la-point", &base, |d| {
            put(
                d,
                &f("crates/free/Cargo.toml"),
                "[package]\nname = \"free\"\nbuild = \"link.txt\"\n",
            )
        });
        assert_eq!(h, [f("crates/free/Cargo.toml")]);
        let h = case_in("la-point-plain", &base, |d| {
            put(
                d,
                &f("crates/free/Cargo.toml"),
                "[package]\nname = \"free\"\nbuild = \"plain.txt\"\n",
            )
        });
        assert!(h.is_empty(), "{h:?}");
        // And pointed away from a script that names one.
        let h = case_in("la-unpoint", &base, |d| {
            put(
                d,
                &f("crates/a/Cargo.toml"),
                "[package]\nname = \"a\"\nbuild = false\n",
            )
        });
        assert_eq!(h, [f("crates/a/Cargo.toml")]);
        // A manifest edit that leaves the fact alone is free.
        let h = case_in("la-same", &base, |d| {
            put(
                d,
                &f("crates/a/Cargo.toml"),
                "[package]\nname = \"a\"\nversion = \"0.2.0\"\n",
            )
        });
        assert!(h.is_empty(), "{h:?}");

        assert!(names_link_arg(b"cargo::rustc-link-arg=-s"));
        assert!(names_link_arg(b"cargo:rustc-link-arg-bin=x=-s"));
        assert!(names_link_arg(b"x rustc-cdylib-link-arg y"));
        assert!(names_link_arg(b"\xff rustc-link-arg \xfe"));
        for no in [
            &b"cargo::rustc-link-lib=x"[..],
            b"rustc-link-ar",
            b"rustc-cdylib-link",
            b"RUSTC-LINK-ARG",
            b"rustc_link_arg",
            b"",
        ] {
            assert!(!names_link_arg(no), "{:?}", String::from_utf8_lossy(no));
        }
    }

    /// S2: what a manifest outside the product root reaches is never
    /// dropped, also when it lies inside the product root.
    #[test]
    fn gate_reach_into_the_product_root_is_kept() {
        let root = protected::PRODUCT_ROOT;
        let f = |p: &str| format!("{root}/{p}");
        let mut base = ws_files(root);
        // helper reaches util through the product workspace's table here.
        for (p, t) in base.iter_mut() {
            if *p == f("crates/helper/Cargo.toml") {
                *t = "[package]\nname = \"helper\"\n[dependencies]\nutil = { workspace = true }\n"
                    .to_string();
            }
        }
        base.extend([
            // A gate build script: a build dependency on a product crate,
            // and a product data file named in the script.
            (
                "crates/g/Cargo.toml".to_string(),
                format!("[package]\nname = \"g\"\n[build-dependencies]\nhelper = {{ path = \"../../{root}/crates/helper\" }}\n"),
            ),
            (
                "crates/g/build.rs".to_string(),
                format!("fn main() {{ let _ = include_str!(\"../../{root}/data/gate.txt\"); }}\n"),
            ),
            (f("data/gate.txt"), "g\n".to_string()),
            // A gate manifest whose build script is a product file.
            (
                "crates/gs/Cargo.toml".to_string(),
                format!("[package]\nname = \"gs\"\nbuild = \"../../{root}/crates/free/gen.rs\"\n"),
            ),
            (f("crates/free/gen.rs"), "fn main() {}\n".to_string()),
            // A gate proc macro that names a product file and depends on a
            // product crate.
            (
                "crates/gpm/Cargo.toml".to_string(),
                format!("[package]\nname = \"gpm\"\n[lib]\nproc-macro = true\n[dependencies]\npmcore = {{ path = \"../../{root}/crates/pmcore\" }}\n"),
            ),
            (
                "crates/gpm/src/lib.rs".to_string(),
                format!("const T: &str = include_str!(\"../../../{root}/data/gpm.txt\");\n"),
            ),
            (f("data/gpm.txt"), "p\n".to_string()),
        ]);
        for (tag, p) in [
            ("bdep", "crates/helper/src/lib.rs"),
            ("bdep-manifest", "crates/helper/Cargo.toml"),
            ("bdep-ws", "crates/util/src/lib.rs"),
            ("data", "data/gate.txt"),
            ("script", "crates/free/gen.rs"),
            ("pm-dep", "crates/pmcore/src/lib.rs"),
            ("pm-data", "data/gpm.txt"),
        ] {
            let p = f(p);
            let h = case_in(&format!("gr-{tag}"), &base, |d| put(d, &p, "// changed\n"));
            assert_eq!(h, [p], "{tag}");
        }
        // What only product build scripts and proc macros reach stays free.
        let h = case_in("gr-free", &base, |d| {
            for p in [
                "crates/a/build.rs",
                "crates/a/src/lib.rs",
                "data/table.txt",
                "data/pm.txt",
                "crates/pm/src/lib.rs",
                "crates/free/src/lib.rs",
            ] {
                put(d, &f(p), "// changed\n");
            }
        });
        assert!(h.is_empty(), "{h:?}");
    }

    /// The exemption ends at the product root: what a product build script
    /// or proc macro reaches outside it, and a product build script that
    /// lies outside it, need a card as before.
    #[test]
    fn product_reach_outside_the_product_root_is_kept() {
        let root = protected::PRODUCT_ROOT;
        let f = |p: &str| format!("{root}/{p}");
        let mut base = ws_files(root);
        base.extend([
            (
                f("crates/o/Cargo.toml"),
                "[package]\nname = \"o\"\nbuild = \"../../../tools-shared/x.rs\"\n[build-dependencies]\noh = { path = \"../../../crates/oh\" }\n".to_string(),
            ),
            (f("crates/o/src/lib.rs"), "// o\n".to_string()),
            (
                "tools-shared/x.rs".to_string(),
                "fn main() { let _ = include_str!(\"../data/out.txt\"); }\n".to_string(),
            ),
            ("data/out.txt".to_string(), "o\n".to_string()),
            ("data/other.txt".to_string(), "o\n".to_string()),
            ("crates/oh/Cargo.toml".to_string(), "[package]\nname = \"oh\"\n".to_string()),
            ("crates/oh/src/lib.rs".to_string(), "// oh\n".to_string()),
            (
                f("crates/opm/Cargo.toml"),
                "[package]\nname = \"opm\"\n[lib]\nproc-macro = true\n".to_string(),
            ),
            (
                f("crates/opm/src/lib.rs"),
                "const T: &str = include_str!(\"../../../../docs/opm.md\");\n".to_string(),
            ),
            ("docs/opm.md".to_string(), "doc\n".to_string()),
        ]);
        for p in [
            "tools-shared/x.rs",
            "data/out.txt",
            "crates/oh/src/lib.rs",
            "docs/opm.md",
        ] {
            let h = case_in("po-out", &base, |d| put(d, p, "// changed\n"));
            assert_eq!(h, [p]);
        }
        // Inside the root the same packages are free, and so is an outside
        // file nothing names.
        let h = case_in("po-in", &base, |d| {
            put(d, &f("crates/o/src/lib.rs"), "// changed\n");
            put(d, &f("crates/o/Cargo.toml"), "[package]\nname = \"o\"\n");
            put(d, &f("crates/opm/src/lib.rs"), "// changed\n");
            put(d, "data/other.txt", "changed\n");
        });
        assert!(h.is_empty(), "{h:?}");
    }

    /// A product manifest that cannot be parsed counts as changed whenever
    /// its bytes changed (it could hide a custom harness).
    #[test]
    fn unparseable_product_manifest_fails_closed() {
        let root = protected::PRODUCT_ROOT;
        let p = format!("{root}/crates/free/Cargo.toml");
        let h = case_in("pu-bad", &ws_files(root), |d| {
            put(d, &p, "[package\nname = ")
        });
        assert_eq!(h, [p.as_str()]);
        let i = info(&p, b"[package\nname = ");
        assert_eq!(i.key, "unparseable:[package\nname = ");
        assert!(i.product && !i.custom_harness && i.scripts.is_empty());
    }

    /// Design note v4: the product key keeps exactly the target keys that
    /// switch tests off or redirect a target, and the target switches when
    /// not `true`; build keys, build dependencies, proc macros (both
    /// spellings) and every other target key are dropped. A look-alike
    /// path keeps the full key.
    #[test]
    fn product_manifest_key() {
        let root = protected::PRODUCT_ROOT;
        let at = format!("{root}/crates/k/Cargo.toml");
        let key = |t: &str| info(&at, t.as_bytes()).key;
        let none = "product;targets=lib=absent;bin=absent;test=absent;bench=absent;example=absent;package.autolib=absent;package.autobins=absent;package.autotests=absent;package.autobenches=absent;package.autoexamples=absent";
        assert_eq!(key(""), none);
        assert_eq!(key("[package]\nname = \"k\"\n"), none);
        // Free: build keys, build dependencies, proc macros in both
        // spellings, and every target key off the list, in every table.
        let text = "[package]\nname = \"k\"\nbuild = \"gen.rs\"\n[lib]\nproc-macro = true\n[build-dependencies]\nh = { path = \"../h\" }\n[target.x.build_dependencies]\ng = { path = \"../g\" }\n";
        assert_eq!(key(text), none);
        for t in ["lib", "bin", "test", "bench", "example"] {
            let (open, close) = if t == "lib" {
                ("[lib]", "")
            } else {
                ("[[", "]]")
            };
            let head = if t == "lib" {
                open.to_string()
            } else {
                format!("{open}{t}{close}")
            };
            for free in [
                "name = \"x\"",
                "edition = \"2021\"",
                "crate-type = [\"cdylib\"]",
                "crate-type = [\"proc-macro\"]",
                "crate_type = [\"proc_macro\"]",
                "proc-macro = true",
                "proc_macro = true",
                "plugin = false",
                "unknown-key = 1",
            ] {
                assert_eq!(key(&format!("{head}\n{free}\n")), none, "{head} {free}");
            }
            // Carded: each listed key, both values, in every table.
            for kept in PRODUCT_TARGET_KEYS {
                for v in ["false", "true", "[\"f\"]", "\"x.rs\""] {
                    let k = key(&format!("{head}\n{kept} = {v}\nname = \"x\"\n"));
                    assert_ne!(k, none, "{head} {kept} = {v}");
                    // The free keys beside it are not part of the key.
                    assert_eq!(k, key(&format!("{head}\n{kept} = {v}\n")), "{head} {kept}");
                }
            }
        }
        assert_eq!(
            key("[[test]]\nname = \"t\"\nharness = false\nedition = \"2021\"\n"),
            none.replacen("test=absent", "test=[{ harness = false }]", 1)
        );
        // `[[test]]` entries that set no listed key are left out; the
        // others keep their order.
        assert_eq!(
            key(
                "[[test]]\nname = \"a\"\n[[test]]\nname = \"b\"\npath = \"t/b.rs\"\n[[test]]\nname = \"c\"\n"
            ),
            none.replacen("test=absent", "test=[{ path = \"t/b.rs\" }]", 1)
        );
        assert_ne!(
            key("[[test]]\npath = \"a.rs\"\n[[test]]\ntest = false\n"),
            key("[[test]]\ntest = false\n[[test]]\npath = \"a.rs\"\n")
        );
        // Another shape than a table is kept whole.
        assert_eq!(key("lib = 1\n"), none.replacen("lib=absent", "lib=1", 1));
        assert_eq!(
            key("test = [1]\n"),
            none.replacen("test=absent", "test=[1]", 1)
        );
        // Switches: carded when set to anything but `true`.
        for sw in TARGET_SWITCHES {
            assert_eq!(key(&format!("[package]\n{sw} = true\n")), none, "{sw}");
            assert_eq!(
                key(&format!("[package]\n{sw} = false\n")),
                none.replacen(
                    &format!("package.{sw}=absent"),
                    &format!("package.{sw}=false"),
                    1
                ),
                "{sw}"
            );
            assert_eq!(
                key(&format!("[package]\n{sw} = \"no\"\n")),
                none.replacen(
                    &format!("package.{sw}=absent"),
                    &format!("package.{sw}=\"no\""),
                    1
                ),
                "{sw}"
            );
        }
        // The facts the reach uses are read as anywhere else.
        let p = info(&at, text.as_bytes());
        assert!(p.product);
        assert_eq!(p.scripts, [format!("{root}/crates/k/gen.rs")]);
        assert!(p.is_package && p.proc_macro && !p.custom_harness);
        assert!(info(&at, b"[package]\n[lib]\ncrate-type = [\"proc-macro\"]\n").proc_macro);
        assert_eq!(
            p.build_deps,
            [
                Dep::Path(format!("{root}/crates/h")),
                Dep::Path(format!("{root}/crates/g"))
            ]
        );
        // A look-alike path keeps the whole key.
        let gate = info("crates/k/Cargo.toml", text.as_bytes());
        assert!(!gate.product);
        assert!(
            gate.key
                .starts_with("package=\"gen.rs\";workspace.package=absent;build-dependencies="),
            "{}",
            gate.key
        );
        for look_alike in [
            format!("{root}-evil/crates/k/Cargo.toml"),
            format!("{root}x/Cargo.toml"),
            format!("crates/{root}/Cargo.toml"),
            format!("crates/xtask/tests/fixtures/ws/{root}/Cargo.toml"),
            format!("{}/crates/k/Cargo.toml", root.to_ascii_uppercase()),
        ] {
            let i = info(&look_alike, text.as_bytes());
            assert!(!i.product, "{look_alike}");
            assert_eq!(i.key, gate.key, "{look_alike}");
            // Off the product root, a target name is a build key as before.
            assert_ne!(
                info(&look_alike, b"[lib]\nname = \"x\"\n").key,
                info(&look_alike, b"").key,
                "{look_alike}"
            );
        }
        // The harness scope needs a `[package]`, as anywhere.
        assert!(info(&at, b"[package]\n[[test]]\nname = \"t\"\nharness = false\n").custom_harness);
        assert!(!info(&at, b"[[test]]\nname = \"t\"\nharness = false\n").custom_harness);
    }

    /// Design note v4, through `hits`: each listed target key and each
    /// switch set to false cards the product manifest; a target name,
    /// edition or crate type (proc macro in both spellings) does not.
    #[test]
    fn product_target_keys_through_hits() {
        let root = protected::PRODUCT_ROOT;
        let f = |p: &str| format!("{root}/{p}");
        let mut base = ws_files(root);
        base.push((
            f("crates/free/Cargo.toml"),
            "[package]\nname = \"free\"\n[lib]\nname = \"free\"\n".to_string(),
        ));
        base.retain(|(p, t)| !(p == &f("crates/free/Cargo.toml") && !t.contains("[lib]")));
        let edit = |tag: &str, extra: &str| {
            let text = format!("[package]\nname = \"free\"\n{extra}");
            case_in(&format!("ptk-{tag}"), &base, |d| {
                put(d, &f("crates/free/Cargo.toml"), &text);
                put(d, &f("crates/free/src/lib.rs"), "// changed\n");
            })
        };
        let carded = [f("crates/free/Cargo.toml")];
        for (n, extra) in [
            "[lib]\nname = \"free\"\nharness = true\n",
            "[lib]\nname = \"free\"\ntest = false\n",
            "[lib]\nname = \"free\"\ndoctest = false\n",
            "[lib]\nname = \"free\"\nbench = false\n",
            "[lib]\nname = \"free\"\nrequired-features = [\"x\"]\n",
            "[lib]\nname = \"free\"\npath = \"src/other.rs\"\n",
            "[[test]]\nname = \"t\"\npath = \"tests/t.rs\"\n",
            "[[bin]]\nname = \"b\"\ntest = false\n",
            "autolib = false\n[lib]\nname = \"free\"\n",
            "autotests = false\n[lib]\nname = \"free\"\n",
            "autobenches = false\n[lib]\nname = \"free\"\n",
            "autoexamples = false\n[lib]\nname = \"free\"\n",
            "autobins = false\n[lib]\nname = \"free\"\n",
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(edit(&format!("c{n}"), extra), carded, "{extra}");
        }
        for (n, extra) in [
            "[lib]\nname = \"other\"\n",
            "",
            "[lib]\nname = \"free\"\nedition = \"2021\"\n",
            "[lib]\nname = \"free\"\ncrate-type = [\"rlib\", \"cdylib\"]\n",
            "[lib]\nname = \"free\"\nproc-macro = true\n",
            "[lib]\nname = \"free\"\ncrate-type = [\"proc-macro\"]\n",
            "[[test]]\nname = \"t\"\n[[bin]]\nname = \"b\"\n[[example]]\nname = \"e\"\n",
            "autolib = true\nautotests = true\n[lib]\nname = \"free\"\n",
        ]
        .iter()
        .enumerate()
        {
            let h = edit(&format!("f{n}"), extra);
            assert!(h.is_empty(), "{extra}: {h:?}");
        }
        // The same edits outside the product root are carded, as before.
        let gate: Vec<(String, String)> = base
            .iter()
            .map(|(p, t)| (p.replacen(&format!("{root}/"), "crates/ws/", 1), t.clone()))
            .collect();
        for (n, extra) in [
            "[lib]\nname = \"other\"\n",
            "[lib]\nname = \"free\"\ncrate-type = [\"proc-macro\"]\n",
        ]
        .iter()
        .enumerate()
        {
            let text = format!("[package]\nname = \"free\"\n{extra}");
            let h = case_in(&format!("ptk-gate{n}"), &gate, |d| {
                put(d, "crates/ws/crates/free/Cargo.toml", &text)
            });
            assert_eq!(h, ["crates/ws/crates/free/Cargo.toml"], "{extra}");
        }
    }

    /// Judge round 1: every path-like word, literal or not; no word whose
    /// last segment is only dots or slashes.
    #[test]
    fn path_words_split_on_code_punctuation() {
        let src = "let a = include_str!(\"../../data/t.txt\"); // see docs/x.md\nf(r#\"raw/p\"#, 'c', `q`) [..] {/} x.join(\"..\") 0..n a+b@c.d";
        assert_eq!(
            path_words(src),
            [
                "let",
                "a",
                "include_str!",
                "../../data/t.txt",
                "see",
                "docs/x.md",
                "f",
                "r#",
                "raw/p",
                "c",
                "q",
                "x.join",
                "0..n",
                "a+b@c.d"
            ]
        );
        assert!(path_words(".. ../.. / ./ a/.. \t\n").is_empty());
        assert_eq!(path_words("dir/ x/y/"), ["dir/", "x/y/"]);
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
