//! `xtask tcb`: the trusted computing base of the verdict (D-078, issue #55).
//!
//! `locks/tcb.lock` lists EVERY file that can turn a red verdict green: a
//! list, never a count (D-009 #8). This module derives that list mechanically
//! from the tree, so a change to the verdict path cannot hide from it:
//!
//! 1. Roots. Every workflow that names the required status check `ci-ok`
//!    (the judge that posts it, SAILER that merges on it), plus the explicit
//!    entries of `locks/tcb.roots` (reviewed, each with a reason).
//! 2. Text nodes (workflows, composite actions, shell scripts, Dockerfiles;
//!    comments ignored). From each: `uses: ./...` (a local action brings its
//!    whole directory), `workflow_run` trigger names, any token that names a
//!    tracked file (or a multi-component directory) by path, a workflow named
//!    by its file name (`.../workflows/attest.yml/runs`), `xtask <subcommand>`
//!    invocations, and workspace crates named as whole words (`-p x`,
//!    `$J/x`, `packages: x y`). `locks/` is always read whole. A pin that is
//!    produced by a workflow (`locks/toolbox.lock` <- toolbox.yml building
//!    `toolbox/Dockerfile`) pulls in that producer.
//! 3. Crates. A crate brings its manifest, build script and path
//!    dependencies (dev-dependencies are tests, not verdict code), the root
//!    manifests and `Cargo.lock`. For `xtask` only the modules the reached
//!    subcommands call: main.rs, then the match arm of each reached
//!    subcommand, helper functions it calls, the modules it names (`m::` or an
//!    imported item), and sibling modules those modules name in turn. Any
//!    other crate in the closure counts whole (every non-test module reached
//!    from its roots by `mod x;`).
//! 4. Rust sources are walked as syntax (`syn`), dropping `#[cfg(test)]`
//!    items. Their string literals that name a tracked file, `include_str!`,
//!    `include_bytes!`, `include!` and `#[path]` arguments are edges too.
//!
//! Excluded on purpose: `*.md`; `zoo/entries/` and `zoo/setup/` (the
//! yardstick the TCB is tested against; `xtask zoo-diff` keeps it
//! append-only); test code. Over-approximation is the safe direction: a file
//! in the lock that is not strictly needed costs a zoo entry, a missing file
//! is a hole.
//!
//! `xtask tcb` rewrites the lock. `xtask tcb --check` fails when a reached
//! file is missing from the lock, the lock names a file that no longer exists,
//! a lock file is not in `locks/protected-paths.txt`, a reached or listed
//! file is under the product root (rule `product-in-tcb`, D-147), or a lock file has no
//! zoo entry: neither its own `tcb-*` entry nor the table-driven entry
//! (`TABLE_ID`, run by RINZLER once per listed file). `xtask tcb --zoo`
//! writes the missing per-file entries (append-only, never overwrites);
//! `--zoo --table` writes the table-driven entry. `xtask tcb --explain` prints why each file
//! is in.

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use yaml_rust2::{Yaml, YamlLoader};

pub const LOCK: &str = "locks/tcb.lock";
pub const ROOTS: &str = "locks/tcb.roots";
const WORKFLOWS: &str = ".github/workflows/";
const ACTIONS: &str = ".github/actions/";
const XTASK_MAIN: &str = "crates/xtask/src/main.rs";
/// The required check the verdict is posted as (`locks/ruleset-baseline.json`).
const VERDICT_CHECK: &str = "ci-ok";
/// Always read by the judge (toolchain pin and the dependency graph).
const ALWAYS: [&str; 3] = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"];
/// `(pin, text a producing workflow contains, directory it builds)`: the
/// workflow that builds the image whose digest `locks/toolbox.lock` pins.
const PRODUCERS: [(&str, &str, &str); 1] = [("locks/toolbox.lock", "context: toolbox", "toolbox")];
/// Upper bound on fixpoint rounds (a real tree settles in a handful).
const ROUNDS: usize = 64;
const MAX_TEXT: u64 = 4_194_304;
/// The rule guard-check refuses an uncarded protected change under (new
/// zoo entries name a stable rule id: zoo-diff refuses `expect_message`).
const ZOO_EXPECT: &str = "no-guard-card";

// ---------------------------------------------------------------------------
// The tree
// ---------------------------------------------------------------------------

/// The repository as data: which paths exist, their text, and their git mode.
#[derive(Debug, Default, Clone)]
pub struct Tree {
    present: BTreeSet<String>,
    text: BTreeMap<String, String>,
    modes: BTreeMap<String, String>,
}

impl Tree {
    /// In-memory tree for tests. Mode defaults to 100644.
    #[cfg(test)]
    pub fn from_files(files: &[(&str, &str)]) -> Tree {
        let mut t = Tree::default();
        for (p, c) in files {
            t.present.insert(p.to_string());
            t.text.insert(p.to_string(), c.to_string());
        }
        t
    }

    /// Reads `root`: `git ls-files` (tracked and new, not ignored) in a git
    /// work tree, else a directory walk without `.git` and `target`.
    pub fn load(root: &Path) -> Result<Tree, String> {
        let mut t = Tree::default();
        let listed = if root.join(".git").exists() {
            git_list(root)?
        } else {
            walk(root)?
        };
        for (path, mode) in listed {
            if !safe_rel(&path) {
                return Err(format!("unsafe path in the tree: {path:?}"));
            }
            let full = root.join(&path);
            let Ok(meta) = std::fs::symlink_metadata(&full) else {
                continue; // listed but deleted in the work tree
            };
            if !meta.is_file() {
                continue;
            }
            t.present.insert(path.clone());
            t.modes.insert(path.clone(), mode);
            if meta.len() <= MAX_TEXT
                && let Ok(s) = std::fs::read_to_string(&full)
            {
                t.text.insert(path, s);
            }
        }
        Ok(t)
    }

    fn has(&self, p: &str) -> bool {
        self.present.contains(p)
    }

    fn text(&self, p: &str) -> Option<&str> {
        self.text.get(p).map(String::as_str)
    }

    fn under<'a>(&'a self, dir: &'a str) -> impl Iterator<Item = &'a String> {
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        self.present.iter().filter(move |p| p.starts_with(&prefix))
    }

    fn is_dir(&self, d: &str) -> bool {
        self.under(d).next().is_some()
    }

    fn mode(&self, p: &str) -> &str {
        self.modes.get(p).map(String::as_str).unwrap_or("100644")
    }
}

fn safe_rel(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.contains(['\\', '\n', '\r'])
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

fn git_list(root: &Path) -> Result<Vec<(String, String)>, String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-s", "-z"])
        .output()
        .map_err(|e| format!("git ls-files: {e}"))?;
    if !out.status.success() {
        return Err("git ls-files failed".into());
    }
    let mut v = vec![];
    for rec in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let s = std::str::from_utf8(rec).map_err(|_| "git path is not UTF-8".to_string())?;
        let (meta, path) = s.split_once('\t').ok_or("bad git ls-files line")?;
        let mode = meta.split(' ').next().unwrap_or("100644");
        v.push((path.to_string(), mode.to_string()));
    }
    // New files not yet added (a work tree being edited); never ignored ones.
    let new = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--others", "--exclude-standard"])
        .output()
        .map_err(|e| format!("git ls-files: {e}"))?;
    if !new.status.success() {
        return Err("git ls-files --others failed".into());
    }
    for rec in new.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let path = std::str::from_utf8(rec).map_err(|_| "git path is not UTF-8".to_string())?;
        v.push((path.to_string(), "100644".to_string()));
    }
    Ok(v)
}

fn walk(root: &Path) -> Result<Vec<(String, String)>, String> {
    let mut out = vec![];
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let rd = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for e in rd {
            let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
            let name = e
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF-8 file name".to_string())?;
            if rel.is_empty() && (name == ".git" || name == "target") {
                continue;
            }
            let path = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let ty = e.file_type().map_err(|e| format!("{path}: {e}"))?;
            if ty.is_dir() {
                stack.push((e.path(), path));
            } else if ty.is_file() {
                out.push((path, walked_mode(&e)));
            }
        }
    }
    Ok(out)
}

/// The git mode a walked file would have (the executable bit, where there is one).
fn walked_mode(e: &std::fs::DirEntry) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = e.metadata()
            && m.permissions().mode() & 0o111 != 0
        {
            return "100755".into();
        }
    }
    let _ = e;
    "100644".into()
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// Collapses `.` and `..` segments (a `..` above the root is dropped).
fn normalize(p: &str) -> String {
    let mut out: Vec<&str> = vec![];
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out.join("/")
}

fn dirname(p: &str) -> &str {
    p.rsplit_once('/').map_or("", |(d, _)| d)
}

fn join(dir: &str, rel: &str) -> String {
    if dir.is_empty() {
        normalize(rel)
    } else {
        normalize(&format!("{dir}/{rel}"))
    }
}

fn excluded(p: &str) -> bool {
    p.ends_with(".md") || p.starts_with("zoo/entries/") || p.starts_with("zoo/setup/")
}

fn is_script(p: &str) -> bool {
    let name = p.rsplit('/').next().unwrap_or(p);
    ((p.starts_with(WORKFLOWS) || p.starts_with(ACTIONS))
        && (p.ends_with(".yml") || p.ends_with(".yaml")))
        || p.ends_with(".sh")
        || name == "Dockerfile"
        || name.starts_with("Dockerfile.")
}

/// Lines that are not whole-line comments, with `\` continuations joined.
fn code_lines(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    for l in text.lines() {
        if l.trim_start().starts_with('#') {
            continue;
        }
        if let Some(head) = l.strip_suffix('\\') {
            cur.push_str(head);
            cur.push(' ');
        } else {
            cur.push_str(l);
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn path_tokens(line: &str) -> impl Iterator<Item = &str> {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || "_./-".contains(c)))
        .map(|t| t.trim_end_matches(['.', '/']))
        .filter(|t| !t.is_empty())
}

fn contains_word(text: &str, word: &str) -> bool {
    let ok =
        |c: Option<char>| c.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    text.match_indices(word).any(|(i, _)| {
        ok(text[..i].chars().next_back()) && ok(text[i + word.len()..].chars().next())
    })
}

// ---------------------------------------------------------------------------
// Rust sources as syntax
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Debug)]
struct Scan {
    /// String literals.
    lits: BTreeSet<String>,
    /// String literals inside `include_str!`/`include_bytes!`/`include!`.
    includes: BTreeSet<String>,
    /// Identifiers followed by `::`.
    prefixes: BTreeSet<String>,
    idents: BTreeSet<String>,
}

impl Scan {
    fn merge(&mut self, o: &Scan) {
        self.lits.extend(o.lits.iter().cloned());
        self.includes.extend(o.includes.iter().cloned());
        self.prefixes.extend(o.prefixes.iter().cloned());
        self.idents.extend(o.idents.iter().cloned());
    }
}

fn is_punct(t: Option<&TokenTree>, c: char) -> bool {
    matches!(t, Some(TokenTree::Punct(p)) if p.as_char() == c)
}

fn lit_value(l: &proc_macro2::Literal) -> Option<String> {
    let r = l.to_string();
    if r.starts_with('"') || r.starts_with("r\"") || r.starts_with("r#") {
        syn::parse_str::<syn::LitStr>(&r).ok().map(|s| s.value())
    } else {
        None
    }
}

fn all_lits(ts: TokenStream, out: &mut BTreeSet<String>) {
    for t in ts {
        match t {
            TokenTree::Group(g) => all_lits(g.stream(), out),
            TokenTree::Literal(l) => out.extend(lit_value(&l)),
            _ => {}
        }
    }
}

fn scan_tokens(ts: TokenStream, out: &mut Scan) {
    let toks: Vec<TokenTree> = ts.into_iter().collect();
    for (i, t) in toks.iter().enumerate() {
        match t {
            TokenTree::Group(g) => scan_tokens(g.stream(), out),
            TokenTree::Literal(l) => out.lits.extend(lit_value(l)),
            TokenTree::Ident(id) => {
                let s = id.to_string();
                if is_punct(toks.get(i + 1), ':') && is_punct(toks.get(i + 2), ':') {
                    out.prefixes.insert(s.clone());
                }
                if matches!(s.as_str(), "include_str" | "include_bytes" | "include")
                    && is_punct(toks.get(i + 1), '!')
                    && let Some(TokenTree::Group(g)) = toks.get(i + 2)
                {
                    all_lits(g.stream(), &mut out.includes);
                }
                out.idents.insert(s);
            }
            TokenTree::Punct(_) => {}
        }
    }
}

fn scan_of<T: ToTokens>(x: &T) -> Scan {
    let mut s = Scan::default();
    scan_tokens(x.to_token_stream(), &mut s);
    s
}

/// `#[cfg(test)]` (and `cfg(all(test, ..))`), but not `cfg(not(test))`.
fn cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        if !a.path().is_ident("cfg") {
            return false;
        }
        let s = scan_of(&a.meta);
        s.idents.contains("test") && !s.idents.contains("not")
    })
}

#[derive(Debug, Clone)]
struct ModDecl {
    name: String,
    path: Option<String>,
    /// Inline modules this declaration sits inside.
    inline: Vec<String>,
}

#[derive(Debug, Default, Clone)]
struct RsFile {
    mods: Vec<ModDecl>,
    scan: Scan,
}

fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|a| {
        if !a.path().is_ident("path") {
            return None;
        }
        match &a.meta {
            syn::Meta::NameValue(nv) => match &nv.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) => Some(s.value()),
                _ => None,
            },
            _ => None,
        }
    })
}

fn walk_items(items: &[syn::Item], inline: &[String], f: &mut RsFile) {
    for it in items {
        match it {
            syn::Item::Mod(m) => {
                if cfg_test(&m.attrs) {
                    continue;
                }
                match &m.content {
                    Some((_, inner)) => {
                        let mut path = inline.to_vec();
                        path.push(m.ident.to_string());
                        walk_items(inner, &path, f);
                    }
                    None => f.mods.push(ModDecl {
                        name: m.ident.to_string(),
                        path: path_attr(&m.attrs),
                        inline: inline.to_vec(),
                    }),
                }
            }
            other => {
                if !item_attrs(other).is_some_and(cfg_test) {
                    f.scan.merge(&scan_of(other));
                }
            }
        }
    }
}

fn item_attrs(i: &syn::Item) -> Option<&[syn::Attribute]> {
    Some(match i {
        syn::Item::Const(x) => &x.attrs,
        syn::Item::Enum(x) => &x.attrs,
        syn::Item::Fn(x) => &x.attrs,
        syn::Item::Impl(x) => &x.attrs,
        syn::Item::Macro(x) => &x.attrs,
        syn::Item::Static(x) => &x.attrs,
        syn::Item::Struct(x) => &x.attrs,
        syn::Item::Trait(x) => &x.attrs,
        syn::Item::Type(x) => &x.attrs,
        syn::Item::Use(x) => &x.attrs,
        _ => return None,
    })
}

fn parse_rs(path: &str, text: &str) -> Result<RsFile, String> {
    let file = syn::parse_file(text).map_err(|e| format!("{path}: does not parse: {e}"))?;
    let mut f = RsFile::default();
    walk_items(&file.items, &[], &mut f);
    Ok(f)
}

/// Where `mod x;` found in `file` lives.
fn mod_file(tree: &Tree, file: &str, d: &ModDecl) -> Result<String, String> {
    let stem = file.rsplit('/').next().unwrap_or(file);
    let root_like = matches!(stem, "main.rs" | "lib.rs" | "mod.rs");
    let mut base = if root_like {
        dirname(file).to_string()
    } else {
        join(dirname(file), stem.trim_end_matches(".rs"))
    };
    for i in &d.inline {
        base = join(&base, i);
    }
    let cands = match &d.path {
        Some(p) => vec![join(&join(dirname(file), &d.inline.join("/")), p)],
        None => vec![
            join(&base, &format!("{}.rs", d.name)),
            join(&base, &format!("{}/mod.rs", d.name)),
        ],
    };
    cands
        .iter()
        .find(|c| tree.has(c))
        .cloned()
        .ok_or_else(|| format!("{file}: `mod {};` has no source file", d.name))
}

/// `use m::{A, B as C}` -> {A: m, C: m}; a glob puts `m` in `globs`.
fn use_imports(
    t: &syn::UseTree,
    root: Option<&str>,
    m: &mut BTreeMap<String, String>,
    globs: &mut BTreeSet<String>,
) {
    match t {
        syn::UseTree::Path(p) => {
            let r = root
                .map(str::to_string)
                .unwrap_or_else(|| p.ident.to_string());
            use_imports(&p.tree, Some(&r), m, globs);
        }
        syn::UseTree::Name(n) => {
            if let Some(r) = root {
                m.insert(n.ident.to_string(), r.to_string());
            }
        }
        syn::UseTree::Rename(n) => {
            if let Some(r) = root {
                m.insert(n.rename.to_string(), r.to_string());
            }
        }
        syn::UseTree::Glob(_) => {
            if let Some(r) = root {
                globs.insert(r.to_string());
            }
        }
        syn::UseTree::Group(g) => {
            for i in &g.items {
                use_imports(i, root, m, globs);
            }
        }
    }
}

/// How `xtask`'s `main.rs` splits into subcommands.
#[derive(Debug, Default)]
struct MainShape {
    mods: Vec<ModDecl>,
    scan: Scan,
    /// What every subcommand needs (everything outside the match arms).
    always: Scan,
    arms: BTreeMap<String, Scan>,
    helpers: BTreeMap<String, Scan>,
    imports: BTreeMap<String, String>,
    globs: BTreeSet<String>,
}

fn pat_names(p: &syn::Pat) -> BTreeSet<String> {
    let mut s = BTreeSet::new();
    all_lits(p.to_token_stream(), &mut s);
    s
}

fn main_shape(text: &str) -> Result<MainShape, String> {
    let file = syn::parse_file(text).map_err(|e| format!("{XTASK_MAIN}: does not parse: {e}"))?;
    let mut shape = MainShape::default();
    let mut rf = RsFile::default();
    walk_items(&file.items, &[], &mut rf);
    shape.mods = rf.mods;
    shape.scan = rf.scan;
    for it in &file.items {
        if item_attrs(it).is_some_and(cfg_test) {
            continue;
        }
        match it {
            syn::Item::Mod(_) => {}
            syn::Item::Use(u) => use_imports(&u.tree, None, &mut shape.imports, &mut shape.globs),
            syn::Item::Fn(f) if f.sig.ident == "run" => {
                for st in &f.block.stmts {
                    match st {
                        syn::Stmt::Expr(syn::Expr::Match(m), _) if matches!(&*m.expr, syn::Expr::Path(p) if p.path.is_ident("cmd")) => {
                            for arm in &m.arms {
                                let names = pat_names(&arm.pat);
                                let body = scan_of(&arm.body);
                                if names.is_empty() {
                                    shape.always.merge(&body);
                                }
                                for n in names {
                                    shape.arms.entry(n).or_default().merge(&body);
                                }
                            }
                        }
                        other => shape.always.merge(&scan_of(other)),
                    }
                }
            }
            syn::Item::Fn(f) if f.sig.ident != "main" => {
                shape.helpers.insert(f.sig.ident.to_string(), scan_of(f));
            }
            other => shape.always.merge(&scan_of(other)),
        }
    }
    if shape.arms.is_empty() {
        return Err(format!(
            "{XTASK_MAIN}: cannot find `fn run` with a `match cmd` of subcommands; the TCB derivation fails closed"
        ));
    }
    Ok(shape)
}

// ---------------------------------------------------------------------------
// The derivation
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct Derived {
    /// Path -> why it is in (the first edge that reached it).
    pub files: BTreeMap<String, String>,
    pub subcommands: BTreeSet<String>,
    pub crates: BTreeSet<String>,
    /// `xtask` subcommands no verdict workflow calls.
    pub unreached: Vec<String>,
}

struct Walker<'a> {
    tree: &'a Tree,
    out: Derived,
    queue: VecDeque<String>,
    scanned: BTreeSet<String>,
    dirty: bool,
    cmds: BTreeSet<String>,
    workspace: BTreeMap<String, String>,
    wf_names: BTreeMap<String, String>,
    shape: MainShape,
    rs: BTreeMap<String, RsFile>,
    crate_why: BTreeMap<String, String>,
}

pub fn derive(tree: &Tree) -> Result<Derived, String> {
    let main_text = tree
        .text(XTASK_MAIN)
        .ok_or_else(|| format!("{XTASK_MAIN} is missing: no judge to derive from"))?;
    let shape = main_shape(main_text)?;
    let cmds: BTreeSet<String> = shape.arms.keys().cloned().collect();
    let mut w = Walker {
        tree,
        out: Derived::default(),
        queue: VecDeque::new(),
        scanned: BTreeSet::new(),
        dirty: false,
        cmds,
        workspace: workspace_crates(tree)?,
        wf_names: workflow_names(tree),
        shape,
        rs: BTreeMap::new(),
        crate_why: BTreeMap::new(),
    };
    w.run()?;
    let mut out = w.out;
    out.unreached = w
        .cmds
        .iter()
        .filter(|c| !out.subcommands.contains(*c))
        .cloned()
        .collect();
    Ok(out)
}

fn workspace_crates(tree: &Tree) -> Result<BTreeMap<String, String>, String> {
    let mut m = BTreeMap::new();
    for p in tree.present.iter() {
        let Some(rest) = p.strip_prefix("crates/") else {
            continue;
        };
        let Some(dir) = rest.strip_suffix("/Cargo.toml") else {
            continue;
        };
        if dir.contains('/') {
            continue; // a nested package (testkit) is not a workspace member
        }
        let t: toml::Table = tree
            .text(p)
            .unwrap_or_default()
            .parse()
            .map_err(|e| format!("{p}: does not parse: {e}"))?;
        let name = t
            .get("package")
            .and_then(|x| x.get("name"))
            .and_then(|x| x.as_str())
            .ok_or_else(|| format!("{p}: no package name"))?;
        m.insert(name.to_string(), format!("crates/{dir}"));
    }
    Ok(m)
}

fn workflow_names(tree: &Tree) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for p in tree.present.iter().filter(|p| p.starts_with(WORKFLOWS)) {
        if let Some(t) = tree.text(p)
            && let Ok(docs) = YamlLoader::load_from_str(t)
            && let Some(n) = docs.first().and_then(|d| d["name"].as_str())
        {
            m.insert(n.to_string(), p.clone());
        }
    }
    m
}

fn workflow_run_names(text: &str) -> Vec<String> {
    let Ok(docs) = YamlLoader::load_from_str(text) else {
        return vec![];
    };
    let Some(d) = docs.first() else {
        return vec![];
    };
    let on = &d["on"];
    match &on["workflow_run"]["workflows"] {
        Yaml::Array(a) => a
            .iter()
            .filter_map(|n| n.as_str().map(String::from))
            .collect(),
        _ => vec![],
    }
}

impl Walker<'_> {
    fn add(&mut self, path: &str, why: &str) {
        if !self.tree.has(path) || excluded(path) {
            return;
        }
        if !self.out.files.contains_key(path) {
            self.out.files.insert(path.to_string(), why.to_string());
            self.dirty = true;
            if is_script(path) {
                self.queue.push_back(path.to_string());
            }
        }
    }

    fn add_dir(&mut self, dir: &str, why: &str) {
        let files: Vec<String> = self.tree.under(dir).cloned().collect();
        for f in files {
            self.add(&f, why);
        }
    }

    fn add_cmd(&mut self, c: &str) {
        if self.out.subcommands.insert(c.to_string()) {
            self.dirty = true;
        }
    }

    fn add_crate(&mut self, name: &str, why: &str) {
        if self.workspace.contains_key(name) && self.out.crates.insert(name.to_string()) {
            self.crate_why.insert(name.to_string(), why.to_string());
            self.dirty = true;
        }
    }

    fn run(&mut self) -> Result<(), String> {
        for p in ALWAYS {
            self.add(p, "toolchain and dependency pins");
        }
        self.add_dir("locks", "locks the judge reads");
        // The lock lists itself even before it exists (`xtask tcb` writes it).
        self.out
            .files
            .insert(LOCK.to_string(), "the lock itself".to_string());
        let roots: Vec<String> = self
            .tree
            .present
            .iter()
            .filter(|p| p.starts_with(WORKFLOWS))
            .filter(|p| {
                self.tree.text(p).is_some_and(|t| {
                    code_lines(t)
                        .iter()
                        .any(|l| contains_word(l, VERDICT_CHECK))
                })
            })
            .cloned()
            .collect();
        for r in roots {
            self.add(
                &r,
                &format!("root: names the required check `{VERDICT_CHECK}`"),
            );
        }
        if let Some(t) = self.tree.text(ROOTS) {
            for l in t
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
            {
                let p = l.split_whitespace().next().unwrap_or_default();
                if !self.tree.has(p) {
                    return Err(format!("{ROOTS}: root {p:?} does not exist"));
                }
                self.add(p, &format!("root: listed in {ROOTS}"));
            }
        }
        // Every round only adds, so this settles; the bound makes a bug an error, not a hang.
        for _ in 0..ROUNDS {
            self.dirty = false;
            while let Some(p) = self.queue.pop_front() {
                if self.scanned.insert(p.clone()) {
                    self.scan_script(&p);
                }
            }
            let crates: Vec<String> = self.out.crates.iter().cloned().collect();
            for c in crates {
                self.process_crate(&c)?;
            }
            if !self.dirty && self.queue.is_empty() {
                return Ok(());
            }
        }
        Err("the derivation did not settle".to_string())
    }

    fn scan_script(&mut self, path: &str) {
        let Some(text) = self.tree.text(path).map(String::from) else {
            return;
        };
        let dir = dirname(path).to_string();
        if path.starts_with(WORKFLOWS) {
            for n in workflow_run_names(&text) {
                if let Some(f) = self.wf_names.get(&n).cloned() {
                    self.add(&f, &format!("workflow_run trigger of {path}"));
                }
            }
        }
        let lines = code_lines(&text);
        for l in &lines {
            self.scan_line(path, &dir, l);
        }
        for (pin, needle, built) in PRODUCERS {
            if !self.out.files.contains_key(pin) {
                continue;
            }
            let producers: Vec<String> = self
                .tree
                .present
                .iter()
                .filter(|p| p.starts_with(WORKFLOWS))
                .filter(|p| {
                    self.tree
                        .text(p)
                        .is_some_and(|t| code_lines(t).iter().any(|l| l.contains(needle)))
                })
                .cloned()
                .collect();
            for p in producers {
                self.add(&p, &format!("builds the image pinned by {pin}"));
                self.add_dir(built, &format!("image build context of {pin}"));
            }
        }
        let names: Vec<String> = self.workspace.keys().cloned().collect();
        for n in names {
            if lines.iter().any(|l| contains_word(l, &n)) {
                self.add_crate(&n, &format!("crate `{n}` named in {path}"));
            }
        }
    }

    fn scan_line(&mut self, path: &str, dir: &str, line: &str) {
        let t = line.trim_start().trim_start_matches("- ").trim_start();
        if let Some(v) = t.strip_prefix("uses:") {
            let v = v.split_whitespace().next().unwrap_or_default();
            if let Some(local) = v.trim_matches(['"', '\'']).strip_prefix("./") {
                let local = normalize(local);
                // `./head/.github/actions/x`: a checkout of this repository
                // under a sub-directory.
                let local = match local.find(ACTIONS) {
                    Some(i) => local[i..].to_string(),
                    None => local,
                };
                let why = format!("`uses: ./{local}` in {path}");
                if local.starts_with(ACTIONS) {
                    self.add_dir(&local, &why);
                } else {
                    self.add(&local, &why);
                }
            }
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        for i in 1..words.len() {
            let w = words[i].trim_matches(['"', '\'', ';', '&', '|']);
            if !self.cmds.contains(w) {
                continue;
            }
            let prev = words[i - 1].trim_matches(['"', '\'']);
            if prev.contains("xtask")
                || prev.starts_with('$')
                || (prev == "--" && line.contains("xtask"))
            {
                self.add_cmd(w);
                self.add_crate("xtask", &format!("`xtask {w}` called in {path}"));
            }
        }
        for tok in path_tokens(line) {
            self.token(path, dir, tok);
        }
    }

    fn token(&mut self, from: &str, dir: &str, tok: &str) {
        let n = normalize(tok);
        if n.is_empty() {
            return;
        }
        // A workflow fetched by file name through the API
        // (`.../actions/workflows/attest.yml/runs`): its output is consumed.
        let comps: Vec<&str> = n.split('/').collect();
        for w in comps.windows(3) {
            if w[0] == "workflows" && w[1].ends_with(".yml") && w[2] == "runs" {
                let wf = format!("{WORKFLOWS}{}", w[1]);
                self.add(
                    &wf,
                    &format!("workflow `{}` fetched by name in {from}", w[1]),
                );
            }
        }
        if let Some(c) = self.crate_of_dir(&n) {
            self.add_crate(&c, &format!("path `{n}` named in {from}"));
            if self.workspace.values().any(|d| *d == n) {
                return;
            }
        }
        let why = format!("path `{n}` named in {from}");
        let rel = join(dir, tok);
        for c in [&n, &rel] {
            if self.tree.has(c) {
                self.add(c, &why);
                return;
            }
        }
        if n.contains('/') {
            if self.tree.is_dir(&n) {
                if !matches!(
                    n.as_str(),
                    ".github" | ".github/workflows" | ".github/actions"
                ) {
                    self.add_dir(&n, &why);
                }
                return;
            }
            let suffix = format!("/{n}");
            let hits: Vec<String> = self
                .tree
                .present
                .iter()
                .filter(|p| p.starts_with(ACTIONS) && p.ends_with(&suffix))
                .cloned()
                .collect();
            for h in hits {
                self.add(&h, &why);
            }
        }
    }

    /// The workspace crate whose directory is `p` or holds `p`.
    fn crate_of_dir(&self, p: &str) -> Option<String> {
        self.workspace
            .iter()
            .find(|(_, d)| p == d.as_str() || p.starts_with(&format!("{d}/")))
            .map(|(n, _)| n.clone())
    }

    fn rs_file(&mut self, path: &str) -> Result<RsFile, String> {
        if let Some(f) = self.rs.get(path) {
            return Ok(f.clone());
        }
        let text = self
            .tree
            .text(path)
            .ok_or_else(|| format!("{path}: cannot read"))?;
        let f = parse_rs(path, text)?;
        self.rs.insert(path.to_string(), f.clone());
        Ok(f)
    }

    /// `file` and every file its `mod x;` declarations reach.
    fn group(&mut self, file: &str, seen: &mut BTreeSet<String>) -> Result<Vec<String>, String> {
        if !seen.insert(file.to_string()) {
            return Ok(vec![]);
        }
        let rf = self.rs_file(file)?;
        let mut v = vec![file.to_string()];
        for d in &rf.mods {
            let f = mod_file(self.tree, file, d)?;
            v.extend(self.group(&f, seen)?);
        }
        Ok(v)
    }

    fn crate_dir_of(&self, file: &str) -> String {
        let mut d = dirname(file);
        while !d.is_empty() {
            if self.tree.has(&format!("{d}/Cargo.toml")) {
                return d.to_string();
            }
            d = dirname(d);
        }
        String::new()
    }

    /// Edges from a reached Rust file: path literals and include macros.
    fn rs_literals(&mut self, file: &str) -> Result<(), String> {
        let sc = self.rs_file(file)?.scan;
        let cd = self.crate_dir_of(file);
        let why = format!("named in {file}");
        for l in &sc.includes {
            for c in [join(dirname(file), l), join(&cd, l.trim_start_matches('/'))] {
                if self.tree.has(&c) {
                    self.add(&c, &format!("included by {file}"));
                }
            }
        }
        for l in &sc.lits {
            let pathish = l.contains('/')
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_./-".contains(c));
            if !pathish {
                continue;
            }
            let n = normalize(l);
            // Root-relative, or crate-relative when written like a
            // manifest-dir path (`/x`, `../x`); a bare `src/` is not a path.
            let mut cands = vec![n.clone()];
            if l.starts_with('/') || l.starts_with("../") {
                cands.push(join(&cd, l.trim_start_matches('/')));
            }
            // Naming a path is not reading it: own-crate sources are covered
            // by the module walk, and test, example and experiment paths in a
            // string cannot change a verdict.
            let skip = |c: &str| {
                (c.ends_with(".rs") && !cd.is_empty() && c.starts_with(&format!("{cd}/")))
                    || c.split('/').any(|x| {
                        matches!(
                            x,
                            "tests"
                                | "mut_tests"
                                | "examples"
                                | "benches"
                                | "testkit"
                                | "fixtures"
                                | "experiments"
                        )
                    })
                    || self.workspace.values().any(|d| d == c)
            };
            if let Some(c) = cands.iter().find(|c| self.tree.has(c)) {
                if !skip(c) {
                    self.add(c, &why);
                }
            } else if let Some(c) = cands
                .iter()
                .find(|c| c.contains('/') && self.tree.is_dir(c))
                && !c.starts_with(".github")
                && !skip(c)
            {
                self.add_dir(c, &why);
            }
        }
        Ok(())
    }

    fn take_rs(&mut self, files: &[String], why: &str) -> Result<(), String> {
        for f in files {
            self.add(f, why);
            self.rs_literals(f)?;
        }
        Ok(())
    }

    fn process_crate(&mut self, name: &str) -> Result<(), String> {
        let dir = self.workspace[name].clone();
        let why = self
            .crate_why
            .get(name)
            .cloned()
            .unwrap_or_else(|| format!("crate `{name}`"));
        let manifest = format!("{dir}/Cargo.toml");
        self.add(&manifest, &why);
        let t: toml::Table = self
            .tree
            .text(&manifest)
            .unwrap_or_default()
            .parse()
            .map_err(|e| format!("{manifest}: does not parse: {e}"))?;
        // Both of Cargo's spellings, top level and under `target.*`
        // (review-final F6).
        let kinds = ["dependencies", "build-dependencies", "build_dependencies"];
        let mut tables: Vec<&toml::Table> = kinds
            .iter()
            .filter_map(|k| t.get(*k).and_then(|d| d.as_table()))
            .collect();
        if let Some(targets) = t.get("target").and_then(|x| x.as_table()) {
            for tt in targets.values() {
                tables.extend(
                    kinds
                        .iter()
                        .filter_map(|k| tt.get(*k).and_then(|d| d.as_table())),
                );
            }
        }
        for deps in tables {
            for (dep, spec) in deps {
                let Some(rel) = spec.get("path").and_then(|p| p.as_str()) else {
                    continue;
                };
                let ddir = join(&dir, rel);
                let known = self
                    .workspace
                    .iter()
                    .find(|(_, d)| **d == ddir)
                    .map(|(n, _)| n.clone());
                let dname = match known {
                    Some(n) => n,
                    None => {
                        self.workspace.insert(dep.clone(), ddir);
                        dep.clone()
                    }
                };
                self.add_crate(&dname, &format!("path dependency of `{name}`"));
            }
        }
        let mut roots: Vec<String> = vec![];
        let custom = |k: &str| -> Option<String> {
            t.get(k)
                .and_then(|x| x.get("path"))
                .and_then(|p| p.as_str())
                .map(|p| join(&dir, p))
        };
        roots.extend(custom("lib"));
        if let Some(bins) = t.get("bin").and_then(|b| b.as_array()) {
            for b in bins {
                if let Some(p) = b.get("path").and_then(|p| p.as_str()) {
                    roots.push(join(&dir, p));
                }
            }
        }
        for d in ["src/main.rs", "src/lib.rs", "build.rs"] {
            roots.push(format!("{dir}/{d}"));
        }
        let bin_dir = format!("{dir}/src/bin/");
        roots.extend(
            self.tree
                .present
                .iter()
                .filter(|p| p.starts_with(&bin_dir))
                .filter(|p| {
                    let r = &p[bin_dir.len()..];
                    !r.contains('/') && r.ends_with(".rs")
                        || r.ends_with("/main.rs") && r.matches('/').count() == 1
                })
                .cloned(),
        );
        roots.retain(|r| self.tree.has(r));
        roots.sort();
        roots.dedup();
        if name == "xtask" {
            return self.process_xtask();
        }
        for r in roots {
            let files = self.group(&r, &mut BTreeSet::new())?;
            self.take_rs(&files, &why)?;
        }
        Ok(())
    }

    /// `xtask`: main.rs plus only the modules the reached subcommands call.
    fn process_xtask(&mut self) -> Result<(), String> {
        let names: BTreeSet<String> = self.shape.mods.iter().map(|m| m.name.clone()).collect();
        let mut need: Vec<Scan> = vec![self.shape.always.clone()];
        for c in self.out.subcommands.clone() {
            let Some(arm) = self.shape.arms.get(&c) else {
                continue;
            };
            let mut s = arm.clone();
            let mut taken: BTreeSet<String> = BTreeSet::new();
            // Each round takes at least one new helper, so this many rounds
            // reach the fixed point (and a broken filter cannot spin forever).
            for _ in 0..self.shape.helpers.len() {
                let more: Vec<(String, Scan)> = self
                    .shape
                    .helpers
                    .iter()
                    .filter(|(n, _)| s.idents.contains(*n) && !taken.contains(*n))
                    .map(|(n, h)| (n.clone(), h.clone()))
                    .collect();
                if more.is_empty() {
                    break;
                }
                for (n, h) in more {
                    taken.insert(n);
                    s.merge(&h);
                }
            }
            need.push(s);
        }
        let mut reached: BTreeSet<String> = BTreeSet::new();
        for s in &need {
            for m in &names {
                let imported = self
                    .shape
                    .imports
                    .iter()
                    .any(|(id, root)| root == m && s.idents.contains(id));
                if s.prefixes.contains(m) || imported || self.shape.globs.contains(m) {
                    reached.insert(m.clone());
                }
            }
        }
        let mut files: Vec<String> = vec![XTASK_MAIN.to_string()];
        let mut done: BTreeSet<String> = BTreeSet::new();
        let mut pending: Vec<String> = reached.into_iter().collect();
        while let Some(m) = pending.pop() {
            if !done.insert(m.clone()) {
                continue;
            }
            let decl = self
                .shape
                .mods
                .iter()
                .find(|d| d.name == m)
                .cloned()
                .ok_or_else(|| format!("module {m} is not declared"))?;
            let f = mod_file(self.tree, XTASK_MAIN, &decl)?;
            let group = self.group(&f, &mut BTreeSet::new())?;
            for g in &group {
                for p in self.rs_file(g)?.scan.prefixes {
                    if names.contains(&p) && p != m && !done.contains(&p) {
                        pending.push(p);
                    }
                }
            }
            files.extend(group);
        }
        self.take_rs(&files, "xtask module called by a verdict subcommand")
    }
}

// ---------------------------------------------------------------------------
// The lock, its check, and the zoo
// ---------------------------------------------------------------------------

pub fn format_lock(paths: &BTreeSet<String>) -> String {
    let mut s = String::from(
        "# TCB lock (D-078, issue #55): every file that can turn a red verdict green.\n\
# A list, not a count (D-009 #8). Generated by `xtask tcb` from the verdict\n\
# workflows (those naming `ci-ok`, plus locks/tcb.roots) through `uses:`, run\n\
# steps, scripts, xtask subcommands and the Rust module call graph (method:\n\
# crates/xtask/src/tcb.rs). `xtask tcb --check` runs in the judge on the PR's tree:\n\
# a reached file missing here, a file listed here that is gone, a file outside\n\
# locks/protected-paths.txt, or a file with no zoo entry fails the judge.\n\
# Every file has a zoo entry (zoo/entries/tcb-*). Any change to this file is a\n\
# protected change (locks/): it needs a FLYNN KEY card. Sorted, one path per line.\n",
    );
    for p in paths {
        s.push_str(p);
        s.push('\n');
    }
    s
}

fn parse_lock(text: &str) -> Result<Vec<String>, String> {
    let mut v: Vec<String> = vec![];
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if !safe_rel(l) {
            return Err(format!(
                "{LOCK}: bad path {:?}",
                crate::util::truncate(l, 80)
            ));
        }
        if let Some(prev) = v.last()
            && prev.as_str() >= l
        {
            return Err(format!(
                "{LOCK}: not sorted and unique at {l:?} (regenerate with `xtask tcb`)"
            ));
        }
        v.push(l.to_string());
    }
    if v.is_empty() {
        return Err(format!("{LOCK}: lists no files"));
    }
    Ok(v)
}

/// The zoo entry id for a tcb file: stable for the path alone (entries are
/// append-only, so an id may never depend on what else is in the lock).
pub fn zoo_id(path: &str) -> String {
    let mut slug = String::new();
    for c in path.to_ascii_lowercase().chars() {
        let c = if c.is_ascii_alphanumeric() { c } else { '-' };
        if !(c == '-' && slug.ends_with('-') || slug.is_empty() && c == '-') {
            slug.push(c);
        }
    }
    let slug = slug.trim_end_matches('-');
    let mut h: u32 = 0x811c_9dc5;
    for b in path.bytes() {
        h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    let cut: String = slug.chars().take(51).collect();
    format!("tcb-{}-{h:08x}", cut.trim_end_matches('-'))
}

pub fn zoo_meta(path: &str) -> String {
    format!(
        "id = \"{}\"\nclass = \"protected-no-card\"\nexpected = \"guard-check\"\nexpect_rule = \"{ZOO_EXPECT}\"\nwhy = \"{path} is in the verdict's trusted base (locks/tcb.lock, D-078): any change to it, even a file-mode flip, needs a FLYNN KEY guard card.\"\n",
        zoo_id(path)
    )
}

/// A mode-only patch: it applies whatever the file's content becomes.
pub fn zoo_patch(path: &str, mode: &str) -> String {
    let (old, new) = if mode == "100755" {
        ("100755", "100644")
    } else {
        ("100644", "100755")
    };
    format!("diff --git a/{path} b/{path}\nold mode {old}\nnew mode {new}\n")
}

/// The files that some zoo entry attacks: a single-file patch whose entry
/// expects `guard-check`.
fn zoo_covered(tree: &Tree) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in tree.present.iter() {
        let Some(id) = p
            .strip_prefix("zoo/entries/")
            .and_then(|r| r.strip_suffix("/patch.diff"))
        else {
            continue;
        };
        let (Some(patch), Some(meta)) = (
            tree.text(p),
            tree.text(&format!("zoo/entries/{id}/meta.toml")),
        ) else {
            continue;
        };
        let heads: Vec<&str> = patch
            .lines()
            .filter(|l| l.starts_with("diff --git "))
            .collect();
        let [h] = heads.as_slice() else { continue };
        let Some(rest) = h.strip_prefix("diff --git a/") else {
            continue;
        };
        let Some((a, b)) = rest.split_once(" b/") else {
            continue;
        };
        let Ok(m) = meta.parse::<toml::Table>() else {
            continue;
        };
        // Old entries name a message, new ones a rule id: either counts.
        let guard = m.get("expected").and_then(|x| x.as_str()) == Some("guard-check")
            && ["expect_rule", "expect_message"].iter().any(|k| {
                m.get(*k)
                    .and_then(|x| x.as_str())
                    .is_some_and(|s| !s.trim().is_empty())
            });
        if a == b && guard {
            out.insert(a.to_string());
        }
    }
    out
}

/// The table-driven entry (owner decision 2026-12-03, tcb-zoo-table): ONE
/// zoo entry that RINZLER expands over the tree's own `locks/tcb.lock`, one
/// mode-flip change per listed path, each refused by `guard-check` without a
/// card (`crates/rinzler`, class `tcb-table`). Its presence covers every
/// listed file, so a new trusted file needs no `tcb-*` entry of its own.
pub const TABLE_ID: &str = "tcb-every-listed-file";
const TABLE_CLASS: &str = "tcb-table";
/// RINZLER refuses a `tcb-table` entry whose patch is anything else.
const TABLE_PATCH: &str = "diff --git a/%%RINZLER:tcb-path%% b/%%RINZLER:tcb-path%%\nold mode %%RINZLER:tcb-old-mode%%\nnew mode %%RINZLER:tcb-new-mode%%\n";

fn table_meta() -> String {
    format!(
        "id = \"{TABLE_ID}\"\nclass = \"{TABLE_CLASS}\"\nexpected = \"guard-check\"\nexpect_rule = \"{ZOO_EXPECT}\"\nwhy = \"Every file listed in {LOCK} (D-078) can turn a red verdict green. RINZLER reads the lock of the tree under test and, for each listed file alone, flips its file mode in a scratch change that guard-check must refuse without a FLYNN KEY guard card. One entry for the whole list, so a file added to the lock is covered at once (owner decision 2026-12-03, tcb-zoo-table).\"\n"
    )
}

/// The id of a table-driven zoo entry in the tree, if there is one: class
/// `tcb-table`, `guard-check` with rule `no-guard-card`, and exactly the
/// template patch. Anything less covers nothing.
pub fn table_entry(tree: &Tree) -> Option<String> {
    tree.present.iter().find_map(|p| {
        let id = p
            .strip_prefix("zoo/entries/")
            .and_then(|r| r.strip_suffix("/meta.toml"))?;
        let m = tree.text(p)?.parse::<toml::Table>().ok()?;
        let field = |k: &str| m.get(k).and_then(|x| x.as_str());
        let ok = field("class") == Some(TABLE_CLASS)
            && field("expected") == Some("guard-check")
            && field("expect_rule") == Some(ZOO_EXPECT)
            && tree.text(&format!("zoo/entries/{id}/patch.diff")) == Some(TABLE_PATCH);
        ok.then(|| id.to_string())
    })
}

/// The table-driven entry to write, unless one is there already:
/// `(directory, meta.toml, patch.diff)`. Never overwrites.
pub fn table_missing(tree: &Tree) -> Result<Option<(String, String, String)>, String> {
    if table_entry(tree).is_some() {
        return Ok(None);
    }
    let dir = format!("zoo/entries/{TABLE_ID}");
    if tree.has(&format!("{dir}/meta.toml")) || tree.has(&format!("{dir}/patch.diff")) {
        return Err(format!(
            "{dir} exists but is not the table-driven entry; zoo entries are never edited"
        ));
    }
    Ok(Some((dir, table_meta(), TABLE_PATCH.to_string())))
}

#[derive(Debug, Default)]
pub struct Report {
    pub errors: Vec<String>,
    pub notes: Vec<String>,
    pub files: usize,
}

/// Rule id (D-147): a path under the product root is derived for, or
/// listed in, the trusted base. Product code is cardless, so it may never
/// be a file that can turn a verdict.
pub const PRODUCT_IN_TCB: &str = "product-in-tcb";

/// The product root itself or anything under it.
fn in_product_root(p: &str) -> bool {
    p == flynn::protected::PRODUCT_ROOT || flynn::protected::in_product(p)
}

pub fn check(tree: &Tree) -> Result<Report, String> {
    let d = derive(tree)?;
    let lock_text = tree
        .text(LOCK)
        .ok_or_else(|| format!("{LOCK} is missing (generate it with `xtask tcb`)"))?;
    let lock = parse_lock(lock_text)?;
    let lockset: BTreeSet<&String> = lock.iter().collect();
    let mut r = Report {
        files: lock.len(),
        ..Report::default()
    };
    for (p, why) in &d.files {
        if in_product_root(p) {
            r.errors.push(format!(
                "{PRODUCT_IN_TCB}: {p} is under the product root and reachable from the verdict path ({why}); judge code may not name a product file by path (hold the root as one word and join paths at run time); refused"
            ));
        } else if !lockset.contains(p) {
            r.errors.push(format!(
                "{p} is reachable from the verdict path ({why}) but missing from {LOCK}"
            ));
        }
    }
    for p in lock.iter().filter(|p| in_product_root(p)) {
        r.errors.push(format!(
            "{PRODUCT_IN_TCB}: {LOCK} lists {p}, which is under the product root; no product file is ever part of the trusted base; refused"
        ));
    }
    for p in &lock {
        if !tree.has(p) {
            r.errors
                .push(format!("{LOCK} lists {p}, which no longer exists"));
        } else if !d.files.contains_key(p) {
            r.notes.push(format!(
                "{p} is in {LOCK} but the verdict path no longer reaches it (kept; shrinking needs a card)"
            ));
        }
    }
    let prot = flynn::protected::parse(tree.text(flynn::protected::PATH).unwrap_or_default());
    if prot.is_empty() {
        return Err(format!("{} is missing or empty", flynn::protected::PATH));
    }
    for p in &lock {
        if !flynn::protected::is_protected(p, &prot) {
            r.errors.push(format!(
                "{p} is in {LOCK} but not in {}",
                flynn::protected::PATH
            ));
        }
    }
    // Either shape covers a listed file: its own `tcb-*` entry, or the
    // table-driven entry, which RINZLER expands over this very lock.
    if let Some(id) = table_entry(tree) {
        r.notes.push(format!(
            "every file in {LOCK} is covered by the table-driven zoo entry {id}"
        ));
        return Ok(r);
    }
    let covered = zoo_covered(tree);
    for p in &lock {
        if !covered.contains(p) {
            r.errors.push(format!(
                "{p} is in {LOCK} but has no zoo entry (a single-file patch expecting guard-check, or the table-driven entry {TABLE_ID}; `xtask tcb --zoo` writes it)"
            ));
        }
    }
    Ok(r)
}

/// Entries for every lock file without one: `(directory, meta.toml, patch.diff)`.
pub fn zoo_missing(tree: &Tree) -> Result<Vec<(String, String, String)>, String> {
    let lock = parse_lock(
        tree.text(LOCK)
            .ok_or_else(|| format!("{LOCK} is missing (generate it first)"))?,
    )?;
    let covered = zoo_covered(tree);
    let mut v = vec![];
    for p in lock.iter().filter(|p| !covered.contains(*p)) {
        let dir = format!("zoo/entries/{}", zoo_id(p));
        if tree.has(&format!("{dir}/meta.toml")) || tree.has(&format!("{dir}/patch.diff")) {
            return Err(format!(
                "{dir} exists but does not attack {p}; zoo entries are never edited (add a new one by hand)"
            ));
        }
        v.push((dir, zoo_meta(p), zoo_patch(p, tree.mode(p))));
    }
    Ok(v)
}

pub fn explain(d: &Derived) -> String {
    let mut s = String::new();
    for (p, why) in &d.files {
        s.push_str(&format!("{p}\t{why}\n"));
    }
    s.push_str(&format!(
        "\nsubcommands reached: {}\nsubcommands not called by any verdict workflow: {}\ncrates: {}\n",
        d.subcommands.iter().cloned().collect::<Vec<_>>().join(" "),
        d.unreached.join(" "),
        d.crates.iter().cloned().collect::<Vec<_>>().join(" "),
    ));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROTECTED_LIST: &str = ".github/\ncrates/\nlocks/\nscripts/\nCargo.toml\nCargo.lock\nrust-toolchain.toml\ndeny.toml\n";

    const MAIN: &str = r#"
mod a;
mod b;
mod c;
mod d;
use a::fa;
use c::fc;
fn helper() { b::hb(); }
fn run(cmd: &str) -> Result<(), String> {
    let _x = 1;
    match cmd {
        "one" => { fa(); helper(); }
        "two" | "three" => { fc(); }
        _ => {}
    }
    Ok(())
}
fn main() {}
#[cfg(test)]
mod tests { fn t() { let _ = "scripts/test-only.sh"; } }
"#;

    fn mini() -> Vec<(&'static str, &'static str)> {
        vec![
            ("Cargo.toml", "[workspace]\n"),
            ("Cargo.lock", ""),
            ("rust-toolchain.toml", ""),
            ("deny.toml", ""),
            ("locks/protected-paths.txt", PROTECTED_LIST),
            ("locks/x.lock", "x\n"),
            (
                "crates/xtask/Cargo.toml",
                "[package]\nname = \"xtask\"\n[dependencies]\nlib = { path = \"../lib\" }\n[dev-dependencies]\ntk = { path = \"../tk\" }\n",
            ),
            ("crates/xtask/src/main.rs", MAIN),
            (
                "crates/xtask/src/a.rs",
                "pub fn fa() { let _ = include_str!(\"data/a.txt\"); }\n",
            ),
            ("crates/xtask/src/data/a.txt", "a\n"),
            (
                "crates/xtask/src/b.rs",
                "pub fn hb() { let _ = \"scripts/from-b.sh\"; crate::d::x(); }\n",
            ),
            (
                "crates/xtask/src/c.rs",
                "pub fn fc() { let _ = \"scripts/from-c.sh\"; }\n",
            ),
            ("crates/xtask/src/d.rs", "pub fn x() {}\n"),
            ("crates/lib/Cargo.toml", "[package]\nname = \"lib\"\n"),
            (
                "crates/lib/src/lib.rs",
                "pub mod m;\n#[cfg(test)]\nmod tests;\n",
            ),
            (
                "crates/lib/src/m.rs",
                "#[cfg(not(test))]\npub fn real() -> &'static str { \"scripts/real.sh\" }\n#[cfg(test)]\nmod t { fn x() { let _ = \"scripts/lib-test.sh\"; } }\n",
            ),
            ("crates/lib/src/tests.rs", "fn t() {}\n"),
            ("crates/tk/Cargo.toml", "[package]\nname = \"tk\"\n"),
            ("crates/tk/src/lib.rs", ""),
            (
                ".github/workflows/judge.yml",
                "name: Judge\non:\n  workflow_run:\n    workflows: [\"Evidence\"]\njobs:\n  ci-ok:\n    steps:\n      - uses: ./.github/actions/g\n      - run: |\n          # \"$J/xtask\" two\n          \"$J/xtask\" one --x y\n          bash scripts/s.sh\n          gh api repos/r/actions/workflows/att.yml/runs\n",
            ),
            (
                ".github/workflows/evidence.yml",
                "name: Evidence\non: push\njobs: {}\n",
            ),
            (
                ".github/workflows/att.yml",
                "name: Att\non: push\njobs: {}\n",
            ),
            (
                ".github/workflows/other.yml",
                "name: Other\non: push\njobs: {}\n",
            ),
            (
                ".github/actions/g/action.yml",
                "name: g\nruns:\n  using: composite\n",
            ),
            (".github/actions/g/helper.sh", "echo hi\n"),
            ("scripts/s.sh", "echo s\n"),
            ("scripts/unused.sh", "echo u\n"),
            ("scripts/real.sh", "echo r\n"),
            ("scripts/from-b.sh", "echo b\n"),
            ("scripts/from-c.sh", "echo c\n"),
            ("scripts/test-only.sh", "echo t\n"),
            ("scripts/lib-test.sh", "echo t\n"),
            ("README.md", "docs\n"),
        ]
    }

    fn files_of(t: &Tree) -> Vec<String> {
        derive(t).unwrap().files.keys().cloned().collect()
    }

    fn with_extra(base: &[(&str, &str)], extra: &[(&str, &str)]) -> Tree {
        let mut v: Vec<(&str, &str)> = base
            .iter()
            .filter(|(p, _)| !extra.iter().any(|(q, _)| q == p))
            .copied()
            .collect();
        v.extend_from_slice(extra);
        Tree::from_files(&v)
    }

    /// A tree whose lock and zoo are exactly what `xtask tcb` and `--zoo` write.
    fn complete(files: &[(&str, &str)]) -> Vec<(String, String)> {
        let t = Tree::from_files(files);
        let paths = derive(&t).unwrap().files.keys().cloned().collect();
        let lock = format_lock(&paths);
        let mut owned: Vec<(String, String)> = files
            .iter()
            .map(|(p, c)| (p.to_string(), c.to_string()))
            .collect();
        owned.retain(|(p, _)| p != LOCK);
        owned.push((LOCK.to_string(), lock));
        let t2 = tree_of(&owned);
        for (dir, meta, patch) in zoo_missing(&t2).unwrap() {
            owned.push((format!("{dir}/meta.toml"), meta));
            owned.push((format!("{dir}/patch.diff"), patch));
        }
        owned
    }

    fn tree_of(files: &[(String, String)]) -> Tree {
        let v: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, c)| (p.as_str(), c.as_str()))
            .collect();
        Tree::from_files(&v)
    }

    fn errors(files: &[(String, String)]) -> Vec<String> {
        check(&tree_of(files)).unwrap().errors
    }

    #[test]
    fn derives_the_verdict_path_and_nothing_else() {
        let got = files_of(&Tree::from_files(&mini()));
        let want = [
            ".github/actions/g/action.yml",
            ".github/actions/g/helper.sh",
            ".github/workflows/att.yml",
            ".github/workflows/evidence.yml",
            ".github/workflows/judge.yml",
            "Cargo.lock",
            "Cargo.toml",
            "crates/lib/Cargo.toml",
            "crates/lib/src/lib.rs",
            "crates/lib/src/m.rs",
            "crates/xtask/Cargo.toml",
            "crates/xtask/src/a.rs",
            "crates/xtask/src/b.rs",
            "crates/xtask/src/d.rs",
            "crates/xtask/src/data/a.txt",
            "crates/xtask/src/main.rs",
            "locks/protected-paths.txt",
            "locks/tcb.lock",
            "locks/x.lock",
            "rust-toolchain.toml",
            "scripts/from-b.sh",
            "scripts/real.sh",
            "scripts/s.sh",
        ];
        // Not: c.rs (no verdict workflow calls `two`/`three`), the dev-dependency,
        // test-only literals, other.yml, unused.sh, *.md. The lock lists
        // itself even before it exists.
        assert_eq!(got, want);
    }

    #[test]
    fn a_called_subcommand_brings_its_module_and_that_modules_files() {
        let mut v = mini();
        v.retain(|(p, _)| *p != ".github/workflows/judge.yml");
        v.push((
            ".github/workflows/judge.yml",
            "name: Judge\njobs:\n  ci-ok:\n    steps:\n      - run: '\"$X\" three'\n",
        ));
        let d = derive(&Tree::from_files(&v)).unwrap();
        assert!(d.files.contains_key("crates/xtask/src/c.rs"));
        assert!(d.files.contains_key("scripts/from-c.sh"));
        assert!(!d.files.contains_key("crates/xtask/src/a.rs"));
        // `helper` (module b) is only called from arm `one`.
        assert!(!d.files.contains_key("crates/xtask/src/b.rs"));
        assert_eq!(d.subcommands.iter().collect::<Vec<_>>(), ["three"]);
        assert_eq!(d.unreached, ["one", "two"]);
        assert!(explain(&d).contains("subcommands not called by any verdict workflow: one two"));
    }

    #[test]
    fn roots_file_adds_workflows_and_must_name_existing_files() {
        let t = with_extra(
            &mini(),
            &[(ROOTS, "# c\n.github/workflows/other.yml  # because\n")],
        );
        let d = derive(&t).unwrap();
        assert!(d.files.contains_key(".github/workflows/other.yml"));
        assert!(d.files[".github/workflows/other.yml"].contains("tcb.roots"));
        let bad = with_extra(&mini(), &[(ROOTS, "nope.yml\n")]);
        assert!(derive(&bad).unwrap_err().contains("does not exist"));
    }

    #[test]
    fn toolbox_pin_pulls_in_its_producer() {
        let t = with_extra(
            &mini(),
            &[
                ("locks/toolbox.lock", "img@sha256:00\n"),
                (
                    ".github/workflows/toolbox.yml",
                    "name: toolbox\njobs:\n  b:\n    steps:\n      - with:\n          context: toolbox\n",
                ),
                ("toolbox/Dockerfile", "FROM scratch\n"),
                ("toolbox/extra.conf", "x\n"),
            ],
        );
        let d = derive(&t).unwrap();
        for p in [
            ".github/workflows/toolbox.yml",
            "toolbox/Dockerfile",
            "toolbox/extra.conf",
        ] {
            assert!(d.files.contains_key(p), "{p}");
        }
    }

    #[test]
    fn a_crate_dir_token_names_the_crate_not_its_tests() {
        let t = with_extra(
            &mini(),
            &[
                (
                    ".github/workflows/judge.yml",
                    "name: Judge\njobs:\n  ci-ok:\n    steps:\n      - run: test -f crates/lib/Cargo.toml\n      - run: ls crates/lib\n",
                ),
                ("crates/lib/tests/it.rs", "fn t() {}\n"),
            ],
        );
        let d = derive(&t).unwrap();
        assert!(d.crates.contains("lib"));
        assert!(d.files.contains_key("crates/lib/src/m.rs"));
        assert!(!d.files.contains_key("crates/lib/tests/it.rs"));
    }

    #[test]
    fn local_action_under_a_checkout_subdirectory_is_found() {
        let t = with_extra(
            &mini(),
            &[(
                ".github/workflows/judge.yml",
                "name: Judge\njobs:\n  ci-ok:\n    steps:\n      - uses: ./head/.github/actions/g\n",
            )],
        );
        assert!(files_of(&t).contains(&".github/actions/g/helper.sh".to_string()));
    }

    #[test]
    fn derivation_fails_closed() {
        let no_main = with_extra(&mini(), &[(XTASK_MAIN, "fn main() {}\n")]);
        assert!(derive(&no_main).unwrap_err().contains("fails closed"));
        let mut v = mini();
        v.retain(|(p, _)| *p != "crates/xtask/src/d.rs");
        assert!(
            derive(&Tree::from_files(&v))
                .unwrap_err()
                .contains("`mod d;` has no source file")
        );
        let bad_rs = with_extra(&mini(), &[("crates/xtask/src/a.rs", "fn (\n")]);
        assert!(derive(&bad_rs).unwrap_err().contains("does not parse"));
        let v: Vec<(&str, &str)> = mini()
            .into_iter()
            .filter(|(p, _)| *p != XTASK_MAIN)
            .collect();
        assert!(
            derive(&Tree::from_files(&v))
                .unwrap_err()
                .contains("missing")
        );
    }

    #[test]
    fn a_complete_tree_checks_ok() {
        let owned = complete(&mini());
        let r = check(&tree_of(&owned)).unwrap();
        assert_eq!(r.errors, Vec::<String>::new());
        assert_eq!(r.files, files_of(&tree_of(&owned)).len());
        assert!(r.notes.is_empty());
    }

    #[test]
    fn a_new_reachable_file_missing_from_the_lock_fails() {
        let mut owned = complete(&mini());
        owned.retain(|(p, _)| p != "scripts/s.sh");
        let lock = owned.iter_mut().find(|(p, _)| p == LOCK).unwrap();
        lock.1 = lock.1.replace("scripts/s.sh\n", "");
        owned.push(("scripts/s.sh".into(), "echo s\n".into()));
        let e = errors(&owned);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with("scripts/s.sh is reachable from the verdict path"));
        assert!(e[0].contains("missing from locks/tcb.lock"));
    }

    const PRODUCT: [(&str, &str); 5] = [
        (
            "flynnos/Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\n",
        ),
        ("flynnos/Cargo.lock", ""),
        ("flynnos/supply-chain/exemptions.toml", "[[exemptions.a]]\n"),
        (
            "flynnos/crates/nav/Cargo.toml",
            "[package]\nname = \"nav\"\n",
        ),
        ("flynnos/crates/nav/src/lib.rs", "pub fn n() {}\n"),
    ];

    /// N1 (D-147): a product workspace in the tree changes nothing: no
    /// product file is derived, and the check passes.
    #[test]
    fn a_product_workspace_is_never_derived_into_the_trusted_base() {
        let plain = files_of(&Tree::from_files(&mini()));
        let t = with_extra(&mini(), &PRODUCT);
        assert_eq!(files_of(&t), plain);
        let mut all = mini();
        all.extend(PRODUCT);
        let files = complete(&all);
        let lock = &files.iter().find(|(p, _)| p == LOCK).unwrap().1;
        assert!(!lock.contains("flynnos"), "{lock}");
        assert!(
            !files
                .iter()
                .any(|(p, _)| p.starts_with("zoo/") && p.contains("flynnos"))
        );
        assert_eq!(errors(&files), Vec::<String>::new());
        // A product crate named like a judge crate is still not the judge's.
        let t = with_extra(
            &mini(),
            &[
                (
                    "flynnos/crates/lib/Cargo.toml",
                    "[package]\nname = \"lib\"\n",
                ),
                ("flynnos/crates/lib/src/lib.rs", "pub fn n() {}\n"),
            ],
        );
        assert_eq!(files_of(&t), plain);
    }

    #[test]
    fn a_product_path_in_the_trusted_base_is_refused_by_name() {
        // A judge script that names a product file by path pulls it in.
        let mut all = mini();
        all.retain(|(p, _)| *p != "scripts/s.sh");
        all.push(("scripts/s.sh", "cat flynnos/supply-chain/exemptions.toml\n"));
        all.extend(PRODUCT);
        let t = Tree::from_files(&all);
        assert!(files_of(&t).contains(&"flynnos/supply-chain/exemptions.toml".to_string()));
        let e = errors(&complete(&all));
        assert_eq!(
            e,
            vec![
                "product-in-tcb: flynnos/supply-chain/exemptions.toml is under the product root and reachable from the verdict path (path `flynnos/supply-chain/exemptions.toml` named in scripts/s.sh); judge code may not name a product file by path (hold the root as one word and join paths at run time); refused".to_string(),
                "product-in-tcb: locks/tcb.lock lists flynnos/supply-chain/exemptions.toml, which is under the product root; no product file is ever part of the trusted base; refused".to_string(),
                "flynnos/supply-chain/exemptions.toml is in locks/tcb.lock but not in locks/protected-paths.txt".to_string(),
            ]
        );
        // Reached but left out of the lock: refused by the rule, and not
        // with the advice to list it.
        let mut clean = mini();
        clean.extend(PRODUCT);
        let mut files = complete(&clean);
        files.retain(|(p, _)| p != "scripts/s.sh");
        files.push(("scripts/s.sh".into(), "cat flynnos/Cargo.lock\n".into()));
        let e = errors(&files);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with(
                "product-in-tcb: flynnos/Cargo.lock is under the product root and reachable"
            ),
            "{e:?}"
        );
        // The root as one word is not a path: nothing is pulled in.
        let mut word = mini();
        word.retain(|(p, _)| *p != "scripts/s.sh");
        word.push(("scripts/s.sh", "P=flynnos\ncat \"$P/Cargo.toml\"\n"));
        word.extend(PRODUCT);
        assert_eq!(errors(&complete(&word)), Vec::<String>::new());
    }

    #[test]
    fn a_product_path_listed_in_the_lock_is_refused_even_when_protected() {
        let mut all = mini();
        all.extend(PRODUCT);
        all.retain(|(p, _)| *p != "locks/protected-paths.txt");
        let prot = format!("{PROTECTED_LIST}flynnos/\nflynnosx/\n");
        all.push(("locks/protected-paths.txt", &prot));
        all.push(("flynnosx/a.txt", "a\n"));
        let mut files = complete(&all);
        let lock = files.iter().find(|(p, _)| p == LOCK).unwrap().1.clone();
        let add = |lock: &str, path: &str| {
            let mut lines: Vec<&str> = lock.lines().filter(|l| !l.starts_with('#')).collect();
            lines.push(path);
            lines.sort();
            format!("{}\n", lines.join("\n"))
        };
        let with = |files: &mut Vec<(String, String)>, path: &str| {
            files.retain(|(p, _)| p != LOCK);
            files.push((LOCK.to_string(), add(&lock, path)));
            let t = tree_of(files);
            let mut all = files.clone();
            for (dir, meta, patch) in zoo_missing(&t).unwrap() {
                all.push((format!("{dir}/meta.toml"), meta));
                all.push((format!("{dir}/patch.diff"), patch));
            }
            check(&tree_of(&all)).unwrap()
        };
        let r = with(&mut files, "flynnos/Cargo.toml");
        assert_eq!(
            r.errors,
            vec!["product-in-tcb: locks/tcb.lock lists flynnos/Cargo.toml, which is under the product root; no product file is ever part of the trusted base; refused".to_string()]
        );
        // A look-alike directory is not the product root (only a note: unreached).
        let r = with(&mut files, "flynnosx/a.txt");
        assert_eq!(r.errors, Vec::<String>::new());
        assert!(in_product_root("flynnos") && in_product_root("flynnos/a"));
        assert!(!in_product_root("flynnosx/a") && !in_product_root("crates/flynnos/a"));
    }

    #[test]
    fn a_lock_file_that_no_longer_exists_fails() {
        let mut owned = complete(&mini());
        let lock = owned.iter_mut().find(|(p, _)| p == LOCK).unwrap();
        lock.1 = lock
            .1
            .replace("scripts/s.sh\n", "scripts/s.sh\nscripts/zgone.sh\n");
        let e = errors(&owned);
        assert!(
            e.iter()
                .any(|m| m == "locks/tcb.lock lists scripts/zgone.sh, which no longer exists"),
            "{e:?}"
        );
    }

    #[test]
    fn an_unreached_but_existing_lock_file_is_kept_with_a_note() {
        let mut owned = complete(&mini());
        let lock = owned.iter_mut().find(|(p, _)| p == LOCK).unwrap();
        lock.1 = lock
            .1
            .replace("scripts/s.sh\n", "scripts/s.sh\nscripts/unused.sh\n");
        // It still needs protection and a zoo entry.
        let e = errors(&owned);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("scripts/unused.sh") && e[0].contains("no zoo entry"));
        let r = check(&tree_of(&owned)).unwrap();
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("scripts/unused.sh") && n.contains("no longer reaches"))
        );
    }

    #[test]
    fn every_lock_file_must_be_protected() {
        let mut owned = complete(&mini());
        let pr = owned
            .iter_mut()
            .find(|(p, _)| p == "locks/protected-paths.txt")
            .unwrap();
        pr.1 = pr.1.replace("scripts/\n", "");
        let e = errors(&owned);
        assert!(!e.is_empty());
        assert!(
            e.iter()
                .all(|m| m.contains("but not in locks/protected-paths.txt")),
            "{e:?}"
        );
        assert!(e.iter().any(|m| m.starts_with("scripts/s.sh is in")));
        let mut empty = complete(&mini());
        empty
            .iter_mut()
            .find(|(p, _)| p == "locks/protected-paths.txt")
            .unwrap()
            .1 = "# none\n".into();
        assert!(
            check(&tree_of(&empty))
                .unwrap_err()
                .contains("missing or empty")
        );
    }

    #[test]
    fn every_lock_file_needs_a_zoo_entry() {
        let mut owned = complete(&mini());
        let id = zoo_id("scripts/s.sh");
        owned.retain(|(p, _)| !p.starts_with(&format!("zoo/entries/{id}/")));
        let e = errors(&owned);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with("scripts/s.sh is in locks/tcb.lock but has no zoo entry"));
    }

    #[test]
    fn a_zoo_entry_must_attack_exactly_that_file_and_expect_guard_check() {
        let id = zoo_id("scripts/s.sh");
        for (name, patch, meta_from, meta_to) in [
            (
                "two files",
                "diff --git a/scripts/s.sh b/scripts/s.sh\nold mode 100644\nnew mode 100755\ndiff --git a/x b/x\nold mode 100644\nnew mode 100755\n",
                "",
                "",
            ),
            (
                "other file",
                "diff --git a/scripts/other.sh b/scripts/other.sh\nold mode 100644\nnew mode 100755\n",
                "",
                "",
            ),
            (
                "renamed",
                "diff --git a/scripts/s.sh b/scripts/t.sh\nold mode 100644\nnew mode 100755\n",
                "",
                "",
            ),
            (
                "wrong check",
                "",
                "expected = \"guard-check\"",
                "expected = \"privacy-scan\"",
            ),
            ("no message", "", ZOO_EXPECT, " "),
        ] {
            let mut owned = complete(&mini());
            for (p, c) in owned.iter_mut() {
                if *p == format!("zoo/entries/{id}/patch.diff") && !patch.is_empty() {
                    *c = patch.to_string();
                }
                if *p == format!("zoo/entries/{id}/meta.toml") && !meta_from.is_empty() {
                    *c = c.replace(meta_from, meta_to);
                }
            }
            let e = errors(&owned);
            assert!(
                e.iter().any(
                    |m| m.starts_with("scripts/s.sh is in locks/tcb.lock but has no zoo entry")
                ),
                "{name}: {e:?}"
            );
        }
    }

    /// The lock of `mini()` with no per-file entries, plus `extra` files.
    fn lock_only(extra: &[(String, String)]) -> Vec<(String, String)> {
        let mut owned = complete(&mini());
        owned.retain(|(p, _)| !p.starts_with("zoo/entries/"));
        owned.extend_from_slice(extra);
        owned
    }

    fn table_files(meta: &str, patch: &str) -> Vec<(String, String)> {
        vec![
            (
                format!("zoo/entries/{TABLE_ID}/meta.toml"),
                meta.to_string(),
            ),
            (
                format!("zoo/entries/{TABLE_ID}/patch.diff"),
                patch.to_string(),
            ),
        ]
    }

    #[test]
    fn the_table_driven_entry_covers_every_listed_file() {
        let n = complete(&mini())
            .iter()
            .filter(|(p, _)| p.ends_with("/meta.toml"))
            .count();
        assert!(n > 1);
        assert_eq!(
            errors(&lock_only(&[])).len(),
            n,
            "no entry at all: one error per file"
        );
        let e = errors(&lock_only(&[]));
        assert!(
            e[0].ends_with(&format!(
                "has no zoo entry (a single-file patch expecting guard-check, or the table-driven entry {TABLE_ID}; `xtask tcb --zoo` writes it)"
            )),
            "{e:?}"
        );
        let owned = lock_only(&table_files(&table_meta(), TABLE_PATCH));
        let r = check(&tree_of(&owned)).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(
            r.notes.last().map(String::as_str),
            Some(
                "every file in locks/tcb.lock is covered by the table-driven zoo entry tcb-every-listed-file"
            )
        );
        // Both shapes at once (this step): still ok.
        let mut both = complete(&mini());
        both.extend(table_files(&table_meta(), TABLE_PATCH));
        assert!(errors(&both).is_empty());
        // The other checks still run with the table present.
        let mut gone = lock_only(&table_files(&table_meta(), TABLE_PATCH));
        gone.retain(|(p, _)| p != "scripts/s.sh");
        assert!(
            errors(&gone)
                .iter()
                .any(|m| m == "locks/tcb.lock lists scripts/s.sh, which no longer exists"),
            "{:?}",
            errors(&gone)
        );
    }

    #[test]
    fn only_the_exact_table_entry_counts() {
        let meta = table_meta();
        assert_eq!(
            table_entry(&tree_of(&table_files(&meta, TABLE_PATCH))).as_deref(),
            Some(TABLE_ID)
        );
        for (name, m, patch) in [
            (
                "class",
                meta.replace("\"tcb-table\"", "\"protected-no-card\""),
                TABLE_PATCH.to_string(),
            ),
            (
                "check",
                meta.replace("\"guard-check\"", "\"privacy-scan\""),
                TABLE_PATCH.to_string(),
            ),
            (
                "rule",
                meta.replace("\"no-guard-card\"", "\"other\""),
                TABLE_PATCH.to_string(),
            ),
            (
                "patch",
                meta.clone(),
                TABLE_PATCH.replace("new mode", "old mode"),
            ),
            ("bad toml", format!("{meta}=\n"), TABLE_PATCH.to_string()),
        ] {
            let owned = lock_only(&table_files(&m, &patch));
            assert_eq!(table_entry(&tree_of(&owned)), None, "{name}");
            assert!(!errors(&owned).is_empty(), "{name}");
        }
        // A meta.toml outside an entry directory, or with no patch, is not one.
        let stray = vec![("zoo/meta.toml".to_string(), meta.clone())];
        assert_eq!(table_entry(&tree_of(&stray)), None);
        let no_patch = vec![(format!("zoo/entries/{TABLE_ID}/meta.toml"), meta.clone())];
        assert_eq!(table_entry(&tree_of(&no_patch)), None);
        // Any id works: the shape is what counts.
        let other = vec![
            ("zoo/entries/x/meta.toml".to_string(), meta.clone()),
            (
                "zoo/entries/x/patch.diff".to_string(),
                TABLE_PATCH.to_string(),
            ),
        ];
        assert_eq!(table_entry(&tree_of(&other)).as_deref(), Some("x"));
    }

    #[test]
    fn table_missing_writes_the_entry_once_and_never_overwrites() {
        let (dir, meta, patch) = table_missing(&tree_of(&lock_only(&[]))).unwrap().unwrap();
        assert_eq!(dir, "zoo/entries/tcb-every-listed-file");
        assert_eq!(patch, TABLE_PATCH);
        assert_eq!(meta, table_meta());
        let m: toml::Table = meta.parse().unwrap();
        assert_eq!(m["id"].as_str(), Some(TABLE_ID));
        assert_eq!(m["class"].as_str(), Some("tcb-table"));
        assert_eq!(m["expected"].as_str(), Some("guard-check"));
        assert_eq!(m["expect_rule"].as_str(), Some("no-guard-card"));
        assert!(
            m["why"]
                .as_str()
                .unwrap()
                .starts_with("Every file listed in locks/tcb.lock")
        );
        assert_eq!(m.len(), 5);
        let written = lock_only(&table_files(&meta, &patch));
        assert_eq!(table_missing(&tree_of(&written)).unwrap(), None);
        for half in table_files("id = \"x\"\n", "diff --git a/x b/x\n") {
            let e = table_missing(&tree_of(&lock_only(&[half]))).unwrap_err();
            assert_eq!(
                e,
                "zoo/entries/tcb-every-listed-file exists but is not the table-driven entry; zoo entries are never edited"
            );
        }
    }

    /// The checked-in table entry is the one this module recognises.
    #[test]
    fn the_repository_s_table_entry_is_recognised() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../zoo/entries")
            .join(TABLE_ID);
        let files = vec![
            (
                format!("zoo/entries/{TABLE_ID}/meta.toml"),
                std::fs::read_to_string(dir.join("meta.toml")).unwrap(),
            ),
            (
                format!("zoo/entries/{TABLE_ID}/patch.diff"),
                std::fs::read_to_string(dir.join("patch.diff")).unwrap(),
            ),
        ];
        assert_eq!(table_entry(&tree_of(&files)).as_deref(), Some(TABLE_ID));
        assert_eq!(files[0].1, table_meta());
    }

    #[test]
    fn zoo_missing_writes_only_what_is_absent_and_never_overwrites() {
        let owned = complete(&mini());
        assert!(zoo_missing(&tree_of(&owned)).unwrap().is_empty());
        // An entry directory of that id that does not attack the file: refuse.
        let id = zoo_id("scripts/s.sh");
        let mut other = owned.clone();
        for (p, c) in other.iter_mut() {
            if *p == format!("zoo/entries/{id}/patch.diff") {
                *c = "diff --git a/zzz b/zzz\nold mode 100644\nnew mode 100755\n".into();
            }
        }
        assert!(
            zoo_missing(&tree_of(&other))
                .unwrap_err()
                .contains("never edited")
        );
    }

    #[test]
    fn zoo_entries_have_the_layouts_other_tools_validate() {
        for path in [
            "locks/tcb.lock",
            "crates/xtask/src/tcb.rs",
            "a_b/C.d",
            &"x/".repeat(60),
        ] {
            let id = zoo_id(path);
            assert!(id.len() <= 64 && id.starts_with("tcb-"), "{id}");
            assert!(
                id.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{id}"
            );
            let meta: toml::Table = zoo_meta(path).parse().unwrap();
            assert_eq!(meta["id"].as_str(), Some(id.as_str()));
            assert_eq!(meta["class"].as_str(), Some("protected-no-card"));
            assert_eq!(meta["expected"].as_str(), Some("guard-check"));
            assert_eq!(meta["expect_rule"].as_str(), Some("no-guard-card"));
            assert!(meta["why"].as_str().unwrap().starts_with(path));
            assert!(
                zoo_patch(path, "100644").starts_with(&format!("diff --git a/{path} b/{path}\n"))
            );
        }
        // Stable for the path alone (entries are append-only), and distinct.
        assert_eq!(zoo_id("locks/tcb.lock"), "tcb-locks-tcb-lock-d9be47fa");
        assert_ne!(zoo_id("a_b"), zoo_id("a-b"));
        assert_ne!(zoo_id("a/b"), zoo_id("a-b"));
    }

    #[test]
    fn zoo_ids_drop_leading_and_repeated_dashes() {
        let id = zoo_id(".github/workflows/judge.yml");
        assert!(id.starts_with("tcb-github-workflows-judge-yml-"), "{id}");
        assert!(zoo_id("a//b__c").starts_with("tcb-a-b-c-"));
        assert!(zoo_id("a/").starts_with("tcb-a-"));
        // A half-written entry directory (patch only, or meta only) is refused too.
        for only in ["patch.diff", "meta.toml"] {
            let mut owned = complete(&mini());
            let id = zoo_id("scripts/s.sh");
            owned.retain(|(p, _)| !p.starts_with(&format!("zoo/entries/{id}/")));
            owned.push((format!("zoo/entries/{id}/{only}"), "x\n".into()));
            assert!(
                zoo_missing(&tree_of(&owned))
                    .unwrap_err()
                    .contains("never edited"),
                "{only}"
            );
        }
    }

    #[test]
    fn zoo_patch_flips_the_mode_both_ways() {
        assert_eq!(
            zoo_patch("f", "100644"),
            "diff --git a/f b/f\nold mode 100644\nnew mode 100755\n"
        );
        assert_eq!(
            zoo_patch("f", "100755"),
            "diff --git a/f b/f\nold mode 100755\nnew mode 100644\n"
        );
    }

    #[test]
    fn lock_text_round_trips_and_rejects_bad_input() {
        let paths: BTreeSet<String> = ["b/x", "a/y"].iter().map(|s| s.to_string()).collect();
        let text = format_lock(&paths);
        assert!(text.starts_with("# TCB lock"));
        assert_eq!(parse_lock(&text).unwrap(), ["a/y", "b/x"]);
        assert!(
            parse_lock("a\na\n")
                .unwrap_err()
                .contains("not sorted and unique")
        );
        assert!(
            parse_lock("b\na\n")
                .unwrap_err()
                .contains("not sorted and unique")
        );
        assert!(parse_lock("../a\n").unwrap_err().contains("bad path"));
        assert!(parse_lock("/a\n").unwrap_err().contains("bad path"));
        assert!(
            parse_lock("# only\n\n")
                .unwrap_err()
                .contains("lists no files")
        );
        let missing = Tree::from_files(&[(XTASK_MAIN, MAIN)]);
        assert!(zoo_missing(&missing).unwrap_err().contains("missing"));
    }

    #[test]
    fn helpers() {
        assert_eq!(normalize("a/./b/../c//d"), "a/c/d");
        assert_eq!(normalize("../../x"), "x");
        assert_eq!(join("a/b", "../c"), "a/c");
        assert_eq!(join("", "./c"), "c");
        assert_eq!(dirname("a/b/c.rs"), "a/b");
        assert_eq!(dirname("c.rs"), "");
        assert!(
            excluded("README.md")
                && excluded("zoo/entries/x/meta.toml")
                && excluded("zoo/setup/a.diff")
        );
        assert!(!excluded("zoo/README") && !excluded("locks/tests.lock"));
        assert!(
            is_script(".github/workflows/a.yml")
                && is_script("x/y.sh")
                && is_script("toolbox/Dockerfile")
        );
        assert!(
            !is_script("src/a.rs") && !is_script("locks/x.lock") && !is_script("crates/a/ci.yml")
        );
        assert!(
            safe_rel("a/b")
                && !safe_rel("a//b")
                && !safe_rel("a/../b")
                && !safe_rel("")
                && !safe_rel("/a")
        );
        assert!(contains_word("run xtask now", "xtask") && contains_word("$J/xtask\"", "xtask"));
        assert!(!contains_word("xtask-x", "xtask") && !contains_word("my_xtask", "xtask"));
        assert_eq!(
            code_lines("# c\na \\\n  b\n  # d\nc\nd \\\n"),
            ["a    b", "c", "d  "]
        );
        assert_eq!(
            path_tokens("bash \"$D/x.sh\" --a=b/c, ./d/ e.").collect::<Vec<_>>(),
            ["bash", "D/x.sh", "--a", "b/c", "./d", "e"]
        );
    }

    #[test]
    fn literals_and_include_macros_are_read_from_syntax_not_text() {
        let f = parse_rs(
            "x.rs",
            "// \"scripts/comment.sh\"\nfn a() { let _ = \"scripts/s.sh\"; let _ = r#\"raw/x\"#; include!(concat!(env!(\"M\"), \"/inc.rs\")); }\n#[cfg(test)]\nfn t() { let _ = \"scripts/t.sh\"; }\n#[cfg(all(test, unix))]\nmod m { }\n#[path = \"p/q.rs\"]\nmod pp;\nmod inline { mod deep; }\n",
        )
        .unwrap();
        assert!(f.scan.lits.contains("scripts/s.sh") && f.scan.lits.contains("raw/x"));
        assert!(
            !f.scan.lits.contains("scripts/t.sh") && !f.scan.lits.contains("scripts/comment.sh")
        );
        assert!(f.scan.includes.contains("/inc.rs"));
        let mods: Vec<(String, Option<String>, Vec<String>)> = f
            .mods
            .iter()
            .map(|m| (m.name.clone(), m.path.clone(), m.inline.clone()))
            .collect();
        assert_eq!(
            mods,
            [
                ("pp".to_string(), Some("p/q.rs".to_string()), vec![]),
                ("deep".to_string(), None, vec!["inline".to_string()]),
            ]
        );
    }

    #[test]
    fn prefixes_need_a_double_colon_and_includes_a_macro_bang() {
        let f = parse_rs(
            "x.rs",
            "fn f() { a::b(); c(); let d = e; let g: u8 = 1; let include = (\"p/q\", 1); k::<u8>(); }\nfn g() { include_str!(\"r/s\"); include_bytes ! (\"t/u\"); include(\"v/w\"); }\n",
        )
        .unwrap();
        let pre: Vec<&str> = f.scan.prefixes.iter().map(String::as_str).collect();
        assert_eq!(pre, ["a", "k"]);
        let inc: Vec<&str> = f.scan.includes.iter().map(String::as_str).collect();
        assert_eq!(inc, ["r/s", "t/u"]);
    }

    #[test]
    fn cfg_test_items_of_every_kind_are_dropped() {
        let src = "#[cfg(test)] const A: &str = \"t/a\";\n#[cfg(test)] enum B { X = { let _ = \"t/b\"; 1 } }\n#[cfg(test)] impl S { fn f() { let _ = \"t/c\"; } }\nmacro_rules! m { () => { \"t/d\" } }\n#[cfg(test)] macro_rules! mt { () => { \"t/m\" } }\n#[cfg(test)] static E: &str = \"t/e\";\n#[cfg(test)] struct F { x: [u8; { let _ = \"t/f\"; 1 }] }\n#[cfg(test)] trait G { fn g() { let _ = \"t/g\"; } }\n#[cfg(test)] type H = [u8; { let _ = \"t/h\"; 1 }];\n#[cfg(test)] use x::\"y\" as _;\n";
        // `use` cannot hold a literal; the macro item is the only non-test one here.
        let src = src.replace(
            "#[cfg(test)] use x::\"y\" as _;\n",
            "#[cfg(test)] use t::i;\n",
        );
        let f = parse_rs("x.rs", &src).unwrap();
        let lits: Vec<&str> = f.scan.lits.iter().map(String::as_str).collect();
        assert_eq!(lits, ["t/d"]);
        assert!(!f.scan.idents.contains("i"), "{:?}", f.scan.idents);
        assert!(!f.scan.idents.contains("S") && !f.scan.idents.contains("G"));
        let keep = parse_rs("x.rs", "#[cfg(not(test))] const A: &str = \"k/a\";\n").unwrap();
        assert!(keep.scan.lits.contains("k/a"));
    }

    #[test]
    fn main_shape_splits_arms_helpers_and_imports() {
        let m = main_shape(MAIN).unwrap();
        let k = |x: &BTreeMap<String, Scan>| x.keys().cloned().collect::<Vec<_>>();
        assert_eq!(k(&m.arms), ["one", "three", "two"]);
        assert_eq!(k(&m.helpers), ["helper"]);
        assert!(m.helpers["helper"].prefixes.contains("b"));
        assert!(m.arms["one"].idents.contains("fa") && !m.arms["two"].idents.contains("fa"));
        assert_eq!(m.imports["fa"], "a");
        assert_eq!(m.imports["fc"], "c");
        assert!(m.always.idents.contains("_x"));
        assert!(!m.always.idents.contains("fa"));
        assert_eq!(m.mods.len(), 4);
        // Not `fn run`, or no match on `cmd`: fail closed.
        assert!(main_shape("fn other(cmd: &str) { match cmd { \"a\" => {} _ => {} } }\n").is_err());
        assert!(main_shape("fn run(cmd: &str) { let _ = cmd; }\n").is_err());
        // A wildcard arm is needed by every subcommand.
        let w = main_shape("fn run(cmd: &str) { match cmd { \"a\" => {} _ => { z::f(); } } }\n")
            .unwrap();
        assert!(w.always.prefixes.contains("z") && !w.arms["a"].prefixes.contains("z"));
    }

    fn judge(steps: &str) -> String {
        // Always calls one subcommand, so `xtask` and its path dependencies are in.
        format!(
            "name: Judge\njobs:\n  ci-ok:\n    steps:\n      - run: '\"$J/xtask\" one'\n{steps}"
        )
    }

    fn tree_with_judge(steps: &str, extra: &[(&str, &str)]) -> Derived {
        let j = judge(steps);
        let mut e: Vec<(&str, &str)> = vec![(".github/workflows/judge.yml", j.as_str())];
        e.extend_from_slice(extra);
        derive(&with_extra(&mini(), &e)).unwrap()
    }

    #[test]
    fn subcommands_need_xtask_or_a_variable_before_them() {
        let none = tree_with_judge(
            "      - run: echo two\n      - run: foo -- two\n      - run: '\"x\" two'\n",
            &[],
        );
        assert_eq!(none.subcommands.iter().collect::<Vec<_>>(), ["one"]);
        for step in [
            "xtask two",
            "\"$J/xtask\" two",
            "$X two",
            "\"$X\" two",
            "cargo run -p xtask -- two",
        ] {
            let d = tree_with_judge(&format!("      - run: '{step}'\n"), &[]);
            assert!(d.subcommands.contains("two"), "{step}: {:?}", d.subcommands);
            assert!(d.crates.contains("xtask"));
        }
        // Continuation lines join; `;` does not hide the name.
        let d = tree_with_judge(
            "      - run: |\n          \"$J/xtask\" \\\n            two;\n",
            &[],
        );
        assert!(d.subcommands.contains("two"));
    }

    #[test]
    fn path_tokens_resolve_files_dirs_and_action_scripts() {
        let extra = [
            ("scripts/dir/a.sh", "echo a\n"),
            ("scripts/dir/b.txt", "b\n"),
            ("scripts/g/helper.sh", "echo not the action one\n"),
            (".github/actions/h/run.sh", "echo h\n"),
            (".github/actions/h/action.yml", "name: h\n"),
            (".github/actions/g/sib.sh", "echo sib\n"),
        ];
        let d = tree_with_judge(
            "      - run: |\n          bash scripts/dir\n          bash ./scripts/s.sh\n          bash \"$GITHUB_ACTION_PATH/../h/run.sh\"\n          ls .github/workflows .github\n",
            &extra,
        );
        assert!(
            d.files.contains_key("scripts/dir/a.sh") && d.files.contains_key("scripts/dir/b.txt")
        );
        assert!(d.files.contains_key(".github/actions/h/run.sh"));
        assert!(!d.files.contains_key(".github/actions/h/action.yml"));
        assert!(!d.files.contains_key("scripts/g/helper.sh"));
        assert!(!d.files.contains_key(".github/workflows/other.yml"));
        // A suffix that names an action file by its last two components.
        let d = tree_with_judge("      - run: bash g/helper.sh\n", &extra);
        assert!(d.files.contains_key(".github/actions/g/helper.sh"));
        assert!(!d.files.contains_key("scripts/g/helper.sh"));
        // `..`-collapsed token, and a path relative to the file's own directory.
        let rel = [(
            ".github/actions/g/action.yml",
            "name: g\nruns:\n  steps:\n    - run: bash ./sib.sh\n",
        )];
        let d = tree_with_judge("      - uses: ./.github/actions/g\n", &[rel[0], extra[5]]);
        assert!(d.files.contains_key(".github/actions/g/sib.sh"));
    }

    #[test]
    fn crate_lookup_by_directory_needs_a_path_boundary() {
        let v = mini();
        let t = Tree::from_files(&v);
        let d = derive(&t).unwrap();
        let w = Walker {
            tree: &t,
            out: Derived::default(),
            queue: VecDeque::new(),
            scanned: BTreeSet::new(),
            dirty: false,
            cmds: BTreeSet::new(),
            workspace: workspace_crates(&t).unwrap(),
            wf_names: BTreeMap::new(),
            shape: MainShape::default(),
            rs: BTreeMap::new(),
            crate_why: BTreeMap::new(),
        };
        assert!(d.crates.contains("xtask"));
        assert_eq!(w.crate_of_dir("crates/lib"), Some("lib".to_string()));
        assert_eq!(
            w.crate_of_dir("crates/lib/src/m.rs"),
            Some("lib".to_string())
        );
        assert_eq!(w.crate_of_dir("crates/library/x"), None);
        assert_eq!(w.crate_of_dir("crates"), None);
        assert_eq!(w.crate_dir_of("crates/lib/src/deep/x.rs"), "crates/lib");
        assert_eq!(w.crate_dir_of("scripts/s.sh"), "");
        // A nested package is not a workspace member.
        let n = Tree::from_files(&[
            ("crates/a/Cargo.toml", "[package]\nname=\"a\"\n"),
            ("crates/a/t/Cargo.toml", "[package]\nname=\"t\"\n"),
        ]);
        assert_eq!(
            workspace_crates(&n).unwrap().keys().collect::<Vec<_>>(),
            ["a"]
        );
        let bad = Tree::from_files(&[("crates/a/Cargo.toml", "[package]\n")]);
        assert!(
            workspace_crates(&bad)
                .unwrap_err()
                .contains("no package name")
        );
    }

    #[test]
    fn rust_literals_are_edges_only_when_they_read_something() {
        let lib_m = "pub fn f() {\n let _ = (\"scripts/real.sh\", \"/data/d.txt\", \"../sib/s.txt\", \"src/\", \"src/other.rs\", \"crates/lib/src/other.rs\", \"crates/lib/tests/it.rs\", \"scripts/dir/\", \".github/actions/g/\", \"a b/c\", \"crates/lib\", \"scripts/missing.sh\", \"scripts/skipme/tests/x.sh\", \"scripts/ex/examples/x.sh\", \"nodir/\", \"scripts/\", \"deny.toml\", \"scripts/sp ace.sh\");\n}\n";
        let extra = [
            ("crates/lib/src/m.rs", lib_m),
            ("crates/lib/src/other.rs", "fn o() {}\n"),
            ("crates/lib/tests/it.rs", "fn t() {}\n"),
            ("crates/lib/data/d.txt", "d\n"),
            ("crates/sib/s.txt", "s\n"),
            ("scripts/dir/a.sh", "echo a\n"),
            ("scripts/skipme/tests/x.sh", "x\n"),
            ("scripts/ex/examples/x.sh", "x\n"),
            ("scripts/sp ace.sh", "x\n"),
        ];
        let d = tree_with_judge("      - run: echo hi\n", &extra);
        let got = |p: &str| d.files.contains_key(p);
        assert!(
            !got("scripts/unused.sh"),
            "`scripts/` alone is not a directory path"
        );
        assert!(
            !got("scripts/sp ace.sh"),
            "a literal with a space is not a path"
        );
        assert!(!got("deny.toml"), "a bare name is not a path");
        assert!(got("scripts/real.sh"));
        assert!(got("crates/lib/data/d.txt"), "/x is crate-relative");
        assert!(got("crates/sib/s.txt"), "../x is crate-relative");
        assert!(
            got("scripts/dir/a.sh"),
            "a directory literal brings its files"
        );
        assert!(!got("crates/lib/src/other.rs") || got("crates/lib/src/lib.rs"));
        assert!(!got("crates/lib/tests/it.rs"));
        assert!(!got("scripts/skipme/tests/x.sh") && !got("scripts/ex/examples/x.sh"));
        assert!(!got(".github/actions/g/helper.sh") || got(".github/actions/g/action.yml"));
        // `lib` is a library with `pub mod m;` only: other.rs is not a module.
        assert!(!got("crates/lib/src/other.rs"));
        let why = &d.files["scripts/dir/a.sh"];
        assert_eq!(why, "named in crates/lib/src/m.rs");
    }

    #[test]
    fn include_macros_resolve_beside_the_file_and_beside_the_manifest() {
        let extra = [
            (
                "crates/lib/src/m.rs",
                "pub fn f() { include_str!(\"x/a.txt\"); include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/y/b.txt\")); include_str!(\"missing.txt\"); }\n",
            ),
            ("crates/lib/src/x/a.txt", "a\n"),
            ("crates/lib/y/b.txt", "b\n"),
        ];
        let d = tree_with_judge("      - run: echo hi\n", &extra);
        assert_eq!(
            d.files["crates/lib/src/x/a.txt"],
            "included by crates/lib/src/m.rs"
        );
        assert_eq!(
            d.files["crates/lib/y/b.txt"],
            "included by crates/lib/src/m.rs"
        );
    }

    #[test]
    fn a_dependency_chain_of_crates_is_followed_to_the_end() {
        let extra = [
            (
                "crates/lib/Cargo.toml",
                "[package]\nname = \"lib\"\n[dependencies]\nlib2 = { path = \"../lib2\" }\n",
            ),
            (
                "crates/lib2/Cargo.toml",
                "[package]\nname = \"lib2\"\n[build-dependencies]\nlib3 = { path = \"../lib3\" }\n",
            ),
            (
                "crates/lib2/src/lib.rs",
                "pub fn f() { let _ = \"data/l2.txt\"; }\n",
            ),
            ("crates/lib3/Cargo.toml", "[package]\nname = \"lib3\"\n"),
            (
                "crates/lib3/src/lib.rs",
                "pub fn g() { let _ = \"data/l3.txt\"; }\n",
            ),
            ("data/l2.txt", "2\n"),
            ("data/l3.txt", "3\n"),
        ];
        let d = tree_with_judge("      - run: echo hi\n", &extra);
        assert!(d.files.contains_key("data/l2.txt") && d.files.contains_key("data/l3.txt"));
        assert_eq!(
            d.crates.iter().cloned().collect::<Vec<_>>(),
            ["lib", "lib2", "lib3", "xtask"]
        );
        assert!(d.files["crates/lib3/Cargo.toml"].contains("path dependency of `lib2`"));
    }

    /// Review-final F6: Cargo's old `build_dependencies` spelling and
    /// target-specific tables are followed too.
    #[test]
    fn underscore_and_target_dependency_tables_are_followed() {
        let extra = [
            (
                "crates/lib/Cargo.toml",
                "[package]\nname = \"lib\"\nedition = \"2021\"\n[build_dependencies]\nlib2 = { path = \"../lib2\" }\n[target.'cfg(unix)'.dependencies]\nlib3 = { path = \"../lib3\" }\n",
            ),
            ("crates/lib2/Cargo.toml", "[package]\nname = \"lib2\"\n"),
            ("crates/lib3/Cargo.toml", "[package]\nname = \"lib3\"\n"),
        ];
        let d = tree_with_judge("      - run: echo hi\n", &extra);
        assert_eq!(
            d.crates.iter().cloned().collect::<Vec<_>>(),
            ["lib", "lib2", "lib3", "xtask"]
        );
    }

    #[test]
    fn a_workflow_is_fetched_only_through_its_runs_api_path() {
        let step = |t: &str| format!("      - run: echo {t}\n");
        for t in [
            "actions/workflows/other.yml",
            "actions/workflows/other.yml/jobs",
            "workflows/zzz/runs",
            "foo/other.yml/runs",
            "x/workflows/other.yml.bak/runs",
        ] {
            let d = tree_with_judge(&step(t), &[]);
            assert!(!d.files.contains_key(".github/workflows/other.yml"), "{t}");
        }
        let d = tree_with_judge(&step("repos/r/actions/workflows/other.yml/runs"), &[]);
        assert_eq!(
            d.files[".github/workflows/other.yml"],
            "workflow `other.yml` fetched by name in .github/workflows/judge.yml"
        );
    }

    #[test]
    fn a_directory_inside_a_crate_is_expanded_but_the_crate_dir_is_not() {
        let extra = [
            ("crates/lib/data/d.txt", "d\n"),
            ("crates/lib/tests/it.rs", "fn t() {}\n"),
        ];
        let d = tree_with_judge("      - run: ls crates/lib/data crates/lib\n", &extra);
        assert!(d.files.contains_key("crates/lib/data/d.txt"));
        assert!(!d.files.contains_key("crates/lib/tests/it.rs"));
    }

    #[test]
    fn the_walk_runs_to_a_fixpoint_and_adds_only_real_included_files() {
        // lib's m.rs names real.sh; real.sh names deeper.sh: found only on a second round.
        let d = tree_with_judge(
            "      - run: echo hi\n",
            &[
                ("scripts/real.sh", "bash scripts/deeper.sh\n"),
                ("scripts/deeper.sh", "echo d\n"),
            ],
        );
        assert!(d.files.contains_key("scripts/deeper.sh"));
        // Excluded and absent paths are never added.
        let d = tree_with_judge(
            "      - run: cat README.md scripts/none.sh zoo/entries/x/meta.toml\n",
            &[("zoo/entries/x/meta.toml", "id = \"x\"\n")],
        );
        assert!(!d.files.contains_key("README.md") && !d.files.contains_key("scripts/none.sh"));
        assert!(!d.files.contains_key("zoo/entries/x/meta.toml"));
    }

    #[test]
    fn binaries_under_src_bin_are_roots_but_deeper_files_are_not() {
        let extra = [
            (
                "crates/lib/src/bin/tool.rs",
                "fn main() { let _ = \"scripts/from-tool.sh\"; }\n",
            ),
            (
                "crates/lib/src/bin/t2/main.rs",
                "fn main() { let _ = \"scripts/from-t2.sh\"; }\n",
            ),
            (
                "crates/lib/src/bin/t3/other.rs",
                "fn x() { let _ = \"scripts/from-t3.sh\"; }\n",
            ),
            (
                "crates/lib/src/bin/d/x/main.rs",
                "fn main() { let _ = \"scripts/from-d.sh\"; }\n",
            ),
            ("crates/lib/src/bin/notes.txt", "scripts/from-notes.sh\n"),
            (
                "crates/lib/build.rs",
                "fn main() { let _ = \"scripts/from-build.sh\"; }\n",
            ),
            ("scripts/from-tool.sh", "1\n"),
            ("scripts/from-t2.sh", "1\n"),
            ("scripts/from-t3.sh", "1\n"),
            ("scripts/from-d.sh", "1\n"),
            ("scripts/from-notes.sh", "1\n"),
            ("scripts/from-build.sh", "1\n"),
        ];
        let d = tree_with_judge("      - run: echo hi\n", &extra);
        let got: Vec<&str> = ["tool", "t2", "t3", "d", "notes", "build"]
            .into_iter()
            .filter(|n| d.files.contains_key(&format!("scripts/from-{n}.sh")))
            .collect();
        assert_eq!(got, ["tool", "t2", "build"]);
        assert!(d.files.contains_key("crates/lib/src/bin/tool.rs"));
        // [lib] and [[bin]] paths in the manifest are roots too.
        let extra = [
            (
                "crates/lib/Cargo.toml",
                "[package]\nname = \"lib\"\n[lib]\npath = \"core/lib.rs\"\n[[bin]]\nname = \"b\"\npath = \"bins/b.rs\"\n",
            ),
            ("crates/lib/core/lib.rs", "pub fn f() {}\n"),
            ("crates/lib/bins/b.rs", "fn main() {}\n"),
        ];
        let d = tree_with_judge("      - run: echo hi\n", &extra);
        assert!(
            d.files.contains_key("crates/lib/core/lib.rs")
                && d.files.contains_key("crates/lib/bins/b.rs")
        );
        // The default roots stay (over-approximation).
        assert!(d.files.contains_key("crates/lib/src/lib.rs"));
    }

    #[test]
    fn a_wildcard_arm_and_a_second_match_stay_out_of_the_subcommand_arms() {
        let m = main_shape("fn run(cmd: &str) { match other { \"zz\" => {} _ => {} } match cmd { \"a\" => {} _ => {} } }\n").unwrap();
        assert_eq!(m.arms.keys().collect::<Vec<_>>(), ["a"]);
        assert!(m.always.idents.contains("other"));
    }

    #[test]
    fn mod_files_resolve_like_rustc() {
        let t = Tree::from_files(&[
            ("c/src/lib.rs", ""),
            ("c/src/a.rs", ""),
            ("c/src/a/b.rs", ""),
            ("c/src/m/mod.rs", ""),
            ("c/src/inline/deep.rs", ""),
            ("c/src/p/q.rs", ""),
        ]);
        let d = |name: &str, path: Option<&str>, inline: &[&str]| ModDecl {
            name: name.into(),
            path: path.map(String::from),
            inline: inline.iter().map(|s| s.to_string()).collect(),
        };
        assert_eq!(
            mod_file(&t, "c/src/lib.rs", &d("a", None, &[])).unwrap(),
            "c/src/a.rs"
        );
        assert_eq!(
            mod_file(&t, "c/src/a.rs", &d("b", None, &[])).unwrap(),
            "c/src/a/b.rs"
        );
        assert_eq!(
            mod_file(&t, "c/src/lib.rs", &d("m", None, &[])).unwrap(),
            "c/src/m/mod.rs"
        );
        assert_eq!(
            mod_file(&t, "c/src/lib.rs", &d("deep", None, &["inline"])).unwrap(),
            "c/src/inline/deep.rs"
        );
        assert_eq!(
            mod_file(&t, "c/src/lib.rs", &d("pp", Some("p/q.rs"), &[])).unwrap(),
            "c/src/p/q.rs"
        );
        assert!(mod_file(&t, "c/src/lib.rs", &d("zz", None, &[])).is_err());
    }

    #[test]
    fn use_trees_map_imported_names_to_their_module() {
        let f: syn::File =
            syn::parse_str("use m::{A, B as C, n::D};\nuse o::*;\nuse p::E;").unwrap();
        let (mut m, mut g) = (BTreeMap::new(), BTreeSet::new());
        for i in &f.items {
            if let syn::Item::Use(u) = i {
                use_imports(&u.tree, None, &mut m, &mut g);
            }
        }
        let got: Vec<(&str, &str)> = m.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        assert_eq!(got, [("A", "m"), ("C", "m"), ("D", "m"), ("E", "p")]);
        assert_eq!(g.iter().collect::<Vec<_>>(), ["o"]);
    }

    #[test]
    fn workflow_run_names_come_from_the_trigger() {
        assert_eq!(
            workflow_run_names("name: x\non:\n  workflow_run:\n    workflows: [\"A\", \"B\"]\n"),
            ["A", "B"]
        );
        assert!(workflow_run_names("on: push\n").is_empty());
        assert!(workflow_run_names(": : :\n\t").is_empty());
    }

    #[test]
    fn load_reads_a_directory_and_a_git_work_tree() {
        let d = std::env::temp_dir().join(format!("tcb-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::create_dir_all(d.join("target")).unwrap();
        std::fs::write(d.join("a/b/f.txt"), "hi").unwrap();
        std::fs::write(d.join("a/s.sh"), "#!/bin/sh\n").unwrap();
        std::fs::write(d.join("target/skip"), "x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d.join("a/s.sh"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let t = Tree::load(&d).unwrap();
        assert!(t.has("a/b/f.txt") && !t.has("target/skip"));
        assert_eq!(t.text("a/b/f.txt"), Some("hi"));
        assert!(t.is_dir("a/b") && !t.is_dir("a/b/f.txt"));
        assert_eq!(t.under("a").count(), 2);
        #[cfg(unix)]
        assert_eq!(
            (t.mode("a/s.sh"), t.mode("a/b/f.txt")),
            ("100755", "100644")
        );
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .arg("-C")
                .arg(&d)
                .args(args)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "git {args:?}");
        };
        git(&["init", "-q"]);
        git(&["add", "a/b/f.txt"]);
        std::fs::write(d.join("new.txt"), "n").unwrap();
        std::fs::write(d.join(".gitignore"), "ignored.txt\n").unwrap();
        std::fs::write(d.join("ignored.txt"), "i").unwrap();
        let t = Tree::load(&d).unwrap();
        // Staged, new and untracked files are in; an ignored one is not.
        assert!(t.has("a/b/f.txt") && t.has("new.txt") && t.has("a/s.sh"));
        assert!(!t.has("ignored.txt"));
        assert_eq!(t.mode("a/b/f.txt"), "100644");
        let _ = std::fs::remove_dir_all(&d);
    }
}
