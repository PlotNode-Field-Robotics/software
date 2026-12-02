//! The Rust source of one commit, read from the git object store as data
//! (never checked out, built or run) and parsed with `syn`. It feeds the test
//! inventory (`locks/tests.lock`), the escape-hatch inventory
//! (`locks/escape-hatches.lock`) and the mutation plan.
//!
//! - Packages: every `Cargo.toml` under `crates/` with a `[package]` table.
//! - Targets: lib, bins and integration tests (what nextest runs), named the
//!   way nextest names them (`pkg`, `pkg::bin/name`, `pkg::test-name`), plus
//!   examples and benches (scanned, not inventoried).
//! - Modules are followed from each target root through `mod x;`
//!   declarations (`x.rs`, `x/mod.rs`, `#[path]`). A test is a fn with a
//!   `#[test]`-style attribute; its name is its module path, as in nextest.
//! - Test code: integration tests and benches, `#[cfg(test)]` (or
//!   `cfg(all(test, ..))`) items, and `#[test]` fns. Everything else is
//!   shipped code.
//! - Rust files no target reaches (e.g. `include!`d) are still scanned for
//!   escape hatches, as shipped code unless they sit under `tests/` or
//!   `benches/`.
//! - Escape hatches are found on tokens, so a `todo!()` inside another
//!   macro's arguments or a `macro_rules!` body still counts.

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Largest single file read from the tree.
const MAX_FILE: usize = 4 * 1024 * 1024;
/// Largest total read from one tree.
const MAX_TOTAL: usize = 256 * 1024 * 1024;
/// Deepest module nesting followed.
const MAX_DEPTH: usize = 48;

/// The files of one commit that the scans need: Rust sources and manifests
/// under `crates/`, and the lock files under `locks/`.
pub struct Tree {
    pub files: BTreeMap<String, String>,
}

impl Tree {
    /// Read `crates/` and `locks/` at `rev` from the object store. A symlink
    /// or submodule under `crates/` is refused (cargo would follow it).
    pub fn from_git(git_dir: &str, rev: &str) -> Result<Tree, String> {
        let mut a = crate::gitscan::base_args(git_dir);
        a.extend(
            [
                "--literal-pathspecs",
                "ls-tree",
                "-r",
                "-z",
                "--full-tree",
                rev,
                "--",
                "crates",
                "locks",
            ]
            .map(String::from),
        );
        let raw = crate::gitscan::git("ls-tree", &a)?;
        let mut files = BTreeMap::new();
        let mut total = 0usize;
        for entry in raw.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            let entry =
                std::str::from_utf8(entry).map_err(|_| "tree path is not UTF-8".to_string())?;
            let (meta, path) = entry.split_once('\t').ok_or("bad ls-tree line")?;
            let f: Vec<&str> = meta.split(' ').collect();
            if f.len() != 3 {
                return Err("bad ls-tree line".into());
            }
            let shown = crate::util::truncate(path, 200);
            if path.starts_with("crates/") && (f[1] != "blob" || f[0] == "120000") {
                return Err(format!(
                    "{shown}: symlink or submodule under crates/ (mode {}); refused",
                    f[0]
                ));
            }
            let wanted = path.ends_with(".rs")
                || path.ends_with("/Cargo.toml")
                || (path.starts_with("locks/") && path.ends_with(".lock"));
            if !wanted || f[1] != "blob" {
                continue;
            }
            let mut c = crate::gitscan::base_args(git_dir);
            c.extend(["cat-file", "blob", f[2]].map(String::from));
            let data = crate::gitscan::git("cat-file", &c)?;
            if data.len() > MAX_FILE {
                return Err(format!("{shown}: file too large to scan"));
            }
            total += data.len();
            if total > MAX_TOTAL {
                return Err("tree too large to scan".into());
            }
            let text = String::from_utf8(data).map_err(|_| format!("{shown}: not UTF-8"))?;
            files.insert(path.to_string(), text);
        }
        Ok(Tree { files })
    }

    pub fn get(&self, path: &str) -> Option<&str> {
        self.files.get(path).map(String::as_str)
    }
}

/// An escape hatch: something that switches a check off or stubs code out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Hatch {
    /// `todo!` in shipped code.
    Todo,
    /// `unimplemented!` in shipped code.
    Unimplemented,
    /// `#[ignore]` anywhere.
    Ignore,
    /// `#[allow(..)]` / `#[expect(..)]` in shipped code.
    Allow,
    /// `#[mutants::skip]` anywhere.
    MutantsSkip,
    /// `#[cfg_attr(test, ..)]` in shipped code.
    CfgAttrTest,
    /// Shipped code that differs under test: `cfg(not(test))`, `cfg(any(test, ..))`, `cfg!(test)`.
    CfgTestDivergence,
}

impl Hatch {
    pub const ALL: [Hatch; 7] = [
        Hatch::Todo,
        Hatch::Unimplemented,
        Hatch::Ignore,
        Hatch::Allow,
        Hatch::MutantsSkip,
        Hatch::CfgAttrTest,
        Hatch::CfgTestDivergence,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Hatch::Todo => "todo!",
            Hatch::Unimplemented => "unimplemented!",
            Hatch::Ignore => "ignore",
            Hatch::Allow => "allow",
            Hatch::MutantsSkip => "mutants::skip",
            Hatch::CfgAttrTest => "cfg_attr(test)",
            Hatch::CfgTestDivergence => "cfg-test-divergence",
        }
    }

    pub fn parse(s: &str) -> Option<Hatch> {
        Hatch::ALL.into_iter().find(|h| h.label() == s)
    }
}

/// One escape hatch found in the tree.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HatchHit {
    pub kind: Hatch,
    pub file: String,
    /// Module path and item name, e.g. `parse::Reader::next` or `(file)`.
    pub item: String,
    /// First 16 hex chars of the sha256 of the item's tokens.
    pub hash: String,
}

/// One test function, named as nextest names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TestFn {
    /// nextest binary id: `pkg`, `pkg::bin/name` or `pkg::test-name`.
    pub binary: String,
    /// Module path and fn name: `tests::adds`.
    pub name: String,
    pub package: String,
    pub file: String,
    /// Hash of the test fn's tokens (body and attributes).
    pub hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    /// Package directory, e.g. `crates/xtask`.
    pub dir: String,
}

#[derive(Debug, Default)]
pub struct Scan {
    pub packages: Vec<Package>,
    pub tests: Vec<TestFn>,
    pub hatches: Vec<HatchHit>,
}

impl Scan {
    /// Package that owns `path` (longest package directory prefix).
    pub fn package_of(&self, path: &str) -> Option<&Package> {
        self.packages
            .iter()
            .filter(|p| path.starts_with(&format!("{}/", p.dir)))
            .max_by_key(|p| p.dir.len())
    }
}

pub fn hash_str(s: &str) -> String {
    let d = Sha256::digest(s.as_bytes());
    d.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn hash_tokens<T: ToTokens>(t: &T) -> String {
    hash_str(&t.to_token_stream().to_string())
}

fn ident_name(i: &proc_macro2::Ident) -> String {
    let s = i.to_string();
    s.strip_prefix("r#").map(str::to_string).unwrap_or(s)
}

fn dirname(p: &str) -> &str {
    p.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

fn join(dir: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = if dir.is_empty() {
        vec![]
    } else {
        dir.split('/').collect()
    };
    for c in rel.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    parts.join("/")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CfgClass {
    NoTest,
    TestOnly,
    Divergent,
}

fn mentions_test(ts: &TokenStream) -> bool {
    ts.clone().into_iter().any(|t| match t {
        TokenTree::Ident(i) => ident_name(&i) == "test",
        TokenTree::Group(g) => mentions_test(&g.stream()),
        _ => false,
    })
}

/// Split a token stream at top-level commas.
fn split_commas(ts: &TokenStream) -> Vec<TokenStream> {
    let mut out = vec![];
    let mut cur: Vec<TokenTree> = vec![];
    for t in ts.clone() {
        match &t {
            TokenTree::Punct(p) if p.as_char() == ',' => {
                out.push(cur.drain(..).collect());
            }
            _ => cur.push(t),
        }
    }
    if !cur.is_empty() {
        out.push(cur.into_iter().collect());
    }
    out
}

fn is_word(ts: &TokenStream, w: &str) -> bool {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    matches!(v.as_slice(), [TokenTree::Ident(i)] if ident_name(i) == w)
}

/// A `cfg(..)` predicate: no `test`, test-only (`test`, `all(test, ..)`), or divergent.
fn cfg_class(pred: &TokenStream) -> CfgClass {
    if !mentions_test(pred) {
        return CfgClass::NoTest;
    }
    if is_word(pred, "test") {
        return CfgClass::TestOnly;
    }
    let v: Vec<TokenTree> = pred.clone().into_iter().collect();
    if let [TokenTree::Ident(i), TokenTree::Group(g)] = v.as_slice()
        && ident_name(i) == "all"
        && g.delimiter() == Delimiter::Parenthesis
        && split_commas(&g.stream()).iter().any(|c| is_word(c, "test"))
    {
        return CfgClass::TestOnly;
    }
    CfgClass::Divergent
}

fn path_segs(p: &syn::Path) -> Vec<String> {
    p.segments.iter().map(|s| ident_name(&s.ident)).collect()
}

/// Is this attribute `#[cfg(<test-only predicate>)]`?
fn attr_test_only(a: &syn::Attribute) -> bool {
    match &a.meta {
        syn::Meta::List(l) if path_segs(&l.path) == ["cfg"] => {
            cfg_class(&l.tokens) == CfgClass::TestOnly
        }
        _ => false,
    }
}

/// `#[test]`, `#[tokio::test]` and similar (last segment `test`, no arguments).
fn is_test_attr(a: &syn::Attribute) -> bool {
    matches!(&a.meta, syn::Meta::Path(p) if path_segs(p).last().map(String::as_str) == Some("test"))
}

fn classify_meta(m: &syn::Meta, in_test: bool, out: &mut Vec<Hatch>) {
    let segs = path_segs(m.path());
    let last = segs.last().map(String::as_str).unwrap_or("");
    let std_like = segs.len() == 1 || matches!(segs[0].as_str(), "core" | "std");
    match last {
        "ignore" if std_like => out.push(Hatch::Ignore),
        "skip" if segs.iter().any(|s| s == "mutants") => out.push(Hatch::MutantsSkip),
        "allow" | "expect" if std_like && !in_test => out.push(Hatch::Allow),
        "cfg_attr" => {
            if let syn::Meta::List(l) = m {
                let parts = split_commas(&l.tokens);
                if let Some(pred) = parts.first()
                    && mentions_test(pred)
                    && !in_test
                {
                    out.push(Hatch::CfgAttrTest);
                }
                for p in parts.iter().skip(1) {
                    if let Ok(inner) = syn::parse2::<syn::Meta>(p.clone()) {
                        classify_meta(&inner, in_test, out);
                    }
                }
            }
        }
        "cfg" if segs.len() == 1 && !in_test => {
            if let syn::Meta::List(l) = m
                && cfg_class(&l.tokens) == CfgClass::Divergent
            {
                out.push(Hatch::CfgTestDivergence);
            }
        }
        _ => {}
    }
}

fn is_punct(t: Option<&TokenTree>, c: char) -> bool {
    matches!(t, Some(TokenTree::Punct(p)) if p.as_char() == c)
}

/// Escape hatches in a token stream (attributes and macro calls, at any depth).
pub fn scan_tokens(ts: &TokenStream, in_test: bool, out: &mut Vec<Hatch>) {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    let mut i = 0;
    while i < v.len() {
        match &v[i] {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                let j = if is_punct(v.get(i + 1), '!') {
                    i + 2
                } else {
                    i + 1
                };
                if let Some(TokenTree::Group(g)) = v.get(j)
                    && g.delimiter() == Delimiter::Bracket
                {
                    if let Ok(m) = syn::parse2::<syn::Meta>(g.stream()) {
                        classify_meta(&m, in_test, out);
                    }
                    i = j + 1;
                    continue;
                }
            }
            TokenTree::Ident(id) if !in_test => {
                let s = ident_name(id);
                let bang = is_punct(v.get(i + 1), '!');
                // `todo!()`, `std::todo!()`, `use core::todo as later;`.
                let pathed = i >= 2 && is_punct(v.get(i - 1), ':') && is_punct(v.get(i - 2), ':');
                match s.as_str() {
                    "todo" if bang || pathed => out.push(Hatch::Todo),
                    "unimplemented" if bang || pathed => out.push(Hatch::Unimplemented),
                    "cfg" if bang => {
                        if let Some(TokenTree::Group(g)) = v.get(i + 2)
                            && mentions_test(&g.stream())
                        {
                            out.push(Hatch::CfgTestDivergence);
                        }
                    }
                    _ => {}
                }
            }
            TokenTree::Group(g) => scan_tokens(&g.stream(), in_test, out),
            _ => {}
        }
        i += 1;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Lib,
    Bin,
    Test,
    Example,
    Bench,
}

struct Target {
    kind: Kind,
    name: String,
    root: String,
}

fn table<'a>(t: &'a toml::Table, k: &str) -> Option<&'a toml::Table> {
    t.get(k).and_then(toml::Value::as_table)
}

fn targets(tree: &Tree, pkg: &Package, manifest: &toml::Table) -> Vec<Target> {
    let dir = &pkg.dir;
    let has = |rel: &str| tree.get(&format!("{dir}/{rel}")).is_some();
    let auto = |k: &str| {
        table(manifest, "package")
            .and_then(|p| p.get(k))
            .and_then(toml::Value::as_bool)
            .unwrap_or(true)
    };
    let mut out: Vec<Target> = vec![];
    let push = |out: &mut Vec<Target>, kind, name: String, rel: String| {
        let root = join(dir, &rel);
        if tree.get(&root).is_some() && !out.iter().any(|t| t.root == root && t.kind == kind) {
            out.push(Target { kind, name, root });
        }
    };
    // lib
    let lib_path = table(manifest, "lib")
        .and_then(|l| l.get("path"))
        .and_then(toml::Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| "src/lib.rs".into());
    push(&mut out, Kind::Lib, pkg.name.clone(), lib_path);
    // explicit [[bin]], [[test]], [[example]], [[bench]]
    for (key, kind, default_dir) in [
        ("bin", Kind::Bin, "src/bin"),
        ("test", Kind::Test, "tests"),
        ("example", Kind::Example, "examples"),
        ("bench", Kind::Bench, "benches"),
    ] {
        for t in manifest
            .get(key)
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_table)
        {
            let Some(name) = t.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let path = match t.get("path").and_then(toml::Value::as_str) {
                Some(p) => p.to_string(),
                None if kind == Kind::Bin && name == pkg.name && has("src/main.rs") => {
                    "src/main.rs".into()
                }
                None if has(&format!("{default_dir}/{name}/main.rs")) => {
                    format!("{default_dir}/{name}/main.rs")
                }
                None => format!("{default_dir}/{name}.rs"),
            };
            push(&mut out, kind, name.to_string(), path);
        }
    }
    // auto-discovered targets
    let auto_dir = |out: &mut Vec<Target>, key: &str, kind, sub: &str| {
        if !auto(key) {
            return;
        }
        let prefix = format!("{dir}/{sub}/");
        let mut found: BTreeMap<String, String> = BTreeMap::new();
        for p in tree.files.keys() {
            let Some(rest) = p.strip_prefix(&prefix) else {
                continue;
            };
            let parts: Vec<&str> = rest.split('/').collect();
            match parts.as_slice() {
                [f] if f.ends_with(".rs") => {
                    found.insert(f.trim_end_matches(".rs").to_string(), format!("{sub}/{f}"));
                }
                [d, "main.rs"] => {
                    found.insert(d.to_string(), format!("{sub}/{d}/main.rs"));
                }
                _ => {}
            }
        }
        for (name, rel) in found {
            push(out, kind, name, rel);
        }
    };
    if auto("autobins") && has("src/main.rs") {
        let main = join(dir, "src/main.rs");
        if !out.iter().any(|t| t.root == main) {
            out.push(Target {
                kind: Kind::Bin,
                name: pkg.name.clone(),
                root: main,
            });
        }
    }
    auto_dir(&mut out, "autobins", Kind::Bin, "src/bin");
    auto_dir(&mut out, "autotests", Kind::Test, "tests");
    auto_dir(&mut out, "autoexamples", Kind::Example, "examples");
    auto_dir(&mut out, "autobenches", Kind::Bench, "benches");
    out
}

#[derive(Clone)]
struct Ctx {
    package: String,
    /// nextest binary id, or None for targets nextest does not run.
    binary: Option<String>,
    modpath: Vec<String>,
    file: String,
    /// Directory for child `mod x;` files.
    dir: String,
    /// Inside an inline `mod x { .. }` block (affects `#[path]`).
    inline: bool,
    in_test: bool,
    depth: usize,
}

struct Walker<'a> {
    tree: &'a Tree,
    out: &'a mut Scan,
    /// Files already scanned for escape hatches.
    scanned: BTreeSet<String>,
}

impl Ctx {
    fn label(&self, name: &str) -> String {
        let mut p = self.modpath.clone();
        p.push(name.to_string());
        p.join("::")
    }
}

fn type_label(t: &syn::Type) -> String {
    t.to_token_stream().to_string().replace(' ', "")
}

impl Walker<'_> {
    fn hit(&mut self, ctx: &Ctx, record: bool, kinds: Vec<Hatch>, item: String, hash: String) {
        if !record {
            return;
        }
        for kind in kinds {
            self.out.hatches.push(HatchHit {
                kind,
                file: ctx.file.clone(),
                item: item.clone(),
                hash: hash.clone(),
            });
        }
    }

    fn scan_item<T: ToTokens>(
        &mut self,
        ctx: &Ctx,
        record: bool,
        t: &T,
        in_test: bool,
        item: String,
    ) {
        if !record {
            return;
        }
        let ts = t.to_token_stream();
        let mut k = vec![];
        scan_tokens(&ts, in_test, &mut k);
        if !k.is_empty() {
            let h = hash_str(&ts.to_string());
            self.hit(ctx, record, k, item, h);
        }
    }

    fn scan_attrs(
        &mut self,
        ctx: &Ctx,
        record: bool,
        attrs: &[syn::Attribute],
        in_test: bool,
        item: String,
        hash: String,
    ) {
        if !record {
            return;
        }
        let mut k = vec![];
        for a in attrs {
            scan_tokens(&a.to_token_stream(), in_test, &mut k);
        }
        self.hit(ctx, record, k, item, hash);
    }

    fn walk_file(&mut self, ctx: Ctx) -> Result<(), String> {
        if ctx.depth > MAX_DEPTH {
            return Err(format!("{}: modules nested too deep", ctx.file));
        }
        let Some(text) = self.tree.get(&ctx.file) else {
            return Ok(()); // a missing module file fails the build, not this scan
        };
        let record = self.scanned.insert(ctx.file.clone());
        let f = syn::parse_file(text).map_err(|e| {
            format!(
                "{}: does not parse as Rust ({})",
                crate::util::truncate(&ctx.file, 200),
                crate::util::truncate(&e.to_string(), 120)
            )
        })?;
        let mut ctx = ctx;
        if f.attrs.iter().any(attr_test_only) {
            ctx.in_test = true;
        }
        let h = hash_str(
            &f.attrs
                .iter()
                .map(|a| a.to_token_stream().to_string())
                .collect::<Vec<_>>()
                .join("\n"),
        );
        self.scan_attrs(&ctx, record, &f.attrs, ctx.in_test, ctx.label("(file)"), h);
        self.walk_items(&f.items, &ctx, record)
    }

    fn walk_items(&mut self, items: &[syn::Item], ctx: &Ctx, record: bool) -> Result<(), String> {
        for item in items {
            self.walk_item(item, ctx, record)?;
        }
        Ok(())
    }

    fn walk_item(&mut self, item: &syn::Item, ctx: &Ctx, record: bool) -> Result<(), String> {
        use syn::Item;
        let attrs: &[syn::Attribute] = match item {
            Item::Const(i) => &i.attrs,
            Item::Enum(i) => &i.attrs,
            Item::ExternCrate(i) => &i.attrs,
            Item::Fn(i) => &i.attrs,
            Item::ForeignMod(i) => &i.attrs,
            Item::Impl(i) => &i.attrs,
            Item::Macro(i) => &i.attrs,
            Item::Mod(i) => &i.attrs,
            Item::Static(i) => &i.attrs,
            Item::Struct(i) => &i.attrs,
            Item::Trait(i) => &i.attrs,
            Item::TraitAlias(i) => &i.attrs,
            Item::Type(i) => &i.attrs,
            Item::Union(i) => &i.attrs,
            Item::Use(i) => &i.attrs,
            _ => &[],
        };
        let in_test = ctx.in_test || attrs.iter().any(attr_test_only);
        match item {
            Item::Mod(m) => {
                let name = ident_name(&m.ident);
                let label = ctx.label(&name);
                let h = hash_tokens(m);
                self.scan_attrs(ctx, record, &m.attrs, in_test, label, h);
                let mut child = ctx.clone();
                child.modpath.push(name.clone());
                child.in_test = in_test;
                child.depth += 1;
                if let Some((_, items)) = &m.content {
                    child.dir = join(&ctx.dir, &name);
                    child.inline = true;
                    return self.walk_items(items, &child, record);
                }
                let path_attr = m.attrs.iter().find_map(|a| match &a.meta {
                    syn::Meta::NameValue(nv) if path_segs(&nv.path) == ["path"] => {
                        match &nv.value {
                            syn::Expr::Lit(syn::ExprLit {
                                lit: syn::Lit::Str(s),
                                ..
                            }) => Some(s.value()),
                            _ => None,
                        }
                    }
                    _ => None,
                });
                let file = match path_attr {
                    Some(p) => {
                        let base = if ctx.inline {
                            ctx.dir.clone()
                        } else {
                            dirname(&ctx.file).to_string()
                        };
                        join(&base, &p)
                    }
                    None => {
                        let a = join(&ctx.dir, &format!("{name}.rs"));
                        if self.tree.get(&a).is_some() {
                            a
                        } else {
                            join(&ctx.dir, &format!("{name}/mod.rs"))
                        }
                    }
                };
                child.dir = if file.ends_with("/mod.rs")
                    || m.attrs.iter().any(|a| path_segs(a.path()) == ["path"])
                {
                    dirname(&file).to_string()
                } else {
                    join(&ctx.dir, &name)
                };
                child.file = file;
                child.inline = false;
                self.walk_file(child)
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_attr) => {
                let name = ident_name(&f.sig.ident);
                let hash = hash_tokens(f);
                if let Some(b) = &ctx.binary {
                    self.out.tests.push(TestFn {
                        binary: b.clone(),
                        name: ctx.label(&name),
                        package: ctx.package.clone(),
                        file: ctx.file.clone(),
                        hash,
                    });
                }
                self.scan_item(ctx, record, f, true, ctx.label(&name));
                Ok(())
            }
            Item::Impl(i) => {
                let base = match &i.trait_ {
                    Some((p, _)) => format!(
                        "<impl {} for {}>",
                        p.to_token_stream().to_string().replace(' ', ""),
                        type_label(&i.self_ty)
                    ),
                    None => format!("<impl {}>", type_label(&i.self_ty)),
                };
                let label = ctx.label(&base);
                self.scan_attrs(
                    ctx,
                    record,
                    &i.attrs,
                    in_test,
                    label.clone(),
                    hash_tokens(i),
                );
                for ii in &i.items {
                    let (name, iattrs): (String, &[syn::Attribute]) = match ii {
                        syn::ImplItem::Fn(f) => (ident_name(&f.sig.ident), &f.attrs),
                        syn::ImplItem::Const(c) => (ident_name(&c.ident), &c.attrs),
                        syn::ImplItem::Type(t) => (ident_name(&t.ident), &t.attrs),
                        _ => ("(item)".into(), &[]),
                    };
                    let t = in_test || iattrs.iter().any(attr_test_only);
                    self.scan_item(ctx, record, ii, t, format!("{label}::{name}"));
                }
                Ok(())
            }
            Item::Trait(t) => {
                let label = ctx.label(&ident_name(&t.ident));
                self.scan_attrs(
                    ctx,
                    record,
                    &t.attrs,
                    in_test,
                    label.clone(),
                    hash_tokens(t),
                );
                for ti in &t.items {
                    let (name, iattrs): (String, &[syn::Attribute]) = match ti {
                        syn::TraitItem::Fn(f) => (ident_name(&f.sig.ident), &f.attrs),
                        syn::TraitItem::Const(c) => (ident_name(&c.ident), &c.attrs),
                        syn::TraitItem::Type(t) => (ident_name(&t.ident), &t.attrs),
                        _ => ("(item)".into(), &[]),
                    };
                    let it = in_test || iattrs.iter().any(attr_test_only);
                    self.scan_item(ctx, record, ti, it, format!("{label}::{name}"));
                }
                Ok(())
            }
            other => {
                let name = match other {
                    Item::Const(i) => ident_name(&i.ident),
                    Item::Enum(i) => ident_name(&i.ident),
                    Item::Fn(i) => ident_name(&i.sig.ident),
                    Item::Static(i) => ident_name(&i.ident),
                    Item::Struct(i) => ident_name(&i.ident),
                    Item::TraitAlias(i) => ident_name(&i.ident),
                    Item::Type(i) => ident_name(&i.ident),
                    Item::Union(i) => ident_name(&i.ident),
                    Item::ExternCrate(i) => format!("(extern crate {})", ident_name(&i.ident)),
                    Item::Macro(i) => match &i.ident {
                        Some(id) => format!("(macro {})", ident_name(id)),
                        None => format!("({}!)", path_segs(&i.mac.path).join("::")),
                    },
                    Item::Use(_) => "(use)".into(),
                    Item::ForeignMod(_) => "(extern)".into(),
                    _ => "(item)".into(),
                };
                self.scan_item(ctx, record, other, in_test, ctx.label(&name));
                Ok(())
            }
        }
    }
}

/// Escape hatches in a file no target reaches: parsed if possible, else lexed.
fn scan_orphan(
    path: &str,
    text: &str,
    in_test: bool,
    out: &mut Vec<HatchHit>,
) -> Result<(), String> {
    let ts: TokenStream = match syn::parse_file(text) {
        Ok(f) => f.to_token_stream(),
        Err(_) => text.parse().map_err(|_| {
            format!(
                "{}: does not lex as Rust; refused",
                crate::util::truncate(path, 200)
            )
        })?,
    };
    let mut k = vec![];
    scan_tokens(&ts, in_test, &mut k);
    let h = hash_str(text);
    for kind in k {
        out.push(HatchHit {
            kind,
            file: path.to_string(),
            item: "(file)".into(),
            hash: h.clone(),
        });
    }
    Ok(())
}

/// Scan the tree: packages, tests and escape hatches.
pub fn scan(tree: &Tree) -> Result<Scan, String> {
    let mut out = Scan::default();
    let mut manifests = vec![];
    for (path, text) in &tree.files {
        if !(path.starts_with("crates/") && path.ends_with("/Cargo.toml")) {
            continue;
        }
        let m: toml::Table = toml::from_str(text).map_err(|e| {
            format!(
                "{}: bad TOML ({})",
                crate::util::truncate(path, 200),
                crate::util::truncate(&e.to_string(), 120)
            )
        })?;
        let Some(name) = table(&m, "package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
        else {
            continue;
        };
        let pkg = Package {
            name: name.to_string(),
            dir: dirname(path).to_string(),
        };
        out.packages.push(pkg.clone());
        manifests.push((pkg, m));
    }
    let mut w = Walker {
        tree,
        out: &mut out,
        scanned: BTreeSet::new(),
    };
    for (pkg, m) in &manifests {
        for t in targets(tree, pkg, m) {
            let binary = match t.kind {
                Kind::Lib => Some(pkg.name.clone()),
                Kind::Bin => Some(format!("{}::bin/{}", pkg.name, t.name)),
                Kind::Test => Some(format!("{}::{}", pkg.name, t.name)),
                Kind::Example | Kind::Bench => None,
            };
            let ctx = Ctx {
                package: pkg.name.clone(),
                binary,
                modpath: vec![],
                dir: dirname(&t.root).to_string(),
                file: t.root.clone(),
                inline: false,
                in_test: matches!(t.kind, Kind::Test | Kind::Bench),
                depth: 0,
            };
            w.walk_file(ctx)?;
        }
    }
    let scanned = std::mem::take(&mut w.scanned);
    let mut orphans = vec![];
    for (path, text) in &tree.files {
        if !path.starts_with("crates/") || !path.ends_with(".rs") || scanned.contains(path) {
            continue;
        }
        let rel = out
            .package_of(path)
            .map(|p| path[p.dir.len() + 1..].to_string())
            .unwrap_or_else(|| path.clone());
        let in_test = rel.starts_with("tests/") || rel.starts_with("benches/");
        scan_orphan(path, text, in_test, &mut orphans)?;
    }
    out.hatches.extend(orphans);
    out.tests.sort();
    out.hatches.sort();
    Ok(out)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn tree(files: &[(&str, &str)]) -> Tree {
        Tree {
            files: files
                .iter()
                .map(|(p, t)| (p.to_string(), t.to_string()))
                .collect(),
        }
    }

    const MANIFEST: &str = "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n";

    fn kinds(s: &Scan) -> Vec<(&'static str, String)> {
        s.hatches
            .iter()
            .map(|h| (h.kind.label(), h.item.clone()))
            .collect()
    }

    #[test]
    fn tests_are_named_like_nextest() {
        let t = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            (
                "crates/demo/src/lib.rs",
                "mod a;\n#[cfg(test)]\nmod tests {\n #[test]\n fn one() {}\n mod deep { #[test] fn two() {} }\n}\n",
            ),
            ("crates/demo/src/a.rs", "mod b;\n#[test]\nfn in_a() {}\n"),
            (
                "crates/demo/src/a/b.rs",
                "#[tokio::test]\nasync fn in_b() {}\n",
            ),
            ("crates/demo/src/main.rs", "#[test]\nfn m() {}\n"),
            ("crates/demo/src/bin/tool.rs", "#[test]\nfn t() {}\n"),
            ("crates/demo/tests/cli.rs", "#[test]\nfn c() {}\n"),
            (
                "crates/demo/tests/fixtures/data.rs",
                "fn not_a_target() {}\n",
            ),
            ("crates/demo/examples/ex.rs", "#[test]\nfn e() {}\n"),
        ]);
        let s = scan(&t).unwrap();
        let names: Vec<String> = s
            .tests
            .iter()
            .map(|t| format!("{} {}", t.binary, t.name))
            .collect();
        assert_eq!(
            names,
            vec![
                "demo a::b::in_b",
                "demo a::in_a",
                "demo tests::deep::two",
                "demo tests::one",
                "demo::bin/demo m",
                "demo::bin/tool t",
                "demo::cli c",
            ]
        );
        assert!(s.hatches.is_empty(), "{:?}", s.hatches);
    }

    #[test]
    fn explicit_targets_and_path_attributes() {
        let t = tree(&[
            (
                "crates/x/Cargo.toml",
                "[package]\nname = \"x-y\"\nversion = \"0.0.0\"\n[lib]\nname = \"x_y\"\npath = \"src/core.rs\"\n[[bin]]\nname = \"x-y\"\npath = \"src/main.rs\"\n[[test]]\nname = \"it\"\npath = \"checks/it.rs\"\n",
            ),
            (
                "crates/x/src/core.rs",
                "#[path = \"other/impl_.rs\"]\nmod imp;\n",
            ),
            ("crates/x/src/other/impl_.rs", "#[test]\nfn p() {}\n"),
            ("crates/x/src/main.rs", "#[test]\nfn m() {}\n"),
            ("crates/x/checks/it.rs", "#[test]\nfn i() {}\n"),
        ]);
        let s = scan(&t).unwrap();
        let names: Vec<String> = s
            .tests
            .iter()
            .map(|t| format!("{} {}", t.binary, t.name))
            .collect();
        assert_eq!(names, vec!["x-y imp::p", "x-y::bin/x-y m", "x-y::it i"]);
    }

    #[test]
    fn escape_hatches_in_shipped_code_only() {
        let lib = r#"
#![allow(dead_code)]
pub fn a() -> u8 { todo!() }
pub fn b() -> u8 { std::unimplemented!("later") }
pub fn c() -> Vec<u8> { vec![todo!()] }
macro_rules! later { () => { unimplemented!() } }
use core::todo as soon;
#[allow(clippy::all)]
pub struct S;
impl S {
    #[mutants::skip]
    pub fn m(&self) {}
    #[cfg_attr(test, allow(unused))]
    pub fn n(&self) {}
}
#[cfg(not(test))]
pub fn real() {}
pub fn branch() -> bool { cfg!(test) }
pub fn ok() -> &'static str { "todo!() in a string" } // todo!() in a comment
pub fn todo_list() -> u8 { let todo = 1; todo }
#[cfg(test)]
mod tests {
    fn helper() { todo!() }
    #[allow(unused)]
    #[test]
    fn t() { unimplemented!() }
    #[test]
    #[ignore = "flaky"]
    fn skipped() {}
}
"#;
        let t = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", lib),
            (
                "crates/demo/tests/it.rs",
                "#[allow(unused)] fn h() { todo!() }\n",
            ),
        ]);
        let s = scan(&t).unwrap();
        assert_eq!(
            kinds(&s),
            vec![
                ("todo!", "(use)".into()),
                ("todo!", "a".into()),
                ("todo!", "c".into()),
                ("unimplemented!", "(macro later)".into()),
                ("unimplemented!", "b".into()),
                ("ignore", "tests::skipped".into()),
                ("allow", "(file)".into()),
                ("allow", "<impl S>::n".into()),
                ("allow", "S".into()),
                ("mutants::skip", "<impl S>::m".into()),
                ("cfg_attr(test)", "<impl S>::n".into()),
                ("cfg-test-divergence", "branch".into()),
                ("cfg-test-divergence", "real".into()),
            ]
        );
    }

    #[test]
    fn orphan_files_are_scanned_and_hashes_track_the_item() {
        let t = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            (
                "crates/demo/src/lib.rs",
                "pub fn f() -> u8 { include!(\"gen.rs\") }\n",
            ),
            ("crates/demo/src/gen.rs", "todo!()\n"),
        ]);
        let s = scan(&t).unwrap();
        assert_eq!(kinds(&s), vec![("todo!", "(file)".into())]);
        assert_eq!(s.hatches[0].file, "crates/demo/src/gen.rs");

        let one = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", "pub fn f() -> u8 { todo!() }\n"),
        ]);
        let two = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            (
                "crates/demo/src/lib.rs",
                "pub fn f() -> u8 {\n    todo!()\n}\n",
            ),
        ]);
        let three = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            (
                "crates/demo/src/lib.rs",
                "pub fn f() -> u8 { 1; todo!() }\n",
            ),
        ]);
        let h = |t: &Tree| scan(t).unwrap().hatches[0].hash.clone();
        assert_eq!(h(&one), h(&two), "formatting does not change the hash");
        assert_ne!(h(&one), h(&three), "a code change does");
    }

    #[test]
    fn cfg_predicates_are_classified() {
        let c = |s: &str| cfg_class(&s.parse().unwrap());
        assert_eq!(c("test"), CfgClass::TestOnly);
        assert_eq!(c("all(test, feature = \"x\")"), CfgClass::TestOnly);
        assert_eq!(c("not(test)"), CfgClass::Divergent);
        assert_eq!(c("any(test, unix)"), CfgClass::Divergent);
        assert_eq!(c("feature = \"test\""), CfgClass::NoTest);
        assert_eq!(c("unix"), CfgClass::NoTest);
    }

    #[test]
    fn unparseable_target_fails_closed() {
        let t = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", "pub fn f( {\n"),
        ]);
        assert!(scan(&t).unwrap_err().contains("does not parse"));
    }

    fn names(s: &Scan) -> Vec<String> {
        s.tests
            .iter()
            .map(|t| format!("{} {}", t.binary, t.name))
            .collect()
    }

    fn items(s: &Scan) -> Vec<String> {
        s.hatches.iter().map(|h| h.item.clone()).collect()
    }

    fn lib_scan(lib: &str) -> Scan {
        scan(&tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", lib),
        ]))
        .unwrap()
    }

    #[test]
    fn package_of_picks_the_longest_directory_prefix() {
        let pkg = |n: &str, d: &str| Package {
            name: n.into(),
            dir: d.into(),
        };
        let s = Scan {
            packages: vec![pkg("a", "crates/a"), pkg("b", "crates/a/b")],
            ..Scan::default()
        };
        let of = |p: &str| s.package_of(p).map(|p| p.name.clone());
        assert_eq!(of("crates/a/src/lib.rs"), Some("a".into()));
        assert_eq!(of("crates/a/b/src/lib.rs"), Some("b".into()));
        assert_eq!(of("crates/ab/src/lib.rs"), None, "a prefix is a directory");
        assert_eq!(of("elsewhere/x.rs"), None);
    }

    // ---- Tree::from_git: a real object store, read as data ----

    pub struct Repo {
        pub dir: std::path::PathBuf,
    }

    impl Repo {
        pub fn new(tag: &str) -> Repo {
            let dir =
                std::env::temp_dir().join(format!("xtask-rustsrc-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let r = Repo { dir };
            r.git(&["init", "-q"]);
            r
        }

        pub fn git(&self, args: &[&str]) -> String {
            let mut a: Vec<String> = vec!["-C".into(), self.dir.to_str().unwrap().into()];
            a.extend(args.iter().map(|s| s.to_string()));
            String::from_utf8(crate::gitscan::git("test", &a).unwrap())
                .unwrap()
                .trim()
                .to_string()
        }

        pub fn git_dir(&self) -> String {
            self.dir.join(".git").to_str().unwrap().to_string()
        }

        pub fn blob(&self, content: &[u8]) -> String {
            let f = self.dir.join("blob.tmp");
            std::fs::write(&f, content).unwrap();
            self.git(&["hash-object", "-w", f.to_str().unwrap()])
        }

        /// A tree object holding `(mode, blob, path)` entries; returns its id.
        pub fn tree(&self, entries: &[(&str, &str, &str)]) -> String {
            let mut a = vec!["update-index".to_string(), "--add".to_string()];
            for (mode, sha, path) in entries {
                a.push("--cacheinfo".into());
                a.push(format!("{mode},{sha},{path}"));
            }
            let a: Vec<&str> = a.iter().map(String::as_str).collect();
            self.git(&a);
            self.git(&["write-tree"])
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn from_git_reads_only_sources_manifests_and_locks() {
        let r = Repo::new("wanted");
        let b = r.blob(b"fn x() {}\n");
        let t = r.tree(&[
            ("100644", &b, "crates/v/src/lib.rs"),
            ("100644", &b, "crates/v/Cargo.toml"),
            ("100644", &b, "crates/Cargo.toml"),
            ("100644", &b, "crates/v/notCargo.toml"),
            ("100644", &b, "crates/v/README.md"),
            ("100644", &b, "crates/v/data.lock"),
            ("100644", &b, "locks/tests.lock"),
            ("100644", &b, "locks/notes.txt"),
            ("100644", &b, "locks/code.rs"),
            ("100644", &b, "other/x.rs"),
            ("100644", &b, "other/x.lock"),
        ]);
        let tree = Tree::from_git(&r.git_dir(), &t).unwrap();
        let got: Vec<&str> = tree.files.keys().map(String::as_str).collect();
        assert_eq!(
            got,
            vec![
                "crates/Cargo.toml",
                "crates/v/Cargo.toml",
                "crates/v/src/lib.rs",
                "locks/code.rs",
                "locks/tests.lock",
            ]
        );
        assert_eq!(tree.get("locks/tests.lock"), Some("fn x() {}\n"));
        assert_eq!(tree.get("crates/v/README.md"), None);
    }

    #[test]
    fn from_git_refuses_symlinks_and_submodules_under_crates_only() {
        let r = Repo::new("links");
        let b = r.blob(b"fn x() {}\n");
        let target = r.blob(b"../../elsewhere");
        let refused = |entries: &[(&str, &str, &str)]| {
            let t = r.tree(entries);
            Tree::from_git(&r.git_dir(), &t).err()
        };
        // Reset the index between trees.
        let e = refused(&[("120000", &target, "crates/v/src/link.rs")]).unwrap();
        assert!(e.contains("symlink or submodule under crates/"), "{e}");
        assert!(e.contains("mode 120000"), "{e}");
        r.git(&["rm", "-q", "--cached", "-r", "crates"]);
        let e = refused(&[("160000", &b, "crates/v/sub")]).unwrap();
        assert!(e.contains("mode 160000"), "{e}");
        r.git(&["rm", "-q", "--cached", "-r", "crates"]);
        // The same entries outside crates/ are not refused: a symlink in
        // locks/ is read as the blob it is, a submodule there is skipped.
        let t = r.tree(&[
            ("120000", &target, "locks/link.lock"),
            ("160000", &b, "locks/sub.lock"),
            ("100644", &b, "crates/v/src/lib.rs"),
        ]);
        let tree = Tree::from_git(&r.git_dir(), &t).unwrap();
        assert_eq!(tree.get("locks/link.lock"), Some("../../elsewhere"));
        assert_eq!(tree.get("locks/sub.lock"), None);
        assert!(tree.get("crates/v/src/lib.rs").is_some());
    }

    #[test]
    fn from_git_refuses_files_over_four_mebibytes() {
        let r = Repo::new("maxfile");
        let exact = r.blob(&vec![b' '; MAX_FILE]);
        let over = r.blob(&vec![b' '; MAX_FILE + 1]);
        let t = r.tree(&[("100644", &exact, "crates/v/src/lib.rs")]);
        let tree = Tree::from_git(&r.git_dir(), &t).unwrap();
        assert_eq!(
            tree.get("crates/v/src/lib.rs").map(str::len),
            Some(MAX_FILE)
        );
        let t = r.tree(&[("100644", &over, "crates/v/src/big.rs")]);
        let e = Tree::from_git(&r.git_dir(), &t).err().unwrap();
        assert!(
            e.contains("crates/v/src/big.rs: file too large to scan"),
            "{e}"
        );
    }

    #[test]
    fn from_git_refuses_a_tree_over_the_total_limit() {
        let r = Repo::new("maxtotal");
        let full = r.blob(&vec![b' '; MAX_FILE]);
        let one = r.blob(b" ");
        let n = MAX_TOTAL / MAX_FILE;
        let paths: Vec<String> = (0..n).map(|i| format!("crates/v/src/f{i:02}.rs")).collect();
        let mut entries: Vec<(&str, &str, &str)> = paths
            .iter()
            .map(|p| ("100644", full.as_str(), p.as_str()))
            .collect();
        let t = r.tree(&entries);
        let tree = Tree::from_git(&r.git_dir(), &t).unwrap();
        let sum: usize = tree.files.values().map(String::len).sum();
        assert_eq!(sum, MAX_TOTAL, "exactly the limit is accepted");
        drop(tree);
        entries.push(("100644", one.as_str(), "crates/v/src/z.rs"));
        let t = r.tree(&entries);
        let e = Tree::from_git(&r.git_dir(), &t).err().unwrap();
        assert_eq!(e, "tree too large to scan");
    }

    // ---- walk_file: module nesting limit ----

    fn chain(depth: usize) -> Tree {
        let mut files = vec![
            ("crates/demo/Cargo.toml".to_string(), MANIFEST.to_string()),
            (
                "crates/demo/src/lib.rs".to_string(),
                "mod m1;\n".to_string(),
            ),
        ];
        let mut dir = "crates/demo/src".to_string();
        for i in 1..=depth {
            dir = format!("{dir}/m{i}");
            let body = if i < depth {
                format!("mod m{};\n", i + 1)
            } else {
                "#[test]\nfn leaf() {}\n".to_string()
            };
            let path = format!("{}.rs", dir);
            files.push((path, body));
        }
        Tree {
            files: files.into_iter().collect(),
        }
    }

    #[test]
    fn module_files_nest_to_depth_forty_eight_and_no_deeper() {
        let ok = scan(&chain(MAX_DEPTH)).unwrap();
        assert_eq!(ok.tests.len(), 1, "depth {MAX_DEPTH} is followed");
        assert!(ok.tests[0].name.ends_with("::leaf"));
        let e = scan(&chain(MAX_DEPTH + 1)).unwrap_err();
        assert!(e.contains("modules nested too deep"), "{e}");
    }

    // ---- walk_item: every item kind keeps its label and its cfg(test) context ----

    #[test]
    fn test_only_items_of_every_kind_hide_their_hatches() {
        let lib = r#"
#[cfg(test)] #[allow(dead_code)] const C: u8 = 1;
#[cfg(test)] #[allow(dead_code)] enum E { A }
#[cfg(test)] #[allow(unused)] extern crate alloc as al;
#[cfg(test)] #[allow(dead_code)] fn f() {}
#[cfg(test)] #[allow(unused)] extern "C" { fn ext(); }
#[cfg(test)] #[allow(dead_code)] impl S {}
#[cfg(test)] #[allow(unused)] macro_rules! mm { () => {} }
#[cfg(test)] #[allow(dead_code)] static ST: u8 = 1;
#[cfg(test)] #[allow(dead_code)] struct S;
#[cfg(test)] #[allow(dead_code)] trait T {}
#[cfg(test)] #[allow(dead_code)] trait TA = Clone;
#[cfg(test)] #[allow(dead_code)] type Ty = u8;
#[cfg(test)] #[allow(dead_code)] union U { a: u8 }
#[cfg(test)] #[allow(unused)] use std::fmt;
"#;
        let s = lib_scan(lib);
        assert!(s.hatches.is_empty(), "{:?}", s.hatches);
    }

    #[test]
    fn shipped_items_of_every_kind_are_labelled_by_their_name() {
        let lib = r#"
#[allow(dead_code)] const C: u8 = 1;
#[allow(dead_code)] enum E { A }
#[allow(unused)] extern crate alloc as al;
#[allow(dead_code)] fn f() {}
#[allow(unused)] extern "C" { fn ext(); }
#[allow(unused)] macro_rules! mm { () => {} }
#[allow(dead_code)] static ST: u8 = 1;
#[allow(dead_code)] struct S;
#[allow(dead_code)] trait TA = Clone;
#[allow(dead_code)] type Ty = u8;
#[allow(dead_code)] union U { a: u8 }
#[allow(unused)] use std::fmt;
#[allow(unused)] mod inner {}
#[allow(unused)] unsafe fn plain_fn_in_impl() {}
#[allow(dead_code)] impl S {}
#[allow(dead_code)] trait T {}
#[allow(unused)] thing!();
"#;
        let s = lib_scan(lib);
        let mut got = items(&s);
        got.sort();
        let mut want: Vec<String> = [
            "C",
            "E",
            "(extern crate alloc)",
            "f",
            "(extern)",
            "(macro mm)",
            "ST",
            "S",
            "TA",
            "Ty",
            "U",
            "(use)",
            "inner",
            "plain_fn_in_impl",
            "<impl S>",
            "T",
            "(thing!)",
        ]
        .map(String::from)
        .to_vec();
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn impl_and_trait_members_are_labelled_and_inherit_test_context() {
        let lib = r#"
impl S {
    #[allow(dead_code)] fn f() {}
    #[allow(dead_code)] const C: u8 = 1;
    #[allow(dead_code)] type X = u8;
    #[cfg(test)] #[allow(dead_code)] fn hidden_fn() {}
    #[cfg(test)] #[allow(dead_code)] const HC: u8 = 1;
    #[cfg(test)] #[allow(dead_code)] type HX = u8;
}
trait T {
    #[allow(dead_code)] fn f();
    #[allow(dead_code)] const C: u8;
    #[allow(dead_code)] type X;
    #[cfg(test)] #[allow(dead_code)] fn hidden_fn();
    #[cfg(test)] #[allow(dead_code)] const HC: u8;
    #[cfg(test)] #[allow(dead_code)] type HX;
}
impl Tr for S {
    #[allow(dead_code)] fn g() {}
}
#[cfg(test)]
mod tests {
    impl S { fn in_test_impl() { todo!() } const K: u8 = todo!(); }
    trait Tt { fn in_test_trait() { todo!() } }
}
"#;
        let s = lib_scan(lib);
        let mut got = items(&s);
        got.sort();
        let mut want: Vec<String> = [
            "<impl S>::f",
            "<impl S>::C",
            "<impl S>::X",
            "T::f",
            "T::C",
            "T::X",
            "<impl Tr for S>::g",
        ]
        .map(String::from)
        .to_vec();
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn mod_files_resolve_through_path_attributes_and_keep_their_directory() {
        let t = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            (
                "crates/demo/src/lib.rs",
                "#[path = \"other/impl_.rs\"]\nmod imp;\n#[cfg(unix)]\nmod a2;\n#[doc = \"weird.rs\"]\nmod real;\nmod dirmod;\n",
            ),
            // A #[path] file's own `mod sub;` lives beside it, not under a directory named after it.
            ("crates/demo/src/other/impl_.rs", "mod sub;\n"),
            ("crates/demo/src/other/sub.rs", "#[test]\nfn deep() {}\n"),
            // A mod with an unrelated attribute still gets the usual directory.
            ("crates/demo/src/a2.rs", "mod b2;\n"),
            ("crates/demo/src/a2/b2.rs", "#[test]\nfn in_b2() {}\n"),
            // A name-value attribute other than `path` is not a path.
            ("crates/demo/src/real.rs", "#[test]\nfn real_one() {}\n"),
            ("crates/demo/src/weird.rs", "#[test]\nfn decoy() {}\n"),
            // dir/mod.rs: children are beside it.
            ("crates/demo/src/dirmod/mod.rs", "mod kid;\n"),
            ("crates/demo/src/dirmod/kid.rs", "#[test]\nfn in_kid() {}\n"),
        ]);
        let s = scan(&t).unwrap();
        assert_eq!(
            names(&s),
            vec![
                "demo dirmod::kid::in_kid",
                "demo imp::sub::deep",
                "demo real::real_one",
                "demo a2::b2::in_b2",
            ]
            .into_iter()
            .map(String::from)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
        );
    }

    // ---- attr_test_only / classify_meta ----

    #[test]
    fn only_cfg_attributes_mark_test_only_items() {
        // `foo(test)` is not `cfg(test)`: its item is shipped code.
        let s = lib_scan("#[foo(test)] #[allow(dead_code)] struct S;\n");
        assert_eq!(items(&s), vec!["S"]);
        assert_eq!(s.hatches[0].kind, Hatch::Allow);
        let s = lib_scan("#[cfg(test)] #[allow(dead_code)] struct S;\n");
        assert!(s.hatches.is_empty());
    }

    fn kinds_of(src: &str) -> Vec<&'static str> {
        lib_scan(src)
            .hatches
            .iter()
            .map(|h| h.kind.label())
            .collect()
    }

    #[test]
    fn ignore_and_skip_are_only_the_std_and_mutants_ones() {
        assert_eq!(kinds_of("#[ignore] fn f() {}"), vec!["ignore"]);
        assert_eq!(
            kinds_of("#[core::prelude::ignore] fn f() {}"),
            vec!["ignore"]
        );
        assert_eq!(kinds_of("#[std::ignore] fn f() {}"), vec!["ignore"]);
        assert!(kinds_of("#[foo::ignore] fn f() {}").is_empty());
        assert_eq!(
            kinds_of("#[mutants::skip] fn f() {}"),
            vec!["mutants::skip"]
        );
        assert_eq!(
            kinds_of("#[cargo_mutants::mutants::skip] fn f() {}"),
            vec!["mutants::skip"]
        );
        assert!(kinds_of("#[skip] fn f() {}").is_empty());
        assert!(kinds_of("#[other::skip] fn f() {}").is_empty());
    }

    #[test]
    fn allow_and_expect_count_only_when_std_like_and_shipped() {
        assert_eq!(kinds_of("#[allow(dead_code)] fn f() {}"), vec!["allow"]);
        assert_eq!(kinds_of("#[expect(dead_code)] fn f() {}"), vec!["allow"]);
        assert_eq!(
            kinds_of("#[core::allow(dead_code)] fn f() {}"),
            vec!["allow"]
        );
        assert!(kinds_of("#[other::allow(dead_code)] fn f() {}").is_empty());
        assert!(kinds_of("#[other::expect(dead_code)] fn f() {}").is_empty());
        assert!(
            kinds_of("#[cfg(test)] mod t { #[allow(dead_code)] fn f() {} }").is_empty(),
            "inside test code"
        );
    }

    #[test]
    fn cfg_attr_flags_test_predicates_in_shipped_code_and_looks_inside() {
        assert_eq!(
            kinds_of("#[cfg_attr(test, derive(Debug))] struct S;"),
            vec!["cfg_attr(test)"]
        );
        // No `test` in the predicate: not a hatch itself, but what it applies is.
        assert_eq!(
            kinds_of("#[cfg_attr(feature = \"x\", allow(dead_code))] struct S;"),
            vec!["allow"]
        );
        assert!(kinds_of("#[cfg_attr(feature = \"x\", derive(Debug))] struct S;").is_empty());
        // In test code neither the predicate nor the inner allow counts.
        assert!(
            kinds_of("#[cfg(test)] mod t { #[cfg_attr(test, allow(dead_code))] fn f() {} }")
                .is_empty()
        );
        assert_eq!(
            kinds_of("#[cfg_attr(test, ignore)] fn f() {}"),
            vec!["ignore", "cfg_attr(test)"]
        );
    }

    #[test]
    fn cfg_divergence_needs_a_bare_cfg_in_shipped_code() {
        assert_eq!(
            kinds_of("#[cfg(not(test))] fn f() {}"),
            vec!["cfg-test-divergence"]
        );
        assert!(kinds_of("#[cfg(unix)] fn f() {}").is_empty());
        assert!(kinds_of("#[x::cfg(not(test))] fn f() {}").is_empty());
        assert!(
            kinds_of("#[cfg(test)] mod t { #[cfg(not(test))] fn f() {} }").is_empty(),
            "inside test code"
        );
    }

    // ---- scan_tokens ----

    #[test]
    fn macro_and_path_forms_of_the_stub_macros_are_found_at_any_position() {
        assert_eq!(kinds_of("pub use core::todo;"), vec!["todo!"]);
        assert_eq!(
            kinds_of("pub use std::unimplemented;"),
            vec!["unimplemented!"]
        );
        assert_eq!(kinds_of("pub use a::b::c::todo as t;"), vec!["todo!"]);
        // Plain identifiers named like the macros are not stubs.
        assert!(kinds_of("pub fn f() -> u8 { let todo = 1; todo }").is_empty());
        assert!(kinds_of("pub fn f() -> u8 { let unimplemented = 1; unimplemented }").is_empty());
        assert!(kinds_of("pub fn f(todo: u8) -> u8 { todo + 1 }").is_empty());
        assert_eq!(
            kinds_of("pub fn f() { unimplemented!() }"),
            vec!["unimplemented!"]
        );
        assert_eq!(kinds_of("pub fn f() { todo!() }"), vec!["todo!"]);
    }

    #[test]
    fn cfg_macro_counts_only_as_a_macro_call_that_mentions_test() {
        assert_eq!(
            kinds_of("pub fn f() -> bool { cfg!(test) }"),
            vec!["cfg-test-divergence"]
        );
        assert_eq!(
            kinds_of("pub fn f() -> bool { cfg!(any(test, unix)) }"),
            vec!["cfg-test-divergence"]
        );
        assert!(kinds_of("pub fn f() -> bool { cfg!(unix) }").is_empty());
        // `cfg` as a plain name next to a group that mentions `test`.
        assert!(kinds_of("pub fn f(test: u8) -> u8 { let cfg = (test); cfg }").is_empty());
        assert!(
            kinds_of("#[cfg(test)] mod t { fn f() -> bool { cfg!(test) } }").is_empty(),
            "inside test code"
        );
    }

    #[test]
    fn inner_attributes_are_read_with_their_bang() {
        assert_eq!(
            kinds_of("#![allow(dead_code)]\npub fn f() {}"),
            vec!["allow"]
        );
        assert_eq!(
            kinds_of("pub fn f() { #![allow(unused)] }"),
            vec!["allow"],
            "an inner attribute inside a body"
        );
        assert_eq!(
            kinds_of("#![cfg_attr(test, allow(x))]"),
            vec!["allow", "cfg_attr(test)"]
        );
    }

    // ---- split_commas ----

    #[test]
    fn cfg_all_is_split_at_commas_only() {
        let c = |s: &str| cfg_class(&s.parse().unwrap());
        assert_eq!(c("all(test = \"x\")"), CfgClass::Divergent);
        assert_eq!(c("all(feature = \"y\", test)"), CfgClass::TestOnly);
        let parts = split_commas(&"a = 1, b, c(d, e)".parse().unwrap());
        let shown: Vec<String> = parts.iter().map(|p| p.to_string()).collect();
        assert_eq!(shown, vec!["a = 1", "b", "c (d , e)"]);
    }

    // ---- targets ----

    fn demo(manifest_extra: &str, files: &[(&str, &str)]) -> Scan {
        let manifest = format!("{MANIFEST}{manifest_extra}");
        let mut all: Vec<(String, String)> = vec![("crates/demo/Cargo.toml".into(), manifest)];
        all.extend(
            files
                .iter()
                .map(|(p, t)| (format!("crates/demo/{p}"), t.to_string())),
        );
        let t = Tree {
            files: all.into_iter().collect(),
        };
        scan(&t).unwrap()
    }

    #[test]
    fn auto_discovered_targets_include_dir_main_and_skip_other_files() {
        let s = demo(
            "",
            &[
                ("tests/multi/main.rs", "#[test]\nfn m() {}\n"),
                ("tests/multi/helper.rs", "fn not_a_target() {}\n"),
                ("tests/data.txt", "this is { not rust\n"),
                ("src/bin/dirbin/main.rs", "#[test]\nfn b() {}\n"),
                ("src/bin/notes.md", "also { not rust\n"),
            ],
        );
        assert_eq!(names(&s), vec!["demo::bin/dirbin b", "demo::multi m"]);
    }

    #[test]
    fn explicit_bin_without_a_path_resolves_by_name() {
        // autobins off: only what the manifest names is a target.
        let s = demo(
            "autobins = false\n[[bin]]\nname = \"demo\"\n",
            &[
                ("src/main.rs", "#[test]\nfn main_t() {}\n"),
                ("src/bin/demo.rs", "#[test]\nfn decoy() {}\n"),
            ],
        );
        assert_eq!(names(&s), vec!["demo::bin/demo main_t"]);
        // A bin named like the package, with no src/main.rs, is src/bin/<name>.rs.
        let s = demo(
            "autobins = false\n[[bin]]\nname = \"demo\"\n",
            &[("src/bin/demo.rs", "#[test]\nfn from_bin_dir() {}\n")],
        );
        assert_eq!(names(&s), vec!["demo::bin/demo from_bin_dir"]);
        // A bin with another name never takes src/main.rs.
        let s = demo(
            "autobins = false\n[[bin]]\nname = \"tool\"\n",
            &[
                ("src/main.rs", "#[test]\nfn m() {}\n"),
                ("src/bin/tool.rs", "#[test]\nfn t() {}\n"),
            ],
        );
        assert_eq!(names(&s), vec!["demo::bin/tool t"]);
        // No autobins and no [[bin]]: src/main.rs is not a target.
        let s = demo(
            "autobins = false\n",
            &[("src/main.rs", "#[test]\nfn m() {}\n")],
        );
        assert!(s.tests.is_empty(), "{:?}", names(&s));
    }

    #[test]
    fn explicit_targets_without_a_path_resolve_by_kind_and_directory() {
        let s = demo(
            "autobins = false\nautotests = false\n[[bin]]\nname = \"a\"\n[[bin]]\nname = \"b\"\n[[test]]\nname = \"demo\"\n[[test]]\nname = \"t2\"\n",
            &[
                ("src/main.rs", "#[test]\nfn main_t() {}\n"),
                ("src/bin/a.rs", "#[test]\nfn in_a() {}\n"),
                ("src/bin/b/main.rs", "#[test]\nfn in_b() {}\n"),
                ("tests/demo.rs", "#[test]\nfn in_demo() {}\n"),
                ("tests/t2/main.rs", "#[test]\nfn in_t2() {}\n"),
            ],
        );
        assert_eq!(
            names(&s),
            vec![
                "demo::bin/a in_a",
                "demo::bin/b in_b",
                "demo::demo in_demo",
                "demo::t2 in_t2",
            ]
        );
    }

    #[test]
    fn a_root_is_one_target_per_kind() {
        // The same file twice (explicit and discovered) is one target...
        let s = demo(
            "[[test]]\nname = \"a\"\n",
            &[("tests/a.rs", "#[test]\nfn once() {}\n")],
        );
        assert_eq!(names(&s), vec!["demo::a once"]);
        // ...two different files of one kind are two targets...
        let s = demo(
            "autotests = false\n[[test]]\nname = \"a\"\n[[test]]\nname = \"b\"\n",
            &[
                ("tests/a.rs", "#[test]\nfn in_a() {}\n"),
                ("tests/b.rs", "#[test]\nfn in_b() {}\n"),
            ],
        );
        assert_eq!(names(&s), vec!["demo::a in_a", "demo::b in_b"]);
        // ...and one file of two kinds is two targets.
        let s = demo(
            "[[test]]\nname = \"again\"\npath = \"src/lib.rs\"\n",
            &[("src/lib.rs", "#[test]\nfn shared() {}\n")],
        );
        assert_eq!(names(&s), vec!["demo shared", "demo::again shared"]);
    }

    #[test]
    fn a_missing_target_file_is_no_target() {
        let s = demo(
            "autobins = false\n[[bin]]\nname = \"ghost\"\n",
            &[("src/lib.rs", "#[test]\nfn only() {}\n")],
        );
        assert_eq!(names(&s), vec!["demo only"]);
    }

    // ---- scan: orphans ----

    #[test]
    fn orphans_under_tests_and_benches_are_test_code_and_others_are_not() {
        let s = demo(
            "",
            &[
                ("src/lib.rs", "pub fn f() {}\n"),
                (
                    "tests/fixtures/a.rs",
                    "#[allow(unused)] fn h() { todo!() }\n",
                ),
                ("benches/sub/b.rs", "#[allow(unused)] fn h() { todo!() }\n"),
                ("src/gen.rs", "#[allow(unused)] fn h() {}\n"),
            ],
        );
        let h: Vec<(String, &str)> = s
            .hatches
            .iter()
            .map(|h| (h.file.clone(), h.kind.label()))
            .collect();
        assert_eq!(h, vec![("crates/demo/src/gen.rs".to_string(), "allow")]);
    }

    #[test]
    fn only_rust_files_under_crates_are_scanned_as_orphans() {
        let t = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", "pub fn f() {}\n"),
            ("crates/demo/notes.txt", "todo!()\n"),
            ("other/x.rs", "todo!()\n"),
            ("locks/x.rs", "todo!()\n"),
        ]);
        let s = scan(&t).unwrap();
        assert!(s.hatches.is_empty(), "{:?}", s.hatches);
        // A Rust file in no package at all is still scanned (as shipped code).
        let t = tree(&[("crates/loose/x.rs", "todo!()\n")]);
        let s = scan(&t).unwrap();
        assert_eq!(kinds(&s), vec![("todo!", "(file)".into())]);
        assert_eq!(s.hatches[0].file, "crates/loose/x.rs");
    }

    #[test]
    fn attribute_arguments_are_classified_not_rescanned_as_code() {
        // Only the attribute itself is read; tokens inside its brackets are
        // not walked again as if they were code.
        assert!(kinds_of("#[foo(todo!())] fn f() {}").is_empty());
        assert!(kinds_of("#[foo(unimplemented!(), cfg!(test))] fn f() {}").is_empty());
        assert_eq!(
            kinds_of("#[foo(todo!())] fn f() { todo!() }"),
            vec!["todo!"],
            "the body is still scanned"
        );
    }
}
