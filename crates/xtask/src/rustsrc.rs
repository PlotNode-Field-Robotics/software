//! The Rust source of one commit, read from the git object store as data
//! (never checked out, built or run) and parsed with `syn`. It feeds the test
//! inventory (`locks/tests.lock`), the escape-hatch inventory
//! (`locks/escape-hatches.lock`) and the mutation plan.
//!
//! - Packages: every `Cargo.toml` with a `[package]` table under `crates/`
//!   (the gate workspace) and under the product root (D-147: the FlynnOS
//!   workspace, `flynn::protected::PRODUCT_ROOT`). The rules that keep the
//!   two apart are in `product`; the product's test-attribute allowlist
//!   (D-153) is in `testattr`.
//! - Targets: lib, bins and integration tests (what nextest runs), named the
//!   way nextest names them (`pkg`, `pkg::bin/name`, `pkg::test-name`), plus
//!   examples and benches (scanned, not inventoried).
//! - Modules are followed from each target root through `mod x;`
//!   declarations (`x.rs`, `x/mod.rs`, `#[path]`). A test is a fn with a
//!   `#[test]`-style attribute; its name is its module path, as in nextest.
//! - Test code: integration tests and benches, `#[cfg(test)]` (or
//!   `cfg(all(test, ..))`) items, and `#[test]` fns. Everything else is
//!   shipped code.
//! - Shipped or test is decided by reach, never by path: a file a target's
//!   module walk reaches from shipped code is shipped code for every rule
//!   (`Scan::shipped`), wherever it sits (`tests/fixtures/` included).
//!   Shipped code may not `include!` Rust source at all (rule
//!   `include-in-shipped`); behind that, everything shipped code includes,
//!   at any hop, is still classified shipped. Every `path = ".."` attribute in a file
//!   must be one the module walk follows: a `#[path]` module inside a fn
//!   body, block, inline `#[path]` module or `macro_rules!` body is refused.
//! - Rust files no target reaches are still scanned for escape hatches: as
//!   test code when only test code `include!`s them, else by their path.
//! - Escape hatches are found on tokens, so a `todo!()` inside another
//!   macro's arguments or a `macro_rules!` body still counts.

pub mod product;
pub mod testattr;

use flynn::protected::{PRODUCT_ROOT, in_product};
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

/// Whether the scans read `path` as package source: under `crates/` (gate)
/// or under the product root.
fn scanned_root(path: &str) -> bool {
    path.starts_with("crates/") || in_product(path)
}

/// The files of one commit that the scans need: Rust sources and manifests
/// under `crates/` and under the product root, the root `Cargo.toml`, the
/// lock files under `locks/` and the product's test-attribute list.
pub struct Tree {
    pub files: BTreeMap<String, String>,
    /// Every blob under `crates/` and the product root (path -> blob id),
    /// read or not: a change
    /// to a fixture or other non-Rust file is still a change to its package.
    pub oids: BTreeMap<String, String>,
    /// Every `.rs` path in the whole tree (read or not), for `unreached-source`.
    pub rs_paths: BTreeSet<String>,
}

impl Tree {
    /// Read `crates/`, the product root and `locks/` at `rev` from the
    /// object store. A symlink or submodule under `crates/` or the product
    /// root is refused (cargo would follow it).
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
            ]
            .map(String::from),
        );
        let raw = crate::gitscan::git("ls-tree", &a)?;
        let mut files = BTreeMap::new();
        let mut oids = BTreeMap::new();
        let mut rs_paths = BTreeSet::new();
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
            if scanned_root(path) && (f[1] != "blob" || f[0] == "120000") {
                let root = if in_product(path) {
                    PRODUCT_ROOT
                } else {
                    "crates"
                };
                return Err(format!(
                    "{shown}: symlink or submodule under {root}/ (mode {}); refused",
                    f[0]
                ));
            }
            if scanned_root(path) {
                oids.insert(path.to_string(), f[2].to_string());
            }
            if path.ends_with(".rs") {
                rs_paths.insert(path.to_string());
            }
            let wanted = if scanned_root(path) {
                path.ends_with(".rs")
                    || path.ends_with("/Cargo.toml")
                    || path.strip_prefix(PRODUCT_ROOT) == Some("/Cargo.lock")
            } else if path.starts_with("locks/") {
                path.ends_with(".rs")
                    || path.ends_with("/Cargo.toml")
                    || path.ends_with(".lock")
                    || path == testattr::LIST
            } else {
                path == product::ROOT_MANIFEST
            };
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
        Ok(Tree {
            files,
            oids,
            rs_paths,
        })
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
    /// Anywhere (shipped and test code, D-099): a process that ends or
    /// replaces itself before its asserts run (`process::exit`, `abort`,
    /// `libc::_exit`, `atexit`, the `exec` family, `syscall`). A test that
    /// exits 0 early passes without checking anything. Also (review-final
    /// F2): a foreign `extern` block declaring one of them (or `kill`,
    /// `raise`, `pthread_exit`), and a dynamic symbol lookup (`dlsym`,
    /// `dlvsym`, `dlopen`, `dlmopen`, `libloading`), which finds them by a
    /// string the scans cannot read.
    EarlyExit,
    /// Anywhere (D-099): code placed or named for the linker (`#[no_mangle]`,
    /// `#[export_name]`, `#[link_section]`, `#[used]`, `#[link_name]`,
    /// `#[naked]`): a constructor in `.init_array` or an interposed symbol
    /// runs before or instead of the test.
    LinkerHook,
    /// Anywhere (D-099): inline or global assembly (`asm!`, `global_asm!`,
    /// `naked_asm!`).
    Asm,
    /// Test code (review-final F3) that reads its own package's `src/` at
    /// run time (`env!("CARGO_MANIFEST_DIR")` or `file!()` with a path into
    /// `src`, or `fs::read("src/..")` from the package directory a test runs
    /// in): a test that compares the source with a copy it holds tells a
    /// mutant from the baseline, so every mutant reads as caught. Listing
    /// one needs a FLYNN card (rule `test-reads-own-source`).
    OwnSource,
    /// Product test code (S1 of the v3 review): `#[should_panic(expected
    /// = "..")]`. The hash is the attribute's: adding one, or changing
    /// what it expects, needs a card; taking one off a test that stays is
    /// rule `should-panic-removed`.
    ShouldPanic,
    /// Product test code (S2 of the v3 review): a fn body that switches
    /// statements or expressions off (`#[cfg]`, `#[cfg_attr]`, `cfg!`,
    /// `env!`, `option_env!`), or (S2 of the PR #16 review) a `cfg` or
    /// `cfg_attr` other than `cfg(test)` on a whole helper item: a build
    /// script's `rustc-cfg` or `rustc-env` then decides what a test checks.
    TestCfg,
}

impl Hatch {
    pub const ALL: [Hatch; 13] = [
        Hatch::Todo,
        Hatch::Unimplemented,
        Hatch::Ignore,
        Hatch::Allow,
        Hatch::MutantsSkip,
        Hatch::CfgAttrTest,
        Hatch::CfgTestDivergence,
        Hatch::EarlyExit,
        Hatch::LinkerHook,
        Hatch::Asm,
        Hatch::OwnSource,
        Hatch::ShouldPanic,
        Hatch::TestCfg,
    ];

    /// The D-099 kinds: listing one needs a FLYNN card (rule
    /// `early-exit-needs-card`).
    pub fn is_early_exit(self) -> bool {
        matches!(self, Hatch::EarlyExit | Hatch::LinkerHook | Hatch::Asm)
    }

    pub fn label(self) -> &'static str {
        match self {
            Hatch::Todo => "todo!",
            Hatch::Unimplemented => "unimplemented!",
            Hatch::Ignore => "ignore",
            Hatch::Allow => "allow",
            Hatch::MutantsSkip => "mutants::skip",
            Hatch::CfgAttrTest => "cfg_attr(test)",
            Hatch::CfgTestDivergence => "cfg-test-divergence",
            Hatch::EarlyExit => "early-exit",
            Hatch::LinkerHook => "linker-hook",
            Hatch::Asm => "asm",
            Hatch::OwnSource => "own-source",
            Hatch::ShouldPanic => "should-panic",
            Hatch::TestCfg => "test-cfg",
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
    /// D-153, product code only: made by a `cases` attribute of
    /// `locks/product/test-attributes` (`rstest`, `test_case`). The run
    /// then holds one test per case, named like the fn or under a module
    /// named like the fn (`name::case_1`); see `inventory`.
    pub cases: bool,
    /// S2 tracer: the doc-comment lines of the fn that start with
    /// `satisfies:` (trimmed, any letter case), unparsed; `tracer` reads them.
    pub satisfies: Vec<String>,
    /// The fn, or a module around it, carries a `cfg` other than plain
    /// `cfg(test)` (or a `cfg_attr`): whether it is built depends on the
    /// build, so the tracer refuses its tags.
    pub conditional: bool,
}

/// The lines of an item's doc comments that start with `satisfies:`
/// (D-164 #1: a tag is a structured doc comment, never an attribute macro).
/// Block doc comments count line by line.
pub fn satisfies_lines(attrs: &[syn::Attribute]) -> Vec<String> {
    let mut out = vec![];
    for a in attrs {
        if path_segs(a.path()) != ["doc"] {
            continue;
        }
        let syn::Meta::NameValue(syn::MetaNameValue {
            value:
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(v),
                    ..
                }),
            ..
        }) = &a.meta
        else {
            continue;
        };
        for line in v.value().lines() {
            let line = line.trim().trim_start_matches('*').trim();
            if mentions_tag(line) {
                out.push(line.to_string());
            }
        }
    }
    out
}

/// A doc line that looks like an attempt at a tracer tag: it has the word
/// `satisfies` (any letter case) followed, after spaces, by a colon. The
/// tracer then either reads it as a tag or reports it as malformed, so a
/// near miss (`satisfies :`, `- satisfies:`, a backticked tag) never
/// silently drops a link. Prose like "satisfies the rule" is not one.
fn mentions_tag(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.match_indices("satisfies").any(|(i, w)| {
        lower[i + w.len()..]
            .trim_start_matches(' ')
            .starts_with(':')
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    /// Package directory, e.g. `crates/xtask`.
    pub dir: String,
}

impl Package {
    /// A package of the product workspace (D-147).
    pub fn is_product(&self) -> bool {
        product::in_root(&self.dir)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Scan {
    pub packages: Vec<Package>,
    pub tests: Vec<TestFn>,
    pub hatches: Vec<HatchHit>,
    /// file -> hash of its test code (test targets and test-only files whole;
    /// otherwise the `#[cfg(test)]` items and `#[test]` fns in it). A change
    /// here means the package's tests (or their helpers) changed.
    pub test_code: BTreeMap<String, String>,
    /// Rust files some target reaches through its module tree.
    pub reached: BTreeSet<String>,
    /// Rust files holding shipped code: reached by the module walk outside
    /// test code, or `include!`d by shipped code (see the module docs).
    pub shipped: BTreeSet<String>,
    /// Shipped code cargo-mutants must mutate (see [`Unit`]).
    pub units: Vec<Unit>,
    /// The nextest binary id of every lib, bin and integration-test target
    /// of every package, with or without tests in it (`pkg`,
    /// `pkg::bin/name`, `pkg::test-name`): which workspace a reported
    /// binary belongs to is decided per target (D-147, S1).
    pub binaries: BTreeSet<String>,
}

/// A piece of shipped code (lib or bin target, not test code) that the
/// mutation evidence must cover (`mutants.rs` rule 1, review-2 J-10.f):
/// - `fn`: a non-test fn with a body (free, impl, trait default; `new`,
///   `unsafe` and `Default` impls included, which cargo-mutants skips: a
///   changed one needs a refactor, a TCE or Kani certificate, or a card);
/// - `macro`: an item-level macro call or `macro_rules!` whose tokens hold
///   `fn` (cargo-mutants never mutates inside a macro, so wrapping a fn in a
///   pass-through macro hides every mutant of it).
///
/// (Shipped code may not `include!` Rust source at all: rule
/// `include-in-shipped`, so an included file is never a unit.)
///
/// Fns under `#[mutants::skip]` are not units: that hatch is locked in
/// `locks/escape-hatches.lock` (a card).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unit {
    pub file: String,
    /// `fn`, `macro`, or `static` / `const` (an initializer holding logic,
    /// review F2).
    pub kind: &'static str,
    /// Module path and name, e.g. `parse::<impl Reader>::next`.
    pub label: String,
    /// 1-based line range in the file (the fn body, the whole macro, or a
    /// static's or const's initializer).
    pub start: usize,
    pub end: usize,
    /// 1-based columns of the first and last character on `start` / `end`
    /// lines: rule 1 matches a mutant by (line, column), so a decoy fn on the
    /// same line as a unit's closing brace never covers it (review F1).
    pub start_col: usize,
    pub end_col: usize,
    /// Hash of the fn body's tokens or the macro's tokens. A unit is changed
    /// when no unit of the same file, kind and hash exists in the base (a
    /// moved or renamed fn with the same body is not a change).
    pub hash: String,
    /// Rule 1 may pass it without a mutant (review-2 P4), decided here from
    /// the syntax, never from a name alone: a safe fn with an empty body, or
    /// an impl fn `new` / a fn of an `impl Default` whose body is only a
    /// struct, tuple or `Self(..)` literal built from params, literals,
    /// consts, `Default::default()` and zero-argument `T::new()` /
    /// `T::default()` (no operators, branches, closures, method calls or
    /// macros). Unsafe fns and macros never are.
    pub exempt: bool,
}

/// A constructor literal (see [`Unit::exempt`]).
fn plain_ctor(e: &syn::Expr) -> bool {
    use syn::Expr;
    match e {
        Expr::Lit(l) => l.attrs.is_empty(),
        Expr::Path(p) => p.attrs.is_empty() && p.qself.is_none(),
        Expr::Struct(st) => {
            st.attrs.is_empty()
                && st.qself.is_none()
                && st
                    .fields
                    .iter()
                    .all(|f| f.attrs.is_empty() && plain_ctor(&f.expr))
                && st.rest.as_deref().is_none_or(plain_ctor)
        }
        Expr::Tuple(t) => t.attrs.is_empty() && t.elems.iter().all(plain_ctor),
        Expr::Call(c) => {
            let Expr::Path(p) = &*c.func else {
                return false;
            };
            if !c.attrs.is_empty() || p.qself.is_some() {
                return false;
            }
            let segs = path_segs(&p.path);
            let zero_arg_ctor = c.args.is_empty()
                && segs.len() >= 2
                && matches!(segs.last().map(String::as_str), Some("new" | "default"))
                && p.path.segments.iter().all(|s| s.arguments.is_none());
            let self_tuple = segs == ["Self"] && c.args.iter().all(plain_ctor);
            zero_arg_ctor || self_tuple
        }
        _ => false,
    }
}

/// Is a fn exempt from rule 1? `ctor`: an impl fn `new` or a fn of an
/// `impl Default`.
fn exempt_fn(sig: &syn::Signature, block: &syn::Block, ctor: bool) -> bool {
    if matches!(sig.safety, syn::Safety::Unsafe(_)) {
        return false;
    }
    match block.stmts.as_slice() {
        [] => true,
        [syn::Stmt::Expr(e, None)] if ctor => plain_ctor(e),
        _ => false,
    }
}

/// Rule id: an `include!` of a file that is not `.rs` (the source scans
/// read only `.rs` files, so its text would never be scanned).
pub const INCLUDE_NON_RS: &str = "include-non-rs";
/// Rule id: test code `include!`s, `include_str!`s or `include_bytes!`s the
/// package's own `src/**` (a test that hashes the source "catches" every
/// mutant).
pub const INCLUDE_OWN_SOURCE: &str = "include-own-source";

/// Rule id: a module, `#[path]`, target or `include!` that resolves outside
/// its package directory (never scanned, never planned: refused).
pub const OUT_OF_PACKAGE: &str = "out-of-package-source";

fn inside(pkg_dir: &str, path: &str) -> bool {
    path.starts_with(&format!("{pkg_dir}/"))
}

/// Protected data directories (locks/protected-paths.txt) that tests of a
/// gate package may read with `include_str!`/`include_bytes!` from outside
/// their package: a change there needs a FLYNN KEY card anyway.
const SHARED_DATA: [&str; 2] = ["locks/", "privacy/"];

/// `include!`/`include_str!`/`include_bytes!` targets in a token stream,
/// resolved against `dir`: (macro, path or the unresolvable argument).
fn includes(ts: &TokenStream, dir: &str, out: &mut Vec<(String, Result<String, String>)>) {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    for (i, t) in v.iter().enumerate() {
        match t {
            TokenTree::Ident(id)
                if matches!(
                    ident_name(id).as_str(),
                    "include" | "include_str" | "include_bytes"
                ) && is_punct(v.get(i + 1), '!') =>
            {
                if let Some(TokenTree::Group(g)) = v.get(i + 2) {
                    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                    let r = match inner.as_slice() {
                        [TokenTree::Literal(l)] => {
                            match syn::parse_str::<syn::LitStr>(&l.to_string()) {
                                Ok(s) => resolve(dir, &s.value()),
                                Err(_) => Err(l.to_string()),
                            }
                        }
                        _ => Err(g.stream().to_string()),
                    };
                    out.push((ident_name(id), r));
                }
            }
            TokenTree::Group(g) => includes(&g.stream(), dir, out),
            _ => {}
        }
    }
}

/// A source path from `#[path]` or `include*!`, relative to `dir`. Absolute
/// paths, `\` or `:` (Windows separators, drive letters) and `..` past the
/// repository root are refused: `join` would silently read them as relative.
fn resolve(dir: &str, rel: &str) -> Result<String, String> {
    let bad = || Err(format!("{rel:?} (absolute or not a plain relative path)"));
    if rel.starts_with('/') || rel.contains('\\') || rel.contains(':') || rel.is_empty() {
        return bad();
    }
    let mut depth = dir.split('/').filter(|c| !c.is_empty()).count();
    for c in rel.split('/') {
        match c {
            "" | "." => {}
            ".." if depth == 0 => return bad(),
            ".." => depth -= 1,
            _ => depth += 1,
        }
    }
    Ok(join(dir, rel))
}

/// `path = <value>` inside any attribute, at any depth of a token stream
/// (fn bodies and `macro_rules!` bodies included): the literal, or `Err`
/// with the tokens of a value that is not a plain string literal.
fn attr_paths(ts: &TokenStream, in_attr: bool, out: &mut Vec<Result<String, String>>) {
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
                    attr_paths(&g.stream(), true, out);
                    i = j + 1;
                    continue;
                }
            }
            TokenTree::Ident(id)
                if in_attr && ident_name(id) == "path" && is_punct(v.get(i + 1), '=') =>
            {
                match v.get(i + 2) {
                    Some(TokenTree::Literal(l)) => {
                        match syn::parse_str::<syn::LitStr>(&l.to_string()) {
                            Ok(s) => out.push(Ok(s.value())),
                            Err(_) => out.push(Err(l.to_string())),
                        }
                    }
                    other => out.push(Err(other.map(|t| t.to_string()).unwrap_or_default())),
                }
            }
            TokenTree::Group(g) => attr_paths(&g.stream(), in_attr, out),
            _ => {}
        }
        i += 1;
    }
}

/// What a file's tokens point at, from `check_includes`.
struct Refs {
    /// `path = ".."` attributes at any depth (each must be one the module walk follows).
    paths: usize,
    /// Files `include!` pulls in, once per call.
    includes: Vec<String>,
}

/// The `include!` targets (in-package `.rs` source, not `include_str!`) of a
/// token stream, once per call.
fn source_includes(ts: &TokenStream, file: &str) -> Vec<String> {
    let mut v = vec![];
    includes(ts, dirname(file), &mut v);
    v.into_iter()
        .filter(|(m, _)| m == "include")
        .filter_map(|(_, r)| r.ok())
        .collect()
}

/// Second layer behind the module walk, on the whole token stream of a file
/// (any depth): every `include*!` and every `path = ".."` in an attribute
/// must resolve inside the package (`path` is checked against the file's
/// directory and, for inline modules, deeper, so only "inside" is decided
/// here). Returns the `path` count and the files `include!` pulls in.
fn check_includes(file: &str, ts: &TokenStream, pkg_dir: &str) -> Result<Refs, String> {
    let mut paths = vec![];
    attr_paths(ts, false, &mut paths);
    let n_paths = paths.len();
    for r in paths {
        let bad = |why: String| {
            Err(format!(
                "{OUT_OF_PACKAGE}: {}: attribute `path = {}`; refused",
                crate::util::truncate(file, 160),
                crate::util::truncate(&why, 160)
            ))
        };
        match r {
            Ok(p) => match resolve(dirname(file), &p) {
                Ok(f) if inside(pkg_dir, &f) => {}
                Ok(f) => return bad(format!("{p:?} -> {f}, outside package {pkg_dir}")),
                Err(e) => return bad(e),
            },
            Err(t) => return bad(format!("{t} (not a string literal)")),
        }
    }
    let mut reached = vec![];
    let mut v = vec![];
    includes(ts, dirname(file), &mut v);
    for (mac, r) in v {
        match r {
            Ok(p) if inside(pkg_dir, &p) => {
                if mac == "include" {
                    if !p.ends_with(".rs") {
                        return Err(format!(
                            "{INCLUDE_NON_RS}: {}: include! of {}: only `.rs` files may be included (the source scans read `.rs` files only); refused",
                            crate::util::truncate(file, 160),
                            crate::util::truncate(&p, 160)
                        ));
                    }
                    reached.push(p);
                }
            }
            // Gate packages only (D-147): product code may not read the
            // gate's locks or privacy data into its build.
            Ok(p)
                if mac != "include"
                    && !product::in_root(pkg_dir)
                    && SHARED_DATA.iter().any(|d| p.starts_with(d)) => {}
            Ok(p) => {
                return Err(format!(
                    "{OUT_OF_PACKAGE}: {}: {mac}! of {} resolves outside package {pkg_dir}; refused",
                    crate::util::truncate(file, 160),
                    crate::util::truncate(&p, 160)
                ));
            }
            Err(arg) => {
                return Err(format!(
                    "{OUT_OF_PACKAGE}: {}: {mac}! of {} cannot be checked; refused",
                    crate::util::truncate(file, 160),
                    crate::util::truncate(&arg, 80)
                ));
            }
        }
    }
    Ok(Refs {
        paths: n_paths,
        includes: reached,
    })
}

/// Rule id: a denylisted macro name used other than as a direct `name!` call.
pub const MACRO_ALIAS: &str = "macro-alias";

/// Macros the scans find only as `name!`: an alias (`use core::include as
/// inc;`), a re-export or a path passed around would hide every call.
const ALIAS_DENYLIST: [&str; 5] = [
    "include",
    "include_str",
    "include_bytes",
    "todo",
    "unimplemented",
];

/// Refuses a denylisted macro name (as an identifier token, at any depth)
/// that is not immediately followed by `!`. Strings, comments and doc text
/// are literals or gone in a token stream, so they never match.
fn check_macro_aliases(file: &str, ts: &TokenStream) -> Result<(), String> {
    fn walk(ts: &TokenStream, out: &mut Vec<String>) {
        let v: Vec<TokenTree> = ts.clone().into_iter().collect();
        for (i, t) in v.iter().enumerate() {
            match t {
                TokenTree::Ident(id)
                    if ALIAS_DENYLIST.contains(&ident_name(id).as_str())
                        && !is_punct(v.get(i + 1), '!') =>
                {
                    out.push(ident_name(id));
                }
                TokenTree::Group(g) => walk(&g.stream(), out),
                _ => {}
            }
        }
    }
    let mut hits = vec![];
    walk(ts, &mut hits);
    if hits.is_empty() {
        return Ok(());
    }
    hits.sort();
    hits.dedup();
    Err(format!(
        "{MACRO_ALIAS}: {}: `{}` used other than as a direct `{}!` call (an alias, re-export or path would hide its calls from the scans); refused",
        crate::util::truncate(file, 160),
        hits.join("`, `"),
        hits[0]
    ))
}

/// Rule id (D-099): an early-exit function or assembly macro renamed (`exit
/// as quit`), or an early-exit function taken as a value (`let f =
/// std::process::exit;`, `.map(process::exit)`): later calls would hide
/// from the scan.
pub const EARLY_EXIT_ALIAS: &str = "early-exit-alias";

/// Functions that end or replace the process (std, core, libc, nix): a hit
/// as a path segment (`process::exit`) or a direct call (`_exit(0)`).
pub const EXIT_FNS: [&str; 18] = [
    "exit",
    "_exit",
    "_Exit",
    "abort",
    "quick_exit",
    "exit_group",
    "atexit",
    "at_quick_exit",
    "on_exit",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "execl",
    "execle",
    "execlp",
    "fexecve",
    "syscall",
];

/// Assembly macros: a hit wherever the name appears.
pub const ASM_MACROS: [&str; 3] = ["asm", "global_asm", "naked_asm"];

/// Review-final F2: names that end the process when a foreign `extern`
/// block declares them, besides [`EXIT_FNS`] (a signal to oneself, the
/// last thread leaving).
pub const EXTERN_EXIT_FNS: [&str; 5] = ["kill", "raise", "pthread_exit", "tgkill", "tkill"];

/// Review-final F2: dynamic symbol lookups. They find an exit function by
/// a string the scans cannot read (`dlsym(.., c"exit")`): a hit wherever
/// the name appears.
pub const DYN_LOOKUP: [&str; 6] = [
    "dlsym",
    "dlvsym",
    "dlopen",
    "dlmopen",
    "libloading",
    "GetProcAddress",
];

/// Review-final F2: modules whose glob import (`use std::process::*;`)
/// brings exit functions into scope under no path the scan can see.
const GLOB_DENY: [&str; 4] = ["process", "libc", "nix", "unistd"];

/// Attribute names that hand code to the linker: a hit anywhere inside an
/// attribute (also under `unsafe(..)` and `cfg_attr`).
pub const LINKER_ATTRS: [&str; 6] = [
    "no_mangle",
    "export_name",
    "link_section",
    "used",
    "link_name",
    "naked",
];

/// `v[i]` is followed by `::` (a path continues: a module, or a turbofish).
fn path_follows(v: &[TokenTree], i: usize) -> bool {
    let ch = |k: usize| match v.get(k) {
        Some(TokenTree::Punct(p)) => Some(p.as_char()),
        _ => None,
    };
    (ch(i + 1), ch(i + 2)) == (Some(':'), Some(':'))
}

/// The early-exit kind of the identifier at `v[i]` named `s`, if any.
/// `exec` (`CommandExt::exec`) counts as a method or path; the exit family
/// as a path segment or a direct call (not a method `.exit()`, not a
/// declaration `fn exit(`), a turbofish call `exit::<>(0)` included;
/// assembly macros and dynamic symbol lookups by name.
fn early_exit_at(v: &[TokenTree], i: usize, s: &str) -> Option<Hatch> {
    if ASM_MACROS.contains(&s) {
        return Some(Hatch::Asm);
    }
    if DYN_LOOKUP.contains(&s) {
        return Some(Hatch::EarlyExit);
    }
    let pathed = i >= 2 && is_punct(v.get(i - 1), ':') && is_punct(v.get(i - 2), ':');
    let dotted = i >= 1 && is_punct(v.get(i - 1), '.');
    let call = matches!(v.get(i + 1), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
        || (path_follows(v, i) && is_punct(v.get(i + 3), '<'));
    let declared =
        i >= 1 && matches!(v.get(i - 1), Some(TokenTree::Ident(f)) if ident_name(f) == "fn");
    let hit = if s == "exec" {
        pathed || (dotted && call)
    } else {
        EXIT_FNS.contains(&s) && (pathed || (call && !dotted && !declared))
    };
    hit.then_some(Hatch::EarlyExit)
}

/// Review-final F2: the names of functions that end the process that a
/// foreign `extern` block declares (its top-level identifiers: a
/// declaration's name is never inside a group; parameter names are).
fn extern_block_exits(ts: &TokenStream, out: &mut BTreeSet<String>) {
    for t in ts.clone() {
        if let TokenTree::Ident(id) = t {
            let n = ident_name(&id);
            if EXIT_FNS.contains(&n.as_str()) || EXTERN_EXIT_FNS.contains(&n.as_str()) {
                out.insert(n);
            }
        }
    }
}

/// The body of a foreign `extern` block starting at `v[i]` (`extern`,
/// an optional ABI literal, then `{ .. }`).
fn extern_block_at(v: &[TokenTree], i: usize) -> Option<TokenStream> {
    if !matches!(v.get(i), Some(TokenTree::Ident(id)) if ident_name(id) == "extern") {
        return None;
    }
    let j = i + 1 + usize::from(matches!(v.get(i + 1), Some(TokenTree::Literal(_))));
    match v.get(j) {
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => Some(g.stream()),
        _ => None,
    }
}

/// Every exit function name declared in a foreign `extern` block of a
/// file (any depth).
fn extern_exit_names(ts: &TokenStream, out: &mut BTreeSet<String>) {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    for (i, t) in v.iter().enumerate() {
        if let Some(body) = extern_block_at(&v, i) {
            extern_block_exits(&body, out);
        }
        if let TokenTree::Group(g) = t {
            extern_exit_names(&g.stream(), out);
        }
    }
}

/// Review-final F2: the `use` statement `v` starts (up to its `;`) is a
/// glob import that names a module of [`GLOB_DENY`].
fn use_glob_denied(v: &[TokenTree]) -> Option<String> {
    fn flat(ts: TokenStream, idents: &mut Vec<String>, glob: &mut bool) {
        for t in ts {
            match t {
                TokenTree::Ident(id) => idents.push(ident_name(&id)),
                TokenTree::Punct(p) if p.as_char() == '*' => *glob = true,
                TokenTree::Group(g) => flat(g.stream(), idents, glob),
                _ => {}
            }
        }
    }
    let (mut idents, mut glob) = (vec![], false);
    for t in v {
        if matches!(t, TokenTree::Punct(p) if p.as_char() == ';') {
            break;
        }
        flat(std::iter::once(t.clone()).collect(), &mut idents, &mut glob);
    }
    let bad = idents.iter().find(|n| GLOB_DENY.contains(&n.as_str()))?;
    glob.then(|| format!("{bad}::*"))
}

/// Does an attribute's token stream name a linker attribute (any depth)?
fn names_linker_attr(ts: &TokenStream) -> bool {
    ts.clone().into_iter().any(|t| match t {
        TokenTree::Ident(id) => LINKER_ATTRS.contains(&ident_name(&id).as_str()),
        TokenTree::Group(g) => names_linker_attr(&g.stream()),
        _ => false,
    })
}

/// Refuses renames of early-exit functions and assembly macros, and
/// early-exit functions used as values outside `use` (see
/// [`EARLY_EXIT_ALIAS`]). Re-exports under the same name are fine: every
/// call still names the function.
///
/// Review-final F2: a bare name never reaches an exit function unseen:
/// - a glob import of a module that holds them (`use std::process::*;`,
///   `use libc::*;`) is refused: it brings them into scope under no path;
/// - so is an import by the bare name (`use std::process::exit;`, also a
///   re-export): a later `let leave = exit;` would be neither pathed nor a
///   call. Call them by their path (`process::exit(0)`);
/// - a name a foreign `extern` block declares (`extern "C" { fn exit(..); }`,
///   itself an early-exit hatch) may not be taken as a value in that file.
fn check_early_exit_aliases(file: &str, ts: &TokenStream) -> Result<(), String> {
    fn walk(ts: &TokenStream, in_use: bool, externs: &BTreeSet<String>, out: &mut Vec<String>) {
        let v: Vec<TokenTree> = ts.clone().into_iter().collect();
        let mut use_here = in_use;
        for (i, t) in v.iter().enumerate() {
            match t {
                TokenTree::Ident(id) if ident_name(id) == "use" => {
                    use_here = true;
                    out.extend(use_glob_denied(&v[i..]));
                }
                TokenTree::Punct(p) if p.as_char() == ';' => use_here = in_use,
                TokenTree::Ident(id) => {
                    let n = ident_name(id);
                    let exit_fn = EXIT_FNS.contains(&n.as_str());
                    let exitish = exit_fn || n == "exec";
                    let declared_extern = externs.contains(&n);
                    if !exitish && !declared_extern && !ASM_MACROS.contains(&n.as_str()) {
                        continue;
                    }
                    let renamed =
                        matches!(v.get(i + 1), Some(TokenTree::Ident(a)) if ident_name(a) == "as");
                    let pathed =
                        i >= 2 && is_punct(v.get(i - 1), ':') && is_punct(v.get(i - 2), ':');
                    // A call, also through a turbofish (`exit::<>(0)`).
                    let call = matches!(v.get(i + 1), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
                        || (path_follows(&v, i) && is_punct(v.get(i + 3), '<'));
                    // The leaf of a `use` path: imported by its bare name.
                    let imported = exit_fn && use_here && !path_follows(&v, i);
                    // A bare value of an extern-declared name: not a path
                    // segment, call, method or field (`.exit`), declaration
                    // (`fn exit`), field name or type ascription (`exit:`),
                    // path prefix, macro, lifetime or macro variable.
                    let prev_is = |c: char| i >= 1 && is_punct(v.get(i - 1), c);
                    let declared = i >= 1
                        && matches!(v.get(i - 1), Some(TokenTree::Ident(f)) if ident_name(f) == "fn");
                    let bare_value = declared_extern
                        && !pathed
                        && !call
                        && !use_here
                        && !declared
                        && !prev_is('.')
                        && !prev_is('\'')
                        && !prev_is('$')
                        && !is_punct(v.get(i + 1), ':')
                        && !is_punct(v.get(i + 1), '!');
                    if renamed
                        || imported
                        || bare_value
                        || (exitish && pathed && !call && !use_here)
                    {
                        out.push(n);
                    }
                }
                TokenTree::Group(g) => walk(&g.stream(), use_here, externs, out),
                _ => {}
            }
        }
    }
    let mut externs = BTreeSet::new();
    extern_exit_names(ts, &mut externs);
    let mut hits = vec![];
    walk(ts, false, &externs, &mut hits);
    if hits.is_empty() {
        return Ok(());
    }
    hits.sort();
    hits.dedup();
    Err(format!(
        "{EARLY_EXIT_ALIAS}: {}: `{}` renamed, imported by its bare name, glob-imported or taken as a value (an alias would hide its calls from the early-exit scan); call it by its own path; refused",
        crate::util::truncate(file, 160),
        hits.join("`, `"),
    ))
}

/// Rule id: shipped code uses `include!` (code inclusion). Data inclusion
/// (`include_str!`/`include_bytes!`) is not covered.
pub const INCLUDE_IN_SHIPPED: &str = "include-in-shipped";

/// Transitive closure of `include!` from `seeds` (seeds included).
fn include_closure(
    seeds: impl IntoIterator<Item = String>,
    includes_of: &dyn Fn(&str) -> Result<Vec<String>, String>,
) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let mut queue: Vec<String> = seeds.into_iter().collect();
    while let Some(f) = queue.pop() {
        if out.insert(f.clone()) {
            queue.extend(includes_of(&f)?);
        }
    }
    Ok(out)
}

/// Refusal for `path = ".."` attributes the module walk does not follow.
fn unwalked_paths(file: &str, n: usize) -> String {
    format!(
        "{OUT_OF_PACKAGE}: {}: {n} `path = \"..\"` attribute(s) the module walk does not follow (a `#[path]` module inside a fn body, block, `#[path]` inline module or `macro_rules!` body, or in an `include!`d file) could build a file as shipped code unseen; refused",
        crate::util::truncate(file, 160)
    )
}

/// `a` minus `b`, as multisets.
fn multiset_minus(a: &[String], b: &[String]) -> Vec<String> {
    let mut left: BTreeMap<&str, usize> = BTreeMap::new();
    for x in b {
        *left.entry(x).or_default() += 1;
    }
    a.iter()
        .filter(|x| match left.get_mut(x.as_str()) {
            Some(k) if *k > 0 => {
                *k -= 1;
                false
            }
            _ => true,
        })
        .cloned()
        .collect()
}

/// Test code (`in_test` tokens) may not read the package's own `src/**`
/// with `include!`, `include_str!` or `include_bytes!`: a test that hashes
/// the source fails for every mutant, so mutation would prove nothing.
fn check_test_includes(file: &str, ts: &TokenStream, pkg_dir: &str) -> Result<(), String> {
    let mut v = vec![];
    includes(ts, dirname(file), &mut v);
    let src = format!("{pkg_dir}/src");
    for (mac, r) in v {
        if let Ok(p) = r
            && (p == src || inside(&src, &p))
        {
            return Err(format!(
                "{INCLUDE_OWN_SOURCE}: {}: test code reads the package's own source with {mac}! of {}; refused (a test over the source text catches every mutant)",
                crate::util::truncate(file, 160),
                crate::util::truncate(&p, 160)
            ));
        }
    }
    Ok(())
}

/// Review-final F3: calls whose first argument, a path literal, is read
/// at run time (`fs::read`, `File::open`, `Path::new`, ...).
const PATH_READERS: [&str; 9] = [
    "read",
    "read_to_string",
    "read_dir",
    "open",
    "metadata",
    "symlink_metadata",
    "canonicalize",
    "new",
    "from",
];

/// Review-final F3: does test code (one item's tokens) read its own
/// package's `src/` at run time? A tripwire (a path built from string
/// pieces is not seen); the structural fix is the sealed mutants path,
/// which gives no test a pristine copy to compare with.
///
/// - anchored: the item names `CARGO_MANIFEST_DIR` (`env!`, `option_env!`,
///   `env::var`) or `file!()`, and a path literal reaches a `src` segment
///   through only `.`/`..`/empty/`{..}` segments (`"/src/lib.rs"`,
///   `"{}/src"`), or right after the package's directory name
///   (`"crates/<pkg>/src/x.rs"`);
/// - cwd-relative (tests run in the package directory): such a literal as
///   the first argument of a [`PATH_READERS`] call (`fs::read("src/lib.rs")`);
/// - `file!()` (the test's own source path) in an item that also calls a
///   [`PATH_READERS`] function or `join`.
pub fn reads_own_source(ts: &TokenStream, pkg_dir: &str) -> bool {
    fn lit_value(l: &proc_macro2::Literal) -> Option<String> {
        let t = l.to_string();
        syn::parse_str::<syn::LitStr>(&t)
            .map(|s| s.value())
            .or_else(|_| {
                syn::parse_str::<syn::LitByteStr>(&t)
                    .map(|b| String::from_utf8_lossy(&b.value()).into_owned())
            })
            .ok()
    }
    #[derive(Default)]
    struct Seen {
        /// (value, first argument of a reader call)
        lits: Vec<(String, bool)>,
        anchor: bool,
        file_macro: bool,
        reader_call: bool,
    }
    fn walk(ts: &TokenStream, after_reader: bool, seen: &mut Seen) {
        let v: Vec<TokenTree> = ts.clone().into_iter().collect();
        for (i, t) in v.iter().enumerate() {
            match t {
                TokenTree::Literal(l) => {
                    if let Some(s) = lit_value(l) {
                        if s == "CARGO_MANIFEST_DIR" {
                            seen.anchor = true;
                        }
                        seen.lits.push((s, after_reader && i == 0));
                    }
                }
                TokenTree::Ident(id) if ident_name(id) == "file" && is_punct(v.get(i + 1), '!') => {
                    seen.anchor = true;
                    seen.file_macro = true;
                }
                TokenTree::Group(g) => {
                    let callee = match (i, g.delimiter()) {
                        (1.., Delimiter::Parenthesis) => match v.get(i - 1) {
                            Some(TokenTree::Ident(f)) => Some(ident_name(f)),
                            _ => None,
                        },
                        _ => None,
                    };
                    let reader = callee.as_deref().is_some_and(|c| PATH_READERS.contains(&c));
                    if reader || callee.as_deref() == Some("join") {
                        seen.reader_call = true;
                    }
                    walk(&g.stream(), reader, seen);
                }
                _ => {}
            }
        }
    }
    let base = pkg_dir.rsplit('/').next().unwrap_or(pkg_dir);
    let mut seen = Seen::default();
    walk(ts, false, &mut seen);
    if seen.file_macro && seen.reader_call {
        return true;
    }
    let (lits, anchor) = (seen.lits, seen.anchor);
    // Does `lit` reach `src` of this package? `relative`: through only
    // `.`/`..`/empty/placeholder segments before it.
    let own = |lit: &str| -> bool {
        let segs: Vec<&str> = lit.split('/').collect();
        segs.iter().enumerate().any(|(k, seg)| {
            *seg == "src"
                && (segs[..k]
                    .iter()
                    .all(|p| matches!(*p, "" | "." | "..") || p.contains('{'))
                    || (k >= 1 && segs[k - 1] == base))
        })
    };
    lits.iter()
        .any(|(l, direct_arg)| (anchor || *direct_arg) && own(l))
}

/// Rule id: a `.rs` file in the tree that no package target reaches.
pub const UNREACHED: &str = "unreached-source";

/// Where a `.rs` file may sit without a target reaching it: test fixtures,
/// and the stage-0 experiment sources (exact files, listed in docs/gate.md).
/// Being allowed here never makes a file test code: a fixture that shipped
/// code reaches or `include!`s is shipped code (`Scan::shipped`).
pub fn allowed_unreached(path: &str) -> bool {
    const EXACT: [&str; 2] = ["experiments/e8/kani_toy.rs", "experiments/e8/verus_toy.rs"];
    path.contains("/tests/fixtures/") || EXACT.contains(&path)
}

impl Scan {
    /// The gate workspace alone: this scan without the product's packages,
    /// tests, hatches and units. The gate's mutation plan is made from it
    /// (D-150: product code is mutated by its own night, never by the
    /// gate's `--workspace` run, which cannot build it).
    pub fn gate(&self) -> Scan {
        let keep = |f: &str| !in_product(f);
        let set = |s: &BTreeSet<String>| s.iter().filter(|f| keep(f)).cloned().collect();
        Scan {
            packages: self
                .packages
                .iter()
                .filter(|p| !p.is_product())
                .cloned()
                .collect(),
            tests: self
                .tests
                .iter()
                .filter(|t| keep(&t.file))
                .cloned()
                .collect(),
            hatches: self
                .hatches
                .iter()
                .filter(|h| keep(&h.file))
                .cloned()
                .collect(),
            test_code: self
                .test_code
                .iter()
                .filter(|(f, _)| keep(f))
                .map(|(f, h)| (f.clone(), h.clone()))
                .collect(),
            reached: set(&self.reached),
            shipped: set(&self.shipped),
            units: self
                .units
                .iter()
                .filter(|u| keep(&u.file))
                .cloned()
                .collect(),
            binaries: self
                .binaries
                .iter()
                .filter(|b| {
                    let pkg = b.split("::").next().unwrap_or(b);
                    !self
                        .packages
                        .iter()
                        .any(|p| p.is_product() && p.name == pkg)
                })
                .cloned()
                .collect(),
        }
    }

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

/// `#[cfg(..)]` with anything but plain `test`, or any `#[cfg_attr(..)]`:
/// whether the item is built depends on the build (tracer, S2).
fn attr_cfg_other(a: &syn::Attribute) -> bool {
    match &a.meta {
        syn::Meta::List(l) if path_segs(&l.path) == ["cfg"] => !is_word(&l.tokens, "test"),
        syn::Meta::List(l) => path_segs(&l.path) == ["cfg_attr"],
        _ => false,
    }
}

/// `#[cfg(<predicate that mentions test but is not test-only>)]`: code
/// that differs between test and shipped builds.
fn attr_divergent(a: &syn::Attribute) -> bool {
    match &a.meta {
        syn::Meta::List(l) if path_segs(&l.path) == ["cfg"] => {
            cfg_class(&l.tokens) == CfgClass::Divergent
        }
        _ => false,
    }
}

/// Does this attribute's argument list name `path` (as in
/// `cfg_attr(pred, path = "..")`)?
fn attr_mentions_path(a: &syn::Attribute) -> bool {
    fn walk(ts: TokenStream) -> bool {
        let v: Vec<TokenTree> = ts.into_iter().collect();
        v.iter().enumerate().any(|(i, t)| match t {
            TokenTree::Ident(id) => ident_name(id) == "path" && is_punct(v.get(i + 1), '='),
            TokenTree::Group(g) => walk(g.stream()),
            _ => false,
        })
    }
    match &a.meta {
        syn::Meta::List(l) => walk(l.tokens.clone()),
        _ => false,
    }
}

/// Does this attribute mark the item as test code (`#[test]`, a test-only
/// `cfg`, or a `cfg` that differs between test and shipped builds)? The same
/// notion `Scan::test_code` uses; `mutants.rs` reads it for the D-104 cover.
pub fn is_test_code_attr(a: &syn::Attribute) -> bool {
    attr_test_only(a) || attr_divergent(a) || is_test_attr(a)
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
    // A `for` over the indices (judge round 1): no counter a mutant could
    // stop, so the scan always ends. An attribute's group is skipped after
    // it was read (`skip_to`).
    let mut skip_to = 0;
    for i in 0..v.len() {
        if i < skip_to {
            continue;
        }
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
                    if names_linker_attr(&g.stream()) {
                        out.push(Hatch::LinkerHook);
                    }
                    // Attribute arguments can hold macro calls that an
                    // attribute or proc macro expands into code
                    // (`#[foo(todo!())]`, `#[doc = stringify!(todo!())]`).
                    scan_tokens(&g.stream(), in_test, out);
                    skip_to = j + 1;
                }
            }
            TokenTree::Ident(id) => {
                let s = ident_name(id);
                // D-099, shipped and test code alike.
                if let Some(k) = early_exit_at(&v, i, &s) {
                    out.push(k);
                }
                // Review-final F2: `extern "C" { fn exit(c: i32) -> !; }`.
                if let Some(body) = extern_block_at(&v, i) {
                    let mut names = BTreeSet::new();
                    extern_block_exits(&body, &mut names);
                    if !names.is_empty() {
                        out.push(Hatch::EarlyExit);
                    }
                }
                if in_test {
                    continue;
                }
                let bang = is_punct(v.get(i + 1), '!');
                // `todo!()`, `std::todo!()`, `use core::todo as later;`,
                // and a rename inside a `use` group (`use std::{todo as later}`).
                let pathed = i >= 2 && is_punct(v.get(i - 1), ':') && is_punct(v.get(i - 2), ':');
                let renamed =
                    matches!(v.get(i + 1), Some(TokenTree::Ident(n)) if ident_name(n) == "as");
                let hit = bang || pathed || renamed;
                match s.as_str() {
                    "todo" if hit => out.push(Hatch::Todo),
                    "unimplemented" if hit => out.push(Hatch::Unimplemented),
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
    }
}

/// First and last position of a token stream (span-locations), 1-based
/// (line, column): the column of the first character and of the last one.
fn pos_range(ts: &TokenStream) -> Option<((usize, usize), (usize, usize))> {
    let mut r: Option<((usize, usize), (usize, usize))> = None;
    for t in ts.clone() {
        let s = t.span();
        let a = (s.start().line, s.start().column + 1);
        // proc-macro2's end column is 0-based and exclusive: the 1-based
        // column of the last character.
        let b = (s.end().line, s.end().column.max(1));
        r = Some(match r {
            None => (a, b),
            Some((x, y)) => (x.min(a), y.max(b)),
        });
    }
    r.filter(|(a, _)| a.0 >= 1)
}

/// A static or const initializer without logic: literals, paths, and
/// arrays, tuples, structs, references, casts, negations and parentheses
/// of those. Anything else (a closure, call, method call, block, macro,
/// operator, ...) is logic that rule 1 must see (review F2).
fn plain_init(e: &syn::Expr) -> bool {
    use syn::Expr;
    match e {
        Expr::Lit(l) => l.attrs.is_empty(),
        Expr::Path(p) => p.attrs.is_empty() && p.qself.is_none(),
        Expr::Array(a) => a.elems.iter().all(plain_init),
        Expr::Tuple(t) => t.elems.iter().all(plain_init),
        Expr::Reference(r) => plain_init(&r.expr),
        Expr::Paren(p) => plain_init(&p.expr),
        // (No `Expr::Group` arm: only macro expansion makes one, and source
        // text never parses to it; such a group counts as logic.)
        Expr::Cast(c) => plain_init(&c.expr),
        Expr::Unary(u) => matches!(u.op, syn::UnOp::Neg(_)) && plain_init(&u.expr),
        Expr::Struct(st) => {
            st.qself.is_none()
                && st.fields.iter().all(|f| plain_init(&f.expr))
                && st.rest.as_deref().is_none_or(plain_init)
        }
        _ => false,
    }
}

/// Does a token stream hold the `fn` keyword at any depth?
fn holds_fn(ts: &TokenStream) -> bool {
    ts.clone().into_iter().any(|t| match t {
        TokenTree::Ident(i) => i == "fn",
        TokenTree::Group(g) => holds_fn(&g.stream()),
        _ => false,
    })
}

/// `#[mutants::skip]`, also inside `cfg_attr`.
fn attr_mutants_skip(a: &syn::Attribute) -> bool {
    let mut k = vec![];
    classify_meta(&a.meta, true, &mut k);
    k.contains(&Hatch::MutantsSkip)
}

/// Test-only or mutation-skipped (`#[cfg(test)]`, `#[test]`-style,
/// `#[mutants::skip]`): not a unit.
fn not_a_unit(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| attr_test_only(a) || is_test_attr(a) || attr_mutants_skip(a))
}

/// Collect the [`Unit`]s of shipped items (recursing into impls and
/// traits; modules are the walker's). `prefix` is the module path.
fn collect_units(items: &[syn::Item], file: &str, prefix: &[String], out: &mut Vec<Unit>) {
    let label = |name: &str| {
        let mut p = prefix.to_vec();
        p.push(name.to_string());
        p.join("::")
    };
    let fn_unit = |out: &mut Vec<Unit>,
                   name: String,
                   sig: &syn::Signature,
                   block: &syn::Block,
                   ctor: bool| {
        let ts = block.to_token_stream();
        if let Some(((start, start_col), (end, end_col))) = pos_range(&ts) {
            out.push(Unit {
                file: file.to_string(),
                kind: "fn",
                label: name,
                start,
                end,
                start_col,
                end_col,
                hash: hash_str(&ts.to_string()),
                exempt: exempt_fn(sig, block, ctor),
            });
        }
    };
    let macro_unit = |out: &mut Vec<Unit>, name: String, ts: TokenStream| {
        if holds_fn(&ts)
            && let Some(((start, start_col), (end, end_col))) = pos_range(&ts)
        {
            out.push(Unit {
                file: file.to_string(),
                kind: "macro",
                label: name,
                start,
                end,
                start_col,
                end_col,
                hash: hash_str(&ts.to_string()),
                exempt: false,
            });
        }
    };
    // A static or const whose initializer holds logic (review F2).
    let init_unit = |out: &mut Vec<Unit>, kind: &'static str, name: String, e: &syn::Expr| {
        if plain_init(e) {
            return;
        }
        let ts = e.to_token_stream();
        if let Some(((start, start_col), (end, end_col))) = pos_range(&ts) {
            out.push(Unit {
                file: file.to_string(),
                kind,
                label: name,
                start,
                end,
                start_col,
                end_col,
                hash: hash_str(&ts.to_string()),
                exempt: false,
            });
        }
    };
    for item in items {
        match item {
            syn::Item::Static(st) if !not_a_unit(&st.attrs) => {
                init_unit(out, "static", label(&ident_name(&st.ident)), &st.expr);
            }
            syn::Item::Const(c) if !not_a_unit(&c.attrs) => {
                init_unit(out, "const", label(&ident_name(&c.ident)), &c.expr);
            }
            syn::Item::Fn(f) if !not_a_unit(&f.attrs) => {
                fn_unit(
                    out,
                    label(&ident_name(&f.sig.ident)),
                    &f.sig,
                    &f.block,
                    false,
                );
            }
            syn::Item::Impl(i) if !not_a_unit(&i.attrs) => {
                let base = match &i.trait_ {
                    Some((p, _)) => format!(
                        "<impl {} for {}>",
                        p.to_token_stream().to_string().replace(' ', ""),
                        type_label(&i.self_ty)
                    ),
                    None => format!("<impl {}>", type_label(&i.self_ty)),
                };
                let default_impl = i.trait_.as_ref().is_some_and(|(p, _)| {
                    path_segs(p).last().map(String::as_str) == Some("Default")
                });
                for ii in &i.items {
                    match ii {
                        syn::ImplItem::Fn(f) if !not_a_unit(&f.attrs) => {
                            let fname = ident_name(&f.sig.ident);
                            let ctor = default_impl || fname == "new";
                            let n = format!("{}::{fname}", label(&base));
                            fn_unit(out, n, &f.sig, &f.block, ctor);
                        }
                        syn::ImplItem::Const(c) if !not_a_unit(&c.attrs) => {
                            let n = format!("{}::{}", label(&base), ident_name(&c.ident));
                            init_unit(out, "const", n, &c.expr);
                        }
                        syn::ImplItem::Macro(m) if !not_a_unit(&m.attrs) => {
                            let n = format!(
                                "{}::({}!)",
                                label(&base),
                                path_segs(&m.mac.path).join("::")
                            );
                            macro_unit(out, n, m.to_token_stream());
                        }
                        _ => {}
                    }
                }
            }
            syn::Item::Trait(t) if !not_a_unit(&t.attrs) => {
                let base = ident_name(&t.ident);
                for ti in &t.items {
                    match ti {
                        syn::TraitItem::Fn(f) if !not_a_unit(&f.attrs) => {
                            if let Some(b) = &f.default {
                                let n = format!("{}::{}", label(&base), ident_name(&f.sig.ident));
                                fn_unit(out, n, &f.sig, b, false);
                            }
                        }
                        syn::TraitItem::Const(c) if !not_a_unit(&c.attrs) => {
                            if let Some((_, e)) = &c.default {
                                let n = format!("{}::{}", label(&base), ident_name(&c.ident));
                                init_unit(out, "const", n, e);
                            }
                        }
                        syn::TraitItem::Macro(m) if !not_a_unit(&m.attrs) => {
                            let n = format!(
                                "{}::({}!)",
                                label(&base),
                                path_segs(&m.mac.path).join("::")
                            );
                            macro_unit(out, n, m.to_token_stream());
                        }
                        _ => {}
                    }
                }
            }
            syn::Item::Macro(m) if !not_a_unit(&m.attrs) => {
                let n = match &m.ident {
                    Some(id) => format!("(macro {})", ident_name(id)),
                    None => format!("({}!)", path_segs(&m.mac.path).join("::")),
                };
                macro_unit(out, label(&n), m.to_token_stream());
            }
            // Modules are walked by `Walker::walk_item` (with their cfg and
            // `mutants::skip`), which never hands one here.
            _ => {}
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Lib,
    Bin,
    Test,
    Example,
    Bench,
    /// A product package's build script (D-149: no card; still scanned).
    Build,
}

struct Target {
    kind: Kind,
    name: String,
    root: String,
    /// D-156: cargo builds a test program for it (not `test = false` in
    /// its target table).
    tested: bool,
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
    let push = |out: &mut Vec<Target>, kind, name: String, rel: String, tested: bool| {
        let root = join(dir, &rel);
        if tree.get(&root).is_some() && !out.iter().any(|t| t.root == root && t.kind == kind) {
            out.push(Target {
                kind,
                name,
                root,
                tested,
            });
        }
    };
    // `test = false` in a target table: no test program is built for it.
    let tested = |t: Option<&toml::Table>| {
        t.and_then(|t| t.get("test"))
            .and_then(toml::Value::as_bool)
            .unwrap_or(true)
    };
    // lib
    let lib_path = table(manifest, "lib")
        .and_then(|l| l.get("path"))
        .and_then(toml::Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| "src/lib.rs".into());
    push(
        &mut out,
        Kind::Lib,
        pkg.name.clone(),
        lib_path,
        tested(table(manifest, "lib")),
    );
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
            push(&mut out, kind, name.to_string(), path, tested(Some(t)));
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
            push(out, kind, name, rel, true);
        }
    };
    if auto("autobins") && has("src/main.rs") {
        let main = join(dir, "src/main.rs");
        if !out.iter().any(|t| t.root == main) {
            out.push(Target {
                kind: Kind::Bin,
                name: pkg.name.clone(),
                root: main,
                tested: true,
            });
        }
    }
    auto_dir(&mut out, "autobins", Kind::Bin, "src/bin");
    auto_dir(&mut out, "autotests", Kind::Test, "tests");
    auto_dir(&mut out, "autoexamples", Kind::Example, "examples");
    auto_dir(&mut out, "autobenches", Kind::Bench, "benches");
    // The build script of a product package: the file `package.build`
    // names, or `build.rs` unless it is switched off (`build = false`).
    // (A gate build script is not a target: none exists, and one would be
    // refused as unreached-source.)
    if pkg.is_product() {
        let rel = match table(manifest, "package").and_then(|p| p.get("build")) {
            None | Some(toml::Value::Boolean(true)) => Some("build.rs".to_string()),
            Some(toml::Value::String(s)) => Some(s.clone()),
            Some(_) => None,
        };
        if let Some(rel) = rel {
            push(&mut out, Kind::Build, "build-script".into(), rel, false);
        }
    }
    out
}

#[derive(Clone)]
struct Ctx {
    package: String,
    /// The package directory: no source may resolve outside it.
    pkg_dir: String,
    /// nextest binary id, or None for targets nextest does not run.
    binary: Option<String>,
    modpath: Vec<String>,
    file: String,
    /// Directory for child `mod x;` files.
    dir: String,
    /// Inside an inline `mod x { .. }` block (affects `#[path]`).
    inline: bool,
    in_test: bool,
    /// Under a cfg that mentions `test` divergently (`cfg(any(test, ..))`,
    /// `cfg(not(test))`): counted as test code for the mutation plan too.
    divergent: bool,
    /// A lib or bin target (what cargo-mutants mutates): collect units.
    mutated: bool,
    /// Under a `#[mutants::skip]` module or file: no units.
    skip_mutants: bool,
    depth: usize,
    /// D-153, product code: the first attribute on an enclosing module
    /// that `locks/product/test-attributes` does not allow (`module:
    /// attribute`). Refused as soon as a test function or test code is
    /// found inside.
    mod_bad: Option<String>,
    /// Under a module with a `cfg` other than plain `cfg(test)`.
    conditional: bool,
}

struct Walker<'a> {
    tree: &'a Tree,
    out: &'a mut Scan,
    /// Files already scanned for escape hatches.
    scanned: BTreeSet<String>,
    /// Files already scanned as shipped code (a file first reached from test
    /// code is scanned again when shipped code reaches it).
    shipped: BTreeSet<String>,
    /// file -> test-code token texts (see `Scan::test_code`).
    test_text: BTreeMap<String, Vec<String>>,
    /// Files `include!`d by shipped code / only by test code, from walked files.
    inc_shipped: BTreeSet<String>,
    inc_test: BTreeSet<String>,
    /// (shipped file, target) for each `include!` in shipped code.
    ship_edges: Vec<(String, String)>,
    /// Every `include!` target of each walked file.
    file_includes: BTreeMap<String, Vec<String>>,
    /// For the file being walked: `#[path]` modules followed, and the
    /// `include!` targets inside its test items.
    followed: usize,
    test_includes: Vec<String>,
    /// D-153: the product's test-attribute allowlist (None: the tree has
    /// no product package).
    allow: Option<testattr::Allow>,
    /// D-153: the `macro_rules!` names each walked file defines.
    local_macros: BTreeMap<String, Vec<String>>,
    /// testattr rule 7, for the target being walked: what its product
    /// crate defines, and each `use` of a standard derive's name through
    /// its own paths (with the file it is in).
    defs: testattr::Defs,
    derive_uses: Vec<(String, testattr::DeriveUse)>,
}

impl Ctx {
    /// The allowlist, when this is product code (D-153).
    fn allow<'a>(&self, w: &'a Walker) -> Option<&'a testattr::Allow> {
        w.allow.as_ref().filter(|_| product::in_root(&self.pkg_dir))
    }

    fn label(&self, name: &str) -> String {
        let mut p = self.modpath.clone();
        p.push(name.to_string());
        p.join("::")
    }
}

fn type_label(t: &syn::Type) -> String {
    t.to_token_stream().to_string().replace(' ', "")
}

/// The name an item is listed under (its last module path segment).
fn item_name(item: &syn::Item) -> String {
    use syn::Item;
    match item {
        Item::Const(i) => ident_name(&i.ident),
        Item::Enum(i) => ident_name(&i.ident),
        Item::Fn(i) => ident_name(&i.sig.ident),
        Item::Mod(i) => ident_name(&i.ident),
        Item::Static(i) => ident_name(&i.ident),
        Item::Struct(i) => ident_name(&i.ident),
        Item::Trait(i) => ident_name(&i.ident),
        Item::TraitAlias(i) => ident_name(&i.ident),
        Item::Type(i) => ident_name(&i.ident),
        Item::Union(i) => ident_name(&i.ident),
        Item::Impl(i) => match &i.trait_ {
            Some((p, _)) => format!(
                "<impl {} for {}>",
                p.to_token_stream().to_string().replace(' ', ""),
                type_label(&i.self_ty)
            ),
            None => format!("<impl {}>", type_label(&i.self_ty)),
        },
        Item::ExternCrate(i) => format!("(extern crate {})", ident_name(&i.ident)),
        Item::Macro(i) => match &i.ident {
            Some(id) => format!("(macro {})", ident_name(id)),
            None => format!("({}!)", path_segs(&i.mac.path).join("::")),
        },
        Item::Use(_) => "(use)".into(),
        Item::ForeignMod(_) => "(extern)".into(),
        _ => "(item)".into(),
    }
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
        // Review-final F3: test code that reads its own package's source.
        if in_test && reads_own_source(&ts, &ctx.pkg_dir) {
            k.push(Hatch::OwnSource);
        }
        if product::in_root(&ctx.pkg_dir) {
            // S3: an allocator of the product's own runs under every test.
            let mut groups = vec![];
            testattr::attr_groups(&ts, &mut groups);
            if groups
                .iter()
                .any(|g| testattr::names_attr(g, "global_allocator"))
            {
                k.push(Hatch::LinkerHook);
            }
            // S2: test code that switches statements off.
            if in_test && testattr::body_cfg(&ts, false) {
                k.push(Hatch::TestCfg);
            }
        }
        if !k.is_empty() {
            let h = hash_str(&ts.to_string());
            self.hit(ctx, record, k, item, h);
        }
    }

    /// S2 of the PR #16 review: [`testattr::item_cfg`] on an impl or trait
    /// member of product test code.
    fn helper_cfg<T: ToTokens>(
        &mut self,
        ctx: &Ctx,
        record: bool,
        in_test: bool,
        t: &T,
        item: String,
    ) {
        let ts = t.to_token_stream();
        if in_test && product::in_root(&ctx.pkg_dir) && testattr::item_cfg(&ts) {
            self.hit(
                ctx,
                record,
                vec![Hatch::TestCfg],
                item,
                hash_str(&ts.to_string()),
            );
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
        if f.attrs.iter().any(attr_mutants_skip) {
            ctx.skip_mutants = true;
        }
        // Scanned once, and once more if shipped code reaches a file first
        // reached from test code (hatches are deduplicated at the end).
        let first = self.scanned.insert(ctx.file.clone());
        let record = (!ctx.in_test && self.shipped.insert(ctx.file.clone())) || first;
        if record {
            check_macro_aliases(&ctx.file, &f.to_token_stream())?;
            check_early_exit_aliases(&ctx.file, &f.to_token_stream())?;
            if let Some(allow) = ctx.allow(self) {
                testattr::check_file(allow, &ctx.file, &f.to_token_stream())?;
            }
        }
        // D-153 (e): a file's inner attributes sit around every test in it.
        if ctx.mod_bad.is_none()
            && let Some(allow) = ctx.allow(self)
        {
            ctx.mod_bad =
                testattr::bad_attr(allow, &f.attrs).map(|why| format!("file {}: {why}", ctx.file));
        }
        if ctx.allow(self).is_some() {
            let ts = f.to_token_stream();
            testattr::collect_defs(&ts, &ctx.modpath, &mut self.defs);
            let mut uses = vec![];
            testattr::derive_uses(&ts, &ctx.modpath, &mut uses);
            self.derive_uses
                .extend(uses.into_iter().map(|u| (ctx.file.clone(), u)));
        }
        if ctx.allow(self).is_some() && !self.local_macros.contains_key(&ctx.file) {
            let mut names = vec![];
            testattr::local_macros(&f.to_token_stream(), &mut names);
            self.local_macros.insert(ctx.file.clone(), names);
        }
        let refs = if record {
            Some(check_includes(
                &ctx.file,
                &f.to_token_stream(),
                &ctx.pkg_dir,
            )?)
        } else {
            None
        };
        let saved = (
            std::mem::take(&mut self.followed),
            std::mem::take(&mut self.test_includes),
        );
        let r = self.walk_file_items(&f, &ctx, record);
        let (followed, test_includes) = (
            std::mem::replace(&mut self.followed, saved.0),
            std::mem::replace(&mut self.test_includes, saved.1),
        );
        r?;
        if let Some(refs) = refs {
            if refs.paths != followed {
                return Err(unwalked_paths(
                    &ctx.file,
                    refs.paths - followed.min(refs.paths),
                ));
            }
            self.file_includes
                .insert(ctx.file.clone(), refs.includes.clone());
            if ctx.in_test {
                self.inc_test.extend(refs.includes);
            } else {
                let shipped = multiset_minus(&refs.includes, &test_includes);
                self.inc_test.extend(test_includes);
                for t in &shipped {
                    self.ship_edges.push((ctx.file.clone(), t.clone()));
                }
                self.inc_shipped.extend(shipped);
            }
        }
        Ok(())
    }

    fn walk_file_items(&mut self, f: &syn::File, ctx: &Ctx, record: bool) -> Result<(), String> {
        if (ctx.in_test || ctx.divergent) && record {
            let ts = f.to_token_stream();
            check_test_includes(&ctx.file, &ts, &ctx.pkg_dir)?;
            self.test_text
                .entry(ctx.file.clone())
                .or_default()
                .push(ts.to_string());
        }
        let h = hash_str(
            &f.attrs
                .iter()
                .map(|a| a.to_token_stream().to_string())
                .collect::<Vec<_>>()
                .join("\n"),
        );
        // S2 of the PR #16 review: `#![cfg(..)]` on a whole file of product
        // test code.
        if ctx.in_test && product::in_root(&ctx.pkg_dir) && testattr::attrs_cfg(&f.attrs) {
            self.hit(
                ctx,
                record,
                vec![Hatch::TestCfg],
                ctx.label("(file)"),
                h.clone(),
            );
        }
        self.scan_attrs(ctx, record, &f.attrs, ctx.in_test, ctx.label("(file)"), h);
        self.walk_items(&f.items, ctx, record)
    }

    fn walk_items(&mut self, items: &[syn::Item], ctx: &Ctx, record: bool) -> Result<(), String> {
        for item in items {
            self.walk_item(item, ctx, record)?;
        }
        Ok(())
    }

    /// D-153 for one product item that is a test function or test code:
    /// the modules around it, its own attributes, the attributes of impl
    /// and trait members, and every attribute inside a fn body.
    fn check_test_attrs(
        &self,
        allow: &testattr::Allow,
        item: &syn::Item,
        attrs: &[syn::Attribute],
        ctx: &Ctx,
    ) -> Result<(), String> {
        use syn::{ImplItem, Item, TraitItem};
        let file = &ctx.file;
        if let Some(bad) = &ctx.mod_bad {
            let (around, why) = bad.split_once(": ").unwrap_or(("", bad));
            return Err(testattr::refusal(
                file,
                &format!("{around} around a test function or test code"),
                why,
            ));
        }
        let what = match item {
            Item::Fn(f) => format!("fn `{}`", ctx.label(&ident_name(&f.sig.ident))),
            Item::Mod(m) => format!("module `{}`", ctx.label(&ident_name(&m.ident))),
            _ => "an item of test code".to_string(),
        };
        testattr::check_attrs(allow, file, &what, attrs)?;
        let body = |what: &str, a: &[syn::Attribute], b: Option<&syn::Block>| {
            testattr::check_attrs(allow, file, what, a)?;
            match b {
                Some(b) => testattr::check_tokens(allow, file, what, &b.to_token_stream()),
                None => Ok(()),
            }
        };
        match item {
            Item::Fn(f) => testattr::check_tokens(allow, file, &what, &f.block.to_token_stream()),
            Item::Macro(m) if m.ident.is_none() => testattr::check_item_macro(
                allow,
                file,
                &path_segs(&m.mac.path),
                self.local_macros
                    .get(file)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            ),
            Item::Impl(i) => i.items.iter().try_for_each(|ii| match ii {
                ImplItem::Fn(f) => body(
                    &format!("fn `{}`", ident_name(&f.sig.ident)),
                    &f.attrs,
                    Some(&f.block),
                ),
                ImplItem::Const(c) => body("an impl item", &c.attrs, None),
                ImplItem::Type(t) => body("an impl item", &t.attrs, None),
                ImplItem::Macro(m) => body("an impl item", &m.attrs, None),
                _ => Ok(()),
            }),
            Item::Trait(t) => t.items.iter().try_for_each(|ti| match ti {
                TraitItem::Fn(f) => body(
                    &format!("fn `{}`", ident_name(&f.sig.ident)),
                    &f.attrs,
                    f.default.as_ref(),
                ),
                TraitItem::Const(c) => body("a trait item", &c.attrs, None),
                TraitItem::Type(t) => body("a trait item", &t.attrs, None),
                TraitItem::Macro(m) => body("a trait item", &m.attrs, None),
                _ => Ok(()),
            }),
            _ => Ok(()),
        }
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
        // D-153: in product code the allowlist says what makes a test.
        let made = match (item, ctx.allow(self)) {
            (Item::Fn(f), Some(allow)) => testattr::made_by(allow, &f.attrs),
            _ => None,
        };
        // Test code inside a shipped file: the cfg(test) item or #[test] fn as a whole.
        let test_fn =
            matches!(item, Item::Fn(f) if f.attrs.iter().any(is_test_attr)) || made.is_some();
        if (in_test || test_fn)
            && let Some(allow) = ctx.allow(self)
        {
            self.check_test_attrs(allow, item, attrs, ctx)?;
        }
        // S2 of the PR #16 review: a cfg on a whole helper item of product
        // test code (a cfg on a whole test is test-not-run's).
        if in_test && !test_fn && product::in_root(&ctx.pkg_dir) && testattr::attrs_cfg(attrs) {
            self.hit(
                ctx,
                record,
                vec![Hatch::TestCfg],
                ctx.label(&item_name(item)),
                hash_str(&item.to_token_stream().to_string()),
            );
        }
        let divergent = attrs.iter().any(attr_divergent);
        if record && !ctx.in_test && !ctx.divergent && (in_test || test_fn || divergent) {
            let ts = item.to_token_stream();
            check_test_includes(&ctx.file, &ts, &ctx.pkg_dir)?;
            self.test_text
                .entry(ctx.file.clone())
                .or_default()
                .push(ts.to_string());
        }
        if record && ctx.mutated && !in_test && !ctx.skip_mutants && !matches!(item, Item::Mod(_)) {
            collect_units(
                std::slice::from_ref(item),
                &ctx.file,
                &ctx.modpath,
                &mut self.out.units,
            );
        }
        // `include!` inside test-only items is test code; anywhere else in a
        // shipped file it is shipped code.
        if !ctx.in_test && (in_test || test_fn) {
            let inc = source_includes(&item.to_token_stream(), &ctx.file);
            self.test_includes.extend(inc);
        }
        match item {
            Item::Mod(m) => {
                let name = ident_name(&m.ident);
                let label = ctx.label(&name);
                let h = hash_tokens(m);
                self.scan_attrs(ctx, record, &m.attrs, in_test, label.clone(), h);
                let mut child = ctx.clone();
                child.modpath.push(name.clone());
                child.in_test = in_test;
                child.divergent = ctx.divergent || divergent;
                child.skip_mutants = ctx.skip_mutants || m.attrs.iter().any(attr_mutants_skip);
                child.depth += 1;
                child.conditional = ctx.conditional || m.attrs.iter().any(attr_cfg_other);
                if child.mod_bad.is_none()
                    && let Some(allow) = ctx.allow(self)
                {
                    child.mod_bad = testattr::bad_attr(allow, &m.attrs)
                        .map(|why| format!("module `{label}`: {why}"));
                }
                if let Some((_, items)) = &m.content {
                    // `#[path]` on an inline module moves where its children
                    // resolve; the walk does not model that: refused.
                    if m.attrs
                        .iter()
                        .any(|a| path_segs(a.path()) == ["path"] || attr_mentions_path(a))
                    {
                        return Err(unwalked_paths(&ctx.file, 1));
                    }
                    child.dir = join(&ctx.dir, &name);
                    child.inline = true;
                    return self.walk_items(items, &child, record);
                }
                let refuse = |why: String| {
                    Err(format!(
                        "{OUT_OF_PACKAGE}: {}: module {name}: {why}; refused",
                        crate::util::truncate(&ctx.file, 160)
                    ))
                };
                // `path` only as a plain `#[path = "literal"]`: never inside
                // cfg_attr (the scan cannot evaluate cfg), never computed.
                if m.attrs.iter().any(|a| {
                    path_segs(a.path()).last().map(String::as_str) == Some("cfg_attr")
                        && attr_mentions_path(a)
                }) {
                    return refuse("`path` inside cfg_attr".into());
                }
                let mut path_attr = None;
                for a in &m.attrs {
                    if path_segs(a.path()) != ["path"] {
                        continue;
                    }
                    match &a.meta {
                        syn::Meta::NameValue(syn::MetaNameValue {
                            value:
                                syn::Expr::Lit(syn::ExprLit {
                                    lit: syn::Lit::Str(v),
                                    ..
                                }),
                            ..
                        }) if path_attr.is_none() => path_attr = Some(v.value()),
                        _ => return refuse("`#[path]` that is not a single string literal".into()),
                    }
                }
                if path_attr.is_some() {
                    self.followed += 1;
                }
                let file = match path_attr {
                    Some(p) => {
                        let base = if ctx.inline {
                            ctx.dir.clone()
                        } else {
                            dirname(&ctx.file).to_string()
                        };
                        match resolve(&base, &p) {
                            Ok(f) => f,
                            Err(e) => return refuse(format!("#[path = {e}]")),
                        }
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
                if !inside(&ctx.pkg_dir, &file) {
                    return Err(format!(
                        "{OUT_OF_PACKAGE}: {}: module {name} resolves to {}, outside package {}; refused",
                        crate::util::truncate(&ctx.file, 160),
                        crate::util::truncate(&file, 160),
                        ctx.pkg_dir
                    ));
                }
                if self.tree.get(&file).is_none() {
                    return refuse(format!(
                        "file {} is not in the tree (cargo would fail too)",
                        crate::util::truncate(&file, 160)
                    ));
                }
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
            Item::Fn(f) if test_fn => {
                let name = ident_name(&f.sig.ident);
                let hash = hash_tokens(f);
                if let Some(b) = &ctx.binary {
                    self.out.tests.push(TestFn {
                        binary: b.clone(),
                        name: ctx.label(&name),
                        package: ctx.package.clone(),
                        file: ctx.file.clone(),
                        hash,
                        cases: made == Some(testattr::Kind::Cases),
                        satisfies: satisfies_lines(&f.attrs),
                        conditional: ctx.conditional || f.attrs.iter().any(attr_cfg_other),
                    });
                }
                // S1: `should_panic` on a product test is a listed hatch,
                // keyed by the attribute (not the body).
                if product::in_root(&ctx.pkg_dir)
                    && let Some(sp) = testattr::should_panic(&f.attrs)
                {
                    self.hit(
                        ctx,
                        record,
                        vec![Hatch::ShouldPanic],
                        ctx.label(&name),
                        hash_str(&sp.to_string()),
                    );
                }
                self.scan_item(ctx, record, f, true, ctx.label(&name));
                Ok(())
            }
            Item::Impl(i) => {
                let label = ctx.label(&item_name(item));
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
                    self.helper_cfg(ctx, record, t, ii, format!("{label}::{name}"));
                    if record && t && !in_test {
                        let ts = ii.to_token_stream();
                        check_test_includes(&ctx.file, &ts, &ctx.pkg_dir)?;
                        self.test_text
                            .entry(ctx.file.clone())
                            .or_default()
                            .push(ts.to_string());
                    }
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
                    self.helper_cfg(ctx, record, it, ti, format!("{label}::{name}"));
                    self.scan_item(ctx, record, ti, it, format!("{label}::{name}"));
                }
                Ok(())
            }
            other => {
                self.scan_item(ctx, record, other, in_test, ctx.label(&item_name(other)));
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
    check_macro_aliases(path, &ts)?;
    check_early_exit_aliases(path, &ts)?;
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
    // Every manifest the tree holds: the root's, the gate's (`crates/`)
    // and the product's (D-147).
    let mut parsed: BTreeMap<String, toml::Table> = BTreeMap::new();
    for (path, text) in &tree.files {
        let manifest =
            path == product::ROOT_MANIFEST || (scanned_root(path) && path.ends_with("/Cargo.toml"));
        if !manifest {
            continue;
        }
        let m: toml::Table = toml::from_str(text).map_err(|e| {
            format!(
                "{}: bad TOML ({})",
                crate::util::truncate(path, 200),
                crate::util::truncate(&e.to_string(), 120)
            )
        })?;
        parsed.insert(path.clone(), m);
    }
    product::check_manifests(&parsed)?;
    let product_manifests: Vec<(String, toml::Table)> = parsed
        .iter()
        .filter(|(p, _)| in_product(p))
        .map(|(p, m)| (p.clone(), m.clone()))
        .collect();
    for (path, m) in parsed {
        if path == product::ROOT_MANIFEST {
            continue;
        }
        let path = &path;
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
    let names: Vec<(String, String)> = out
        .packages
        .iter()
        .map(|p| (p.name.clone(), p.dir.clone()))
        .collect();
    product::check_names(&names)?;
    // D-153: product code is read against the carded allowlist.
    let allow = if out.packages.iter().any(Package::is_product) {
        let text = tree.get(testattr::LIST).ok_or_else(|| {
            format!(
                "{}: {} is missing: product code needs the test-attribute list (a protected file); refused",
                testattr::RULE,
                testattr::LIST
            )
        })?;
        Some(testattr::Allow::parse(text)?)
    } else {
        None
    };
    if let Some(allow) = &allow {
        // Every product manifest, the workspace's own included.
        for (path, m) in &product_manifests {
            testattr::check_manifest(allow, path, m)?;
        }
        let lock = format!("{PRODUCT_ROOT}/Cargo.lock");
        if let Some(text) = tree.get(&lock) {
            testattr::check_lock(allow, &lock, text)?;
        }
    }
    let mut w = Walker {
        tree,
        out: &mut out,
        scanned: BTreeSet::new(),
        shipped: BTreeSet::new(),
        test_text: BTreeMap::new(),
        inc_shipped: BTreeSet::new(),
        inc_test: BTreeSet::new(),
        ship_edges: vec![],
        file_includes: BTreeMap::new(),
        followed: 0,
        test_includes: vec![],
        allow,
        local_macros: BTreeMap::new(),
        defs: testattr::Defs::default(),
        derive_uses: vec![],
    };
    for (pkg, m) in &manifests {
        for t in targets(tree, pkg, m) {
            let binary = match t.kind {
                Kind::Lib => Some(pkg.name.clone()),
                Kind::Bin => Some(format!("{}::bin/{}", pkg.name, t.name)),
                Kind::Test => Some(format!("{}::{}", pkg.name, t.name)),
                Kind::Example | Kind::Bench | Kind::Build => None,
            };
            // D-156: the expected test programs; a target with `test =
            // false` has none (its tests, if any, are test-not-run's).
            if t.tested {
                w.out.binaries.extend(binary.clone());
            }
            if !inside(&pkg.dir, &t.root) {
                return Err(format!(
                    "{OUT_OF_PACKAGE}: {}: target {} is {}, outside the package; refused",
                    crate::util::truncate(&pkg.dir, 160),
                    t.name,
                    crate::util::truncate(&t.root, 160)
                ));
            }
            let ctx = Ctx {
                package: pkg.name.clone(),
                pkg_dir: pkg.dir.clone(),
                binary,
                modpath: vec![],
                dir: dirname(&t.root).to_string(),
                file: t.root.clone(),
                inline: false,
                in_test: matches!(t.kind, Kind::Test | Kind::Bench),
                divergent: false,
                mutated: matches!(t.kind, Kind::Lib | Kind::Bin),
                skip_mutants: false,
                depth: 0,
                mod_bad: None,
                conditional: false,
            };
            w.walk_file(ctx)?;
            // testattr rule 7: each target is one crate.
            let defs = std::mem::take(&mut w.defs);
            testattr::check_derive_uses(&defs, &std::mem::take(&mut w.derive_uses))?;
        }
    }
    let scanned = std::mem::take(&mut w.scanned);
    let mut shipped = std::mem::take(&mut w.shipped);
    let mut test_text = std::mem::take(&mut w.test_text);
    let inc_shipped = std::mem::take(&mut w.inc_shipped);
    let mut inc_test = std::mem::take(&mut w.inc_test);
    let ship_edges = std::mem::take(&mut w.ship_edges);
    let file_includes = std::mem::take(&mut w.file_includes);
    let allow = w.allow.take();
    // The include! targets of a file: from the walk, or (a file the walk did
    // not parse) from its tokens. Such a file is compiled but never walked,
    // so a `path = ".."` in it is refused.
    let includes_of = |f: &str| -> Result<Vec<String>, String> {
        if let Some(v) = file_includes.get(f) {
            return Ok(v.clone());
        }
        let (Some(text), Some(pkg)) = (tree.get(f), out.package_of(f)) else {
            return Ok(vec![]);
        };
        let Ok(ts) = text.parse::<TokenStream>() else {
            return Ok(vec![]); // scan_orphan below refuses it
        };
        let refs = check_includes(f, &ts, &pkg.dir)?;
        if refs.paths > 0 {
            return Err(unwalked_paths(f, refs.paths));
        }
        Ok(refs.includes)
    };
    // Belt and braces behind include-in-shipped: everything shipped code
    // includes, at any hop and whatever else reaches it (a test target
    // included into the lib), is shipped and leaves the test set.
    let inc_shipped = include_closure(inc_shipped, &includes_of)?;
    inc_test.retain(|f| !inc_shipped.contains(f));
    if !ship_edges.is_empty() {
        let edges: Vec<String> = ship_edges
            .iter()
            .map(|(from, to)| format!("{from} -> {to}"))
            .collect();
        return Err(format!(
            "{INCLUDE_IN_SHIPPED}: shipped code `include!`s Rust source ({}; {} file(s) built as shipped code in all); code inclusion is not followed by the module walk or cargo-mutants: make it a module (`include_str!`/`include_bytes!` for data); refused",
            crate::util::truncate(&edges.join(", "), 300),
            inc_shipped.len()
        ));
    }
    // What only test code includes, at any hop, is test code.
    let inc_test: BTreeSet<String> = include_closure(inc_test, &includes_of)?
        .into_iter()
        .filter(|f| !inc_shipped.contains(f))
        .collect();
    let included: BTreeSet<String> = inc_shipped.union(&inc_test).cloned().collect();
    out.reached = scanned.clone();
    // unreached-source: every .rs file in the tree is reached by a target's
    // module tree (or include!), or sits in an allowed data location.
    let unreached: Vec<String> = tree
        .rs_paths
        .iter()
        .filter(|p| !scanned.contains(*p) && !included.contains(*p) && !allowed_unreached(p))
        .map(|p| match out.package_of(p) {
            Some(pkg) => format!("{p} (in {}, reached by no target)", pkg.dir),
            None => format!("{p} (outside every package)"),
        })
        .collect();
    if !unreached.is_empty() {
        return Err(format!(
            "{UNREACHED}: {} Rust file(s) no target reaches (a hidden mod or include could build them; move test data under tests/fixtures/): {}",
            unreached.len(),
            crate::util::truncate(&unreached.join(", "), 400)
        ));
    }
    let mut orphans = vec![];
    for (path, text) in &tree.files {
        if !scanned_root(path) || !path.ends_with(".rs") || scanned.contains(path) {
            continue;
        }
        let pkg = out.package_of(path).cloned();
        let rel = pkg
            .as_ref()
            .map(|p| path[p.dir.len() + 1..].to_string())
            .unwrap_or_else(|| path.clone());
        // Reach first: shipped code includes it -> shipped; only test code
        // includes it -> test code; built by nothing -> by its path.
        let in_test = if inc_shipped.contains(path) {
            false
        } else if inc_test.contains(path) {
            true
        } else {
            rel.starts_with("tests/") || rel.starts_with("benches/")
        };
        scan_orphan(path, text, in_test, &mut orphans)?;
        if let (Some(p), Ok(ts)) = (&pkg, text.parse::<TokenStream>()) {
            // D-153: a product file no target walks is read as tokens; one
            // that test code includes is test code throughout (a fixture
            // nothing builds is data: only its names and macros are read).
            if let Some(allow) = allow.as_ref().filter(|_| p.is_product()) {
                testattr::check_file(allow, path, &ts)?;
                if inc_test.contains(path) {
                    testattr::check_tokens(allow, path, "a file test code includes", &ts)?;
                }
            }
            check_includes(path, &ts, &p.dir)?;
            // Shipped code never gets here: a shipped `include!` is refused
            // above (include-in-shipped), so an included file is test code.
            if in_test {
                check_test_includes(path, &ts, &p.dir)?;
            }
        }
        if in_test {
            test_text
                .entry(path.clone())
                .or_default()
                .push(text.clone());
        }
    }
    // A walked file that shipped code also include!s, scanned only as test
    // code so far: scan it again as shipped code.
    for path in inc_shipped.iter().filter(|p| scanned.contains(*p)) {
        if !shipped.contains(path)
            && let Some(text) = tree.get(path)
        {
            scan_orphan(path, text, false, &mut orphans)?;
        }
    }
    shipped.extend(inc_shipped.iter().cloned());
    out.shipped = shipped;
    out.hatches.extend(orphans);
    out.test_code = test_text
        .into_iter()
        .map(|(f, v)| (f, hash_str(&v.join("\n"))))
        .collect();
    out.tests.sort();
    out.hatches.sort();
    out.hatches.dedup();
    out.units.sort();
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
            oids: files
                .iter()
                .filter(|(p, _)| scanned_root(p))
                .map(|(p, t)| (p.to_string(), hash_str(t)))
                .collect(),
            rs_paths: files
                .iter()
                .filter(|(p, _)| p.ends_with(".rs"))
                .map(|(p, _)| p.to_string())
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

    /// Tests are keyed by nextest's binary id, never by a joined path: an
    /// integration test `b` with fn `c` and the lib's `b::c` are two tests.
    #[test]
    fn a_test_target_and_a_lib_module_of_one_name_do_not_collide() {
        for root in ["crates", "flynnos/crates"] {
            let manifest = "[package]\nname = \"p\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[[test]]\nname = \"b\"\npath = \"tests/b.rs\"\n";
            let files = [
                (format!("{root}/p/Cargo.toml"), manifest),
                (
                    format!("{root}/p/src/lib.rs"),
                    "mod b {\n    #[test]\n    fn c() {}\n}\n",
                ),
                (format!("{root}/p/tests/b.rs"), "#[test]\nfn c() {}\n"),
                (testattr::LIST.to_string(), "builtin doc\n"),
            ];
            let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (p.as_str(), *t)).collect();
            let s = scan(&tree(&files)).unwrap();
            let ids: Vec<(&str, &str)> = s
                .tests
                .iter()
                .map(|t| (t.binary.as_str(), t.name.as_str()))
                .collect();
            assert_eq!(ids, vec![("p", "b::c"), ("p::b", "c")], "{root}");
            // One lock line each, and each needs its own passing result.
            let lock = crate::inventory::format_lock(&s.tests);
            assert!(lock.ends_with("p b::c\np::b c\n"), "{lock}");
            let only_lib = [crate::evidence::TestResult {
                binary: "p".into(),
                name: "b::c".into(),
                status: crate::evidence::TestStatus::Passed,
            }];
            let r = crate::inventory::check(&crate::inventory::Input {
                base_lock: None,
                head_lock: None,
                base_tests: &[],
                head_tests: &s.tests,
                results: &only_lib,
                packages: None,
            });
            assert_eq!(
                r.errors,
                vec!["test-not-run: test in the source was not run (not compiled: cfg, target or manifest settings?): p::b c".to_string()],
                "{root}"
            );
        }
    }

    #[test]
    fn every_target_s_binary_id_is_listed_with_or_without_tests() {
        let m = "[package]\nname = \"p\"\nversion = \"0.0.0\"\nedition = \"2021\"\n";
        let t = tree(&[
            (
                "crates/g/Cargo.toml",
                "[package]\nname = \"g\"\nversion = \"0.0.0\"\n",
            ),
            ("crates/g/src/lib.rs", "pub fn x() {}\n"),
            ("crates/g/src/main.rs", "fn main() {}\n"),
            ("crates/g/tests/it.rs", "#[test]\nfn t() {}\n"),
            ("crates/g/examples/e.rs", "fn main() {}\n"),
            ("crates/g/benches/b.rs", "fn main() {}\n"),
            ("flynnos/crates/p/Cargo.toml", m),
            ("flynnos/crates/p/src/lib.rs", "pub fn x() {}\n"),
            ("flynnos/crates/p/src/bin/tool.rs", "fn main() {}\n"),
            ("flynnos/crates/p/tests/empty.rs", "\n"),
            ("flynnos/crates/p/build.rs", "fn main() {}\n"),
            (testattr::LIST, "builtin doc\n"),
        ]);
        let s = scan(&t).unwrap();
        let all: Vec<&str> = s.binaries.iter().map(String::as_str).collect();
        assert_eq!(
            all,
            vec!["g", "g::bin/g", "g::it", "p", "p::bin/tool", "p::empty"]
        );
        let gate = s.gate();
        let gate: Vec<&str> = gate.binaries.iter().map(String::as_str).collect();
        assert_eq!(gate, vec!["g", "g::bin/g", "g::it"]);
    }

    /// D-156: a target with `test = false` gets no test program, so it is
    /// no expected binary; its tests stay in the inventory (and are
    /// test-not-run's when they do not run).
    #[test]
    fn a_target_with_test_false_is_no_expected_binary() {
        let files = |m: &str| {
            tree(&[
                ("flynnos/crates/p/Cargo.toml", m),
                (
                    "flynnos/crates/p/src/lib.rs",
                    "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n",
                ),
                ("flynnos/crates/p/src/bin/tool.rs", "fn main() {}\n"),
                ("flynnos/crates/p/src/bin/other.rs", "fn main() {}\n"),
                ("flynnos/crates/p/tests/it.rs", "#[test]\nfn i() {}\n"),
                (testattr::LIST, "builtin doc\nbuiltin cfg\n"),
            ])
        };
        let ids =
            |m: &str| -> Vec<String> { scan(&files(m)).unwrap().binaries.into_iter().collect() };
        let pkg = "[package]\nname = \"p\"\nversion = \"0.0.0\"\nedition = \"2021\"\n";
        assert_eq!(ids(pkg), ["p", "p::bin/other", "p::bin/tool", "p::it"]);
        let off = format!(
            "{pkg}[lib]\ntest = false\n[[bin]]\nname = \"tool\"\ntest = false\n[[test]]\nname = \"it\"\ntest = false\n"
        );
        assert_eq!(ids(&off), ["p::bin/other"]);
        let on = format!(
            "{pkg}[lib]\ntest = true\n[[bin]]\nname = \"tool\"\ntest = true\n[[test]]\nname = \"it\"\n"
        );
        assert_eq!(ids(&on), ["p", "p::bin/other", "p::bin/tool", "p::it"]);
        // Not a boolean: as cargo would refuse it, it does not switch
        // anything off here.
        assert_eq!(
            ids(&format!("{pkg}[lib]\ntest = \"no\"\n")),
            ["p", "p::bin/other", "p::bin/tool", "p::it"]
        );
        // The tests of a target without a test program are still known.
        let s = scan(&files(&off)).unwrap();
        let tests: Vec<(&str, &str)> = s
            .tests
            .iter()
            .map(|t| (t.binary.as_str(), t.name.as_str()))
            .collect();
        assert_eq!(tests, [("p", "tests::t"), ("p::it", "i")]);
        // The gate's targets the same way.
        let g = tree(&[
            (
                "crates/g/Cargo.toml",
                "[package]\nname = \"g\"\nversion = \"0.0.0\"\n[lib]\ntest = false\n",
            ),
            ("crates/g/src/lib.rs", "pub fn x() {}\n"),
            ("crates/g/src/main.rs", "fn main() {}\n"),
        ]);
        let all: Vec<String> = scan(&g).unwrap().binaries.into_iter().collect();
        assert_eq!(all, ["g::bin/g"]);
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
pub fn todo_list() -> u8 { let todos = 1; todos }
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
        // A file nothing builds is still scanned (hatches that count anywhere).
        let t = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", "pub fn f() -> u8 { 1 }\n"),
            (
                "crates/demo/tests/fixtures/gen.rs",
                "#[mutants::skip]\nfn g() {}\n",
            ),
        ]);
        let s = scan(&t).unwrap();
        assert_eq!(kinds(&s), vec![("mutants::skip", "(file)".into())]);
        assert_eq!(s.hatches[0].file, "crates/demo/tests/fixtures/gen.rs");
        // Shipped code pasting it in with include! is refused outright.
        let inc = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            (
                "crates/demo/src/lib.rs",
                "pub fn f() -> u8 { include!(\"gen.rs\") }\n",
            ),
            ("crates/demo/src/gen.rs", "todo!()\n"),
        ]);
        assert!(scan(&inc).unwrap_err().starts_with(INCLUDE_IN_SHIPPED));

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
    fn source_outside_the_package_is_refused() {
        let with = |lib: &str| {
            tree(&[
                ("crates/demo/Cargo.toml", MANIFEST),
                ("crates/demo/src/lib.rs", lib),
                ("crates/demo/src/inner.rs", "pub fn ok() {}\n"),
            ])
        };
        for lib in [
            "#[path = \"../../../docs/x.rs\"]\nmod outside;\n",
            "#[path = \"../../other/x.rs\"]\nmod sibling;\n",
            "mod m { #[path = \"../../../../etc/x.rs\"] mod deep; }\n",
            "pub fn f() -> u8 { include!(\"../../../x.rs\") }\n",
            "pub fn f() -> u8 { include!(concat!(env!(\"OUT_DIR\"), \"/x.rs\")) }\n",
        ] {
            let e = scan(&with(lib)).unwrap_err();
            assert!(e.starts_with(OUT_OF_PACKAGE), "{lib}: {e}");
        }
        // Inside the package is fine...
        let lib = "#[path = \"inner.rs\"]\nmod renamed;\n";
        assert!(scan(&with(lib)).is_ok(), "{lib}");
        // ...except test code reading the package's own src/** (review-2 J-10.b).
        let lib = "#[test]\nfn f() {\n    include!(\"inner.rs\");\n}\n";
        assert!(
            scan(&with(lib))
                .unwrap_err()
                .starts_with(INCLUDE_OWN_SOURCE)
        );
        let target = tree(&[
            (
                "crates/demo/Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n[lib]\npath = \"../other/x.rs\"\n",
            ),
            ("crates/other/x.rs", "pub fn x() {}\n"),
        ]);
        assert!(scan(&target).unwrap_err().starts_with(OUT_OF_PACKAGE));
    }

    #[test]
    fn path_tricks_and_missing_modules_are_refused() {
        let with = |lib: &str| {
            tree(&[
                ("crates/demo/Cargo.toml", MANIFEST),
                ("crates/demo/src/lib.rs", lib),
                ("crates/demo/src/inner.rs", "pub fn ok() {}\n"),
                ("crates/demo/tests/data.txt", "x\n"),
            ])
        };
        for lib in [
            // (a) path inside cfg_attr: the scan cannot evaluate the cfg.
            "#[cfg_attr(all(), path = \"../../../extra/more.rs\")]\nmod more;\n",
            "#[cfg_attr(unix, path = \"inner.rs\")]\nmod inner;\n",
            // (b) absolute or non-plain paths, and `..` past the root.
            "#[path = \"/src/extra/abs.rs\"]\nmod abs;\n",
            "#[path = \"..\\\\..\\\\x.rs\"]\nmod win;\n",
            "#[path = \"C:/x.rs\"]\nmod drive;\n",
            "#[path = \"../../../../../../x.rs\"]\nmod up;\n",
            "pub fn f() -> u8 { include!(\"/etc/x.rs\") }\n",
            // (b) a module file that is not in the tree.
            "mod missing;\n",
            // include_str!/include_bytes! outside the package (not shared data).
            "pub fn f() -> &'static str { include_str!(\"../../other/notes.txt\") }\n",
            "pub fn f() -> &'static [u8] { include_bytes!(\"../../../docs/x.bin\") }\n",
            // include! (code) of shared data is still refused.
            "pub fn f() -> u8 { include!(\"../../../locks/x.rs\") }\n",
        ] {
            let e = scan(&with(lib)).unwrap_err();
            assert!(e.starts_with(OUT_OF_PACKAGE), "{lib}: {e}");
        }
        for lib in [
            "mod inner;\npub fn f() -> &'static str { include_str!(\"../tests/data.txt\") }\n",
            "mod inner;\npub fn f() -> &'static str { include_str!(\"../../../locks/tests.lock\") }\n",
            "mod inner;\npub fn f() -> &'static str { include_str!(\"../../../privacy/canaries.txt\") }\n",
        ] {
            assert!(scan(&with(lib)).is_ok(), "{lib}");
        }
    }

    #[test]
    fn macros_inside_attribute_arguments_are_scanned() {
        let with = |lib: &str| {
            tree(&[
                ("crates/demo/Cargo.toml", MANIFEST),
                ("crates/demo/src/lib.rs", lib),
            ])
        };
        let s = scan(&with(
            "#[doc = stringify!(todo!())]\npub fn a() {}\n#[my_attr(unimplemented!())]\npub fn b() {}\n",
        ))
        .unwrap();
        assert_eq!(
            kinds(&s),
            vec![("todo!", "a".into()), ("unimplemented!", "b".into())]
        );
        let e = scan(&with(
            "#[doc = include_str!(\"../../../docs/x.md\")]\npub fn a() {}\n",
        ))
        .unwrap_err();
        assert!(e.starts_with(OUT_OF_PACKAGE), "{e}");
    }

    #[test]
    fn unreached_rust_files_are_refused() {
        let t = |extra: &[(&str, &str)]| {
            let mut f = vec![
                ("crates/demo/Cargo.toml", MANIFEST),
                ("crates/demo/src/lib.rs", "pub fn a() {}\n"),
            ];
            f.extend_from_slice(extra);
            scan(&tree(&f))
        };
        for (path, why) in [
            ("crates/demo/src/hidden.rs", "reached by no target"),
            ("crates/demo/build/more.rs", "reached by no target"),
            ("extra/more.rs", "outside every package"),
            ("crates/loose.rs", "outside every package"),
        ] {
            let e = t(&[(path, "pub fn x() { todo!() }\n")]).unwrap_err();
            assert!(
                e.starts_with(UNREACHED) && e.contains(path) && e.contains(why),
                "{e}"
            );
        }
        // Allowed: test fixtures, the listed experiments, and files include! pulls in.
        assert!(t(&[("crates/demo/tests/fixtures/sample.rs", "fn x() {}\n")]).is_ok());
        assert!(t(&[("experiments/e8/kani_toy.rs", "fn x() {}\n")]).is_ok());
        assert!(t(&[("experiments/e8/other.rs", "fn x() {}\n")]).is_err());
        // (Test code may include only files outside the package's src/**.)
        let inc = tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", "pub fn a() {}\n"),
            (
                "crates/demo/tests/it.rs",
                "#[test]\nfn t() {\n    let _: u8 = include!(\"data/gen.rs\");\n}\n",
            ),
            ("crates/demo/tests/data/gen.rs", "1\n"),
        ]);
        assert!(scan(&inc).is_ok());
    }

    #[test]
    fn paths_at_any_depth_are_checked() {
        let with = |lib: &str| {
            tree(&[
                ("crates/demo/Cargo.toml", MANIFEST),
                ("crates/demo/src/lib.rs", lib),
            ])
        };
        for lib in [
            // (c) a module declared inside a fn body.
            "pub fn f() {\n    #[path = \"../../../extra/more.rs\"]\n    mod m;\n}\n",
            // (d) inside a macro_rules! body, literal or metavariable.
            "macro_rules! m { () => { #[path = \"../../../extra/more.rs\"] mod more; }; }\nm!();\n",
            "macro_rules! m { ($p:literal) => { #[path = $p] mod more; }; }\nm!(\"x.rs\");\n",
        ] {
            let e = scan(&with(lib)).unwrap_err();
            assert!(e.starts_with(OUT_OF_PACKAGE), "{lib}: {e}");
        }
    }

    const FIXTURE: &str = "crates/demo/tests/fixtures/x.rs";

    fn laundered(lib: &str) -> Result<Scan, String> {
        scan(&tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", lib),
            (FIXTURE, "pub fn g() -> u32 {\n    todo!()\n}\n"),
        ]))
    }

    fn todo_in_fixture(s: &Scan) -> bool {
        s.hatches
            .iter()
            .any(|h| h.kind == Hatch::Todo && h.file == FIXTURE)
    }

    #[test]
    fn fixture_laundering_through_unwalked_paths_is_refused() {
        // A `#[path]` the module walk does not follow, at any depth: refused
        // even when it resolves inside the package (here to a test fixture).
        for lib in [
            "pub fn f() -> u32 {\n    #[path = \"../tests/fixtures/x.rs\"]\n    mod m;\n    m::g()\n}\n",
            "macro_rules! l { () => { #[path = \"../tests/fixtures/x.rs\"] mod m; }; }\nl!();\npub fn f() -> u32 { m::g() }\n",
            "pub const C: u32 = { #[path = \"../tests/fixtures/x.rs\"] mod m; 1 };\n",
            "#[path = \"../tests\"]\npub mod t {\n    #[path = \"fixtures/x.rs\"]\n    pub mod m;\n}\n",
        ] {
            let e = laundered(lib).unwrap_err();
            assert!(
                e.starts_with(OUT_OF_PACKAGE) && e.contains("module walk does not follow"),
                "{lib}: {e}"
            );
        }
    }

    #[test]
    fn fixtures_reached_from_shipped_code_are_shipped_code() {
        for lib in [
            // A plain #[path] module the walk follows.
            "#[path = \"../tests/fixtures/x.rs\"]\npub mod m;\n",
            // First reached from test code, then from shipped code.
            "#[cfg(test)]\n#[path = \"../tests/fixtures/x.rs\"]\nmod a;\n#[path = \"../tests/fixtures/x.rs\"]\npub mod b;\n",
        ] {
            let s = laundered(lib).unwrap();
            assert!(s.shipped.contains(FIXTURE), "{lib}");
            assert!(todo_in_fixture(&s), "{lib}: {:?}", kinds(&s));
        }
        // An include!d file is compiled but never walked: a `path` in it is refused.
        let e = scan(&tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            (
                "crates/demo/src/lib.rs",
                "pub fn a() {}\n#[cfg(test)]\nmod t {\n    include!(\"../tests/fixtures/a.rs\");\n}\n",
            ),
            (
                "crates/demo/tests/fixtures/a.rs",
                "#[path = \"x.rs\"]\npub mod x;\n",
            ),
            (FIXTURE, "pub fn g() -> u32 { 1 }\n"),
        ]))
        .unwrap_err();
        assert!(e.contains("module walk does not follow"), "{e}");
    }

    #[test]
    fn shipped_code_may_not_include_source() {
        for lib in [
            // In a shipped module, in a fn body, in a macro_rules! body.
            "pub mod m {\n    include!(\"../tests/fixtures/x.rs\");\n}\n",
            "pub fn f() -> u32 {\n    include!(\"../tests/fixtures/x.rs\");\n    1\n}\n",
            "macro_rules! l { () => { include!(\"../tests/fixtures/x.rs\"); }; }\nl!();\n",
            // Once in test code and once in shipped code: still shipped.
            "pub mod m {\n    include!(\"../tests/fixtures/x.rs\");\n}\n#[cfg(test)]\nmod tests {\n    include!(\"../tests/fixtures/x.rs\");\n}\n",
        ] {
            let e = laundered(lib).unwrap_err();
            assert!(
                e.starts_with(INCLUDE_IN_SHIPPED) && e.contains(FIXTURE),
                "{lib}: {e}"
            );
        }
        // Data inclusion stays allowed in shipped code.
        let s = laundered(
            "pub fn f() -> &'static str {\n    include_str!(\"../tests/fixtures/x.rs\")\n}\n",
        )
        .unwrap();
        assert!(!s.shipped.contains(FIXTURE) && !todo_in_fixture(&s));
    }

    #[test]
    fn macro_aliases_are_refused_in_shipped_and_test_code() {
        for lib in [
            "use core::include as inc;\npub mod c {\n    super::inc!(\"../tests/fixtures/x.rs\");\n}\n",
            "use std::{todo as t};\npub fn f() -> u32 {\n    t!()\n}\n",
            "pub use core::include;\n",
            "pub use core::{include_str as s, unimplemented};\n",
            "macro_rules! call { ($m:ident) => { $m!() }; }\npub fn f() -> u32 {\n    call!(todo)\n}\n",
            // Test code too.
            "pub fn a() {}\n#[cfg(test)]\nmod tests {\n    use core::todo as later;\n}\n",
            // Any identifier with the name, a local variable included.
            "pub fn f() -> u8 {\n    let todo = 1;\n    todo\n}\n",
        ] {
            let e = laundered(lib).unwrap_err();
            assert!(e.starts_with(MACRO_ALIAS), "{lib}: {e}");
        }
        // In a file nothing builds, too.
        let e = scan(&tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", "pub fn a() {}\n"),
            (FIXTURE, "use core::todo as t;\n"),
        ]))
        .unwrap_err();
        assert!(e.starts_with(MACRO_ALIAS) && e.contains(FIXTURE), "{e}");
        // The words in strings, comments and doc text, and direct calls, are fine.
        let ok = "//! Does not include todo or unimplemented work.\n/// todo: include_bytes later\n#[doc = \"include\"]\npub fn f() -> &'static str {\n    // unimplemented, todo\n    /* include_str */\n    \"include todo unimplemented\"\n}\npub fn g() -> &'static str {\n    include_str!(\"../tests/fixtures/x.rs\")\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        let _ = || -> u8 { core::todo!() };\n    }\n}\n";
        assert!(laundered(ok).is_ok(), "{:?}", laundered(ok).err());
    }

    #[test]
    fn include_chain_through_a_test_target_is_refused_and_shipped() {
        // Two hops: the lib includes tests/it.rs (a test target, walked as
        // test code), which includes fixtures/y.rs.
        let y = "crates/demo/tests/fixtures/y.rs";
        let files = [
            ("crates/demo/Cargo.toml", MANIFEST),
            (
                "crates/demo/src/lib.rs",
                "pub mod c {\n    include!(\"../tests/it.rs\");\n}\n",
            ),
            ("crates/demo/tests/it.rs", "include!(\"fixtures/y.rs\");\n"),
            (
                y,
                "#[allow(dead_code)]\npub fn g() -> u32 {\n    todo!()\n}\n",
            ),
        ];
        let e = scan(&tree(&files)).unwrap_err();
        assert!(
            e.starts_with(INCLUDE_IN_SHIPPED)
                && e.contains("crates/demo/src/lib.rs -> crates/demo/tests/it.rs")
                && e.contains("2 file(s) built as shipped code"),
            "{e}"
        );
        // The closure behind the rule: both hops are shipped.
        let edges: BTreeMap<&str, Vec<String>> = [
            ("crates/demo/tests/it.rs", vec![y.to_string()]),
            (y, vec![]),
        ]
        .into();
        let c = include_closure(["crates/demo/tests/it.rs".to_string()], &|f| {
            Ok(edges.get(f).cloned().unwrap_or_default())
        })
        .unwrap();
        assert_eq!(
            c.into_iter().collect::<Vec<_>>(),
            vec!["crates/demo/tests/fixtures/y.rs", "crates/demo/tests/it.rs"]
        );
    }

    #[test]
    fn fixtures_only_test_code_includes_stay_test_code() {
        for lib in [
            "pub fn a() {}\n#[cfg(test)]\nmod tests {\n    include!(\"../tests/fixtures/x.rs\");\n}\n",
            "pub fn a() {}\n#[test]\nfn t() {\n    include!(\"../tests/fixtures/x.rs\");\n}\n",
        ] {
            let s = laundered(lib).unwrap();
            assert!(!s.shipped.contains(FIXTURE), "{lib}");
            assert!(!todo_in_fixture(&s), "{lib}");
            assert!(s.test_code.contains_key(FIXTURE), "{lib}");
        }
        // Test code including a test file that includes another: all test code.
        let s = scan(&tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", "pub fn a() {}\n"),
            ("crates/demo/tests/it.rs", "include!(\"fixtures/x.rs\");\n"),
            (FIXTURE, "pub fn g() -> u32 {\n    todo!()\n}\n"),
        ]))
        .unwrap();
        assert!(!s.shipped.contains(FIXTURE) && !todo_in_fixture(&s));
        assert!(s.test_code.contains_key(FIXTURE));
        // Built by nothing: data, classified by its path.
        let s = laundered("pub fn a() {}\n").unwrap();
        assert!(!s.shipped.contains(FIXTURE) && !todo_in_fixture(&s));
    }

    #[test]
    fn divergent_cfg_code_counts_as_test_code() {
        let lib = "pub fn a() -> u8 { 1 }\n#[cfg(any(test, feature = \"x\"))]\npub mod helpers {\n    pub fn h() -> u8 { 1 }\n}\n";
        let fp = |l: &str| {
            scan(&tree(&[
                ("crates/demo/Cargo.toml", MANIFEST),
                ("crates/demo/src/lib.rs", l),
            ]))
            .unwrap()
            .test_code
            .get("crates/demo/src/lib.rs")
            .cloned()
        };
        let base = fp(lib).expect("divergent code recorded");
        assert_ne!(
            fp(&lib.replace("pub fn h() -> u8 { 1 }", "pub fn h() -> u8 { 2 }")),
            Some(base)
        );
    }

    #[test]
    fn test_code_fingerprint_covers_helpers_not_shipped_code() {
        let lib = "pub fn a() -> u8 { 1 }\n#[cfg(test)]\nmod tests {\n    fn helper() -> u8 { 1 }\n    #[test]\n    fn t() { assert_eq!(super::a(), helper()); }\n}\n";
        let fp = |l: &str| {
            scan(&tree(&[
                ("crates/demo/Cargo.toml", MANIFEST),
                ("crates/demo/src/lib.rs", l),
            ]))
            .unwrap()
            .test_code
            .get("crates/demo/src/lib.rs")
            .cloned()
        };
        let base = fp(lib).expect("test code recorded");
        assert_ne!(
            fp(&lib.replace("fn helper() -> u8 { 1 }", "fn helper() -> u8 { 2 }")),
            Some(base.clone())
        );
        assert_eq!(
            fp(&lib.replace("pub fn a() -> u8 { 1 }", "pub fn a() -> u8 { 3 }")),
            Some(base)
        );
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

    /// D-147: the product root is read like `crates/`, with the root
    /// manifest and the product's test-attribute list; look-alike
    /// directories are not.
    #[test]
    fn from_git_reads_the_product_root_the_root_manifest_and_the_list() {
        let r = Repo::new("product");
        let b = r.blob(b"fn x() {}\n");
        let t = r.tree(&[
            ("100644", &b, "Cargo.toml"),
            ("100644", &b, "Cargo.lock"),
            ("100644", &b, "deny.toml"),
            ("100644", &b, "flynnos/Cargo.toml"),
            ("100644", &b, "flynnos/Cargo.lock"),
            ("100644", &b, "flynnos/crates/nav/Cargo.toml"),
            ("100644", &b, "flynnos/crates/nav/src/lib.rs"),
            ("100644", &b, "flynnos/crates/nav/README.md"),
            ("100644", &b, "flynnos/crates/nav/Cargo.lock"),
            ("100644", &b, "flynnos/supply-chain/exemptions.toml"),
            ("100644", &b, "flynnosx/Cargo.toml"),
            ("100644", &b, "flynnos-evil/src/lib.rs"),
            ("100644", &b, "docs/flynnos/Cargo.toml"),
            ("100644", &b, "locks/product/test-attributes"),
            ("100644", &b, "locks/product/deny.toml"),
            ("100644", &b, "locks/product/vet/Cargo.toml"),
            ("100644", &b, "product/test-attributes"),
        ]);
        let tree = Tree::from_git(&r.git_dir(), &t).unwrap();
        let got: Vec<&str> = tree.files.keys().map(String::as_str).collect();
        assert_eq!(
            got,
            vec![
                "Cargo.toml",
                "flynnos/Cargo.lock",
                "flynnos/Cargo.toml",
                "flynnos/crates/nav/Cargo.toml",
                "flynnos/crates/nav/src/lib.rs",
                "locks/product/test-attributes",
                "locks/product/vet/Cargo.toml",
            ]
        );
        let oids: Vec<&str> = tree.oids.keys().map(String::as_str).collect();
        assert_eq!(
            oids,
            vec![
                "flynnos/Cargo.lock",
                "flynnos/Cargo.toml",
                "flynnos/crates/nav/Cargo.lock",
                "flynnos/crates/nav/Cargo.toml",
                "flynnos/crates/nav/README.md",
                "flynnos/crates/nav/src/lib.rs",
                "flynnos/supply-chain/exemptions.toml",
            ]
        );
        let rs: Vec<&str> = tree.rs_paths.iter().map(String::as_str).collect();
        assert_eq!(
            rs,
            vec!["flynnos-evil/src/lib.rs", "flynnos/crates/nav/src/lib.rs"]
        );
    }

    #[test]
    fn from_git_refuses_symlinks_and_submodules_under_the_product_root() {
        let r = Repo::new("product-links");
        let b = r.blob(b"fn x() {}\n");
        let target = r.blob(b"../../crates/xtask");
        let refused = |entries: &[(&str, &str, &str)]| {
            let t = r.tree(entries);
            let e = Tree::from_git(&r.git_dir(), &t).err();
            r.git(&["rm", "-q", "--cached", "-r", "."]);
            e
        };
        assert_eq!(
            refused(&[("120000", &target, "flynnos/crates/gate")]).unwrap(),
            "flynnos/crates/gate: symlink or submodule under flynnos/ (mode 120000); refused"
        );
        assert_eq!(
            refused(&[("160000", &b, "flynnos/vendor")]).unwrap(),
            "flynnos/vendor: symlink or submodule under flynnos/ (mode 160000); refused"
        );
        assert_eq!(
            refused(&[("120000", &target, "crates/v/link")]).unwrap(),
            "crates/v/link: symlink or submodule under crates/ (mode 120000); refused"
        );
        // A look-alike directory and the bare name are not the product root.
        assert!(refused(&[("120000", &target, "flynnosx/link")]).is_none());
        assert!(refused(&[("120000", &target, "flynnos")]).is_none());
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
            oids: Default::default(),
            rs_paths: Default::default(),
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
        // weird.rs is only a decoy for a path-like doc attribute that must not
        // be followed; no target reaches it, so it is taken out of the
        // unreached-source set to keep this test about module resolution.
        let mut t = t;
        t.rs_paths.remove("crates/demo/src/weird.rs");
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
        let refused = |lib: &str| {
            scan(&tree(&[
                ("crates/demo/Cargo.toml", MANIFEST),
                ("crates/demo/src/lib.rs", lib),
            ]))
            .unwrap_err()
        };
        // Any use of the names other than a direct `name!` call (re-export,
        // alias, path, plain identifier) is refused as a macro alias.
        for lib in [
            "pub use core::todo;",
            "pub use std::unimplemented;",
            "pub use a::b::c::todo as t;",
            "pub fn f() -> u8 { let todo = 1; todo }",
            "pub fn f() -> u8 { let unimplemented = 1; unimplemented }",
            "pub fn f(todo: u8) -> u8 { todo + 1 }",
        ] {
            let e = refused(lib);
            assert!(e.starts_with("macro-alias:"), "{lib}: {e}");
        }
        assert_eq!(
            kinds_of("pub fn f() { unimplemented!() }"),
            vec!["unimplemented!"]
        );
        assert_eq!(kinds_of("pub fn f() { todo!() }"), vec!["todo!"]);
    }

    // ---- D-099: early exits, linker hooks, assembly ----

    #[test]
    fn early_exits_are_found_in_shipped_and_test_code() {
        let ee = |src: &str| {
            kinds_of(src)
                .into_iter()
                .filter(|k| matches!(*k, "early-exit" | "linker-hook" | "asm"))
                .collect::<Vec<_>>()
        };
        for src in [
            "pub fn f() { std::process::exit(0) }",
            "pub fn f() { process::exit(0) }",
            "pub fn f() -> ! { std::process::abort() }",
            "pub fn f() { unsafe { libc::_exit(0) } }",
            "pub fn f() { unsafe { libc::atexit(g) }; }",
            "pub fn f() { let _ = std::os::unix::process::CommandExt::exec(&mut c); }",
            "pub fn f(c: &mut Command) { let _ = c.exec(); }",
            "pub fn f() { unsafe { libc::syscall(60, 0) }; }",
            // Review-final F2: an extern block that declares one, a call
            // through a turbofish, dynamic symbol lookups.
            "unsafe extern \"C\" { fn _exit(c: i32) -> !; }",
            "extern \"C\" { pub fn kill(p: i32, s: i32) -> i32; }",
            "pub fn f() { std::process::exit::<>(0) }",
            "pub fn f(h: H) { let _ = unsafe { libc::dlsym(h, c\"exit\".as_ptr()) }; }",
            "pub fn f() { let _ = libloading::Library::new(\"x\"); }",
            // Test code too: a test that exits 0 before its asserts.
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        std::process::exit(0);\n    }\n}\n",
        ] {
            assert_eq!(ee(src), vec!["early-exit"], "{src}");
        }
        for src in [
            "#[no_mangle] pub extern \"C\" fn f() {}",
            "#[unsafe(no_mangle)] pub extern \"C\" fn f() {}",
            "#[unsafe(export_name = \"main\")] pub extern \"C\" fn f() {}",
            "#[used]\n#[unsafe(link_section = \".init_array\")]\nstatic S: u8 = 0;",
            "#[cfg_attr(unix, used)] static S: u8 = 0;",
            "unsafe extern \"C\" { #[link_name = \"exit\"] fn bye(c: i32); }",
        ] {
            let k = ee(src);
            assert!(
                !k.is_empty() && k.iter().all(|x| *x == "linker-hook"),
                "{src}: {k:?}"
            );
        }
        for src in [
            "pub fn f() { unsafe { core::arch::asm!(\"nop\") } }",
            "std::arch::global_asm!(\"nop\");",
            "macro_rules! m { () => { asm!(\"nop\") }; }",
        ] {
            assert_eq!(ee(src), vec!["asm"], "{src}");
        }
        // Not early exits: fields, locals, methods named exit, declarations,
        // strings, comments, and other names.
        for src in [
            "pub struct R { pub exit: i32 }\npub fn f(r: &R) -> i32 { r.exit }",
            "pub fn f(exit: i32) -> i32 { let e = exit; e }",
            "pub fn f(h: &H) { h.abort(); h.exit(); }",
            "pub fn exit() {}\npub fn abort(x: u8) -> u8 { x }",
            "pub fn f() -> &'static str { \"std::process::exit(0)\" } // process::exit(0)",
            "pub fn f() -> ExitCode { ExitCode::SUCCESS }",
            "pub fn exec(x: u8) -> u8 { x }\npub fn g() -> u8 { exec(1) }",
            "#[allow(unused)] pub fn f() {}",
            // Review-final F2: foreign blocks without an exit, extern fns.
            "unsafe extern \"C\" { fn strlen(p: *const u8) -> usize; }",
            // Judge round 1: a module named like one, a parameter named
            // like one, a parenthesised group after `extern` in a macro.
            "mod exit { pub fn helper() {} }\npub fn f() { exit::helper(); }",
            "unsafe extern \"C\" { fn set(kill: i32); }",
            "m! { extern (_exit) }",
            "pub extern \"C\" fn cb() {}",
            "extern crate alloc;",
        ] {
            assert!(ee(src).is_empty(), "{src}: {:?}", ee(src));
        }
        // An extern-declared exit called through a turbofish: the block and
        // the call are both hatches.
        assert_eq!(
            ee(
                "unsafe extern \"C\" { fn exit(c: i32) -> !; }\npub fn f() { unsafe { exit::<>(0) } }"
            ),
            vec!["early-exit", "early-exit"]
        );
    }

    #[test]
    fn early_exit_aliases_are_refused() {
        let refused = |lib: &str| {
            scan(&tree(&[
                ("crates/demo/Cargo.toml", MANIFEST),
                ("crates/demo/src/lib.rs", lib),
            ]))
            .unwrap_err()
        };
        for lib in [
            "use std::process::exit as quit;\npub fn f() { quit(0) }",
            "use std::process::{self, exit as quit};\npub fn f() { quit(0) }",
            "pub use libc::_exit as bye;",
            "use core::arch::asm as a;",
            "pub fn f() { let q = std::process::exit; q(0) }",
            "pub static Q: fn(i32) -> ! = std::process::exit;",
            "pub fn f(v: Option<i32>) { v.map(std::process::exit); }",
            "pub fn f() { let e = std::os::unix::process::CommandExt::exec; }",
            "#[cfg(test)]\nmod tests {\n    use std::process::exit as done;\n}\n",
            // Review-final F2: the review's PoC (a glob import, then exit
            // taken as a bare value), any glob import of a module with exit
            // functions, an import by the bare name (a later bare value
            // would be neither pathed nor a call), and a bare value of an
            // extern-declared exit.
            "#[cfg(test)]\nmod tests {\n    use std::process::*;\n    fn settle() { let leave = exit; leave(0); }\n}\n",
            "use std::process::*;\npub fn f() { exit(0) }",
            "use libc::*;",
            "use std::{fs, process::*};",
            "pub use nix::unistd::*;",
            "use std::process::exit;\npub fn f() { exit(0) }",
            "pub use std::process::{abort, exit};",
            "use libc::{_exit};",
            "unsafe extern \"C\" { fn exit(c: i32) -> !; }\npub fn f() { let leave = exit; unsafe { leave(0) } }",
            "unsafe extern \"C\" { fn kill(p: i32, s: i32) -> i32; }\npub fn f() -> unsafe extern \"C\" fn(i32, i32) -> i32 { kill }",
            // Judge round 1: a pathed value that continues as a path.
            "pub fn f() { let q = std::process::exit::x; }",
        ] {
            let e = refused(lib);
            assert!(e.starts_with(EARLY_EXIT_ALIAS), "{lib}: {e}");
        }
        // Calls by path keep every call visible: allowed (the calls are
        // early-exit hatches). Locals and fields named like an exit
        // function, and other glob imports, are not aliases.
        for lib in [
            "use std::process;\npub fn f() { process::exit(0) }",
            "use std::process::{Command, Stdio};",
            "pub mod m { pub fn g() {} }\nuse m::*;",
            "pub fn f(exit: i32) -> i32 { let e = exit; e }",
            "pub struct R { pub exit: i32 }\npub fn f(exit: i32) -> R { R { exit } }",
            // Judge round 1: an extern-declared name as a field, a method, a
            // field name, a macro, a lifetime or a macro variable.
            "unsafe extern \"C\" { fn exit(c: i32) -> !; }\npub fn f(s: &S) -> u8 { s.exit }",
            "unsafe extern \"C\" { fn exit(c: i32) -> !; }\npub fn f(s: &S) { s.exit(); }",
            "unsafe extern \"C\" { fn exit(c: i32) -> !; }\npub fn f() -> S { S { exit: 1 } }",
            "unsafe extern \"C\" { fn exit(c: i32) -> !; }\npub fn f() { exit!(); }",
            "unsafe extern \"C\" { fn exit(c: i32) -> !; }\npub fn f<'exit>(x: &'exit u8) {}",
            "unsafe extern \"C\" { fn exit(c: i32) -> !; }\nmacro_rules! m { ($exit:expr) => { $exit }; }",
        ] {
            assert!(
                scan(&tree(&[
                    ("crates/demo/Cargo.toml", MANIFEST),
                    ("crates/demo/src/lib.rs", lib),
                ]))
                .is_ok(),
                "{lib}"
            );
        }
        // Also in a file no target reaches.
        let e = scan(&tree(&[
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", "pub fn f() {}"),
            (
                "crates/demo/tests/fixtures/orphan.rs",
                "use std::process::exit as q;",
            ),
        ]))
        .unwrap_err();
        assert!(e.starts_with(EARLY_EXIT_ALIAS), "{e}");
        assert!(Hatch::EarlyExit.is_early_exit() && Hatch::Asm.is_early_exit());
        assert!(Hatch::LinkerHook.is_early_exit() && !Hatch::Todo.is_early_exit());
        for h in Hatch::ALL {
            assert_eq!(Hatch::parse(h.label()), Some(h));
        }
    }

    /// R7 (review-final F3): test code that reads its own package's
    /// `src/` at run time is a hatch (`own-source`, a FLYNN card); paths of
    /// other packages, temp trees and shipped code are not.
    #[test]
    fn test_code_reading_its_own_source_is_a_hatch() {
        let own = |body: &str| {
            kinds_of(&format!(
                "pub fn add(a: u8) -> u8 {{ a }}\n#[cfg(test)]\nmod tests {{\n    #[test]\n    fn t() {{\n        {body}\n    }}\n}}\n"
            ))
            .contains(&"own-source")
        };
        for body in [
            // The review's oracle: compare the source with a held copy.
            "let s = std::fs::read_to_string(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/lib.rs\")).unwrap();",
            "let s = std::fs::read(\"src/lib.rs\");",
            "let s = std::fs::read_to_string(\"./src/lib.rs\");",
            "let d = std::fs::read_dir(\"src\");",
            "let p = std::path::Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"src\").join(\"lib.rs\");",
            "let p = format!(\"{}/src/lib.rs\", env!(\"CARGO_MANIFEST_DIR\"));",
            "let p = std::env::var(\"CARGO_MANIFEST_DIR\").unwrap() + \"/src/lib.rs\";",
            "let s = std::fs::read(\"../../crates/demo/src/lib.rs\");",
            "let r = std::path::Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"../..\"); let s = std::fs::read(r.join(\"crates/demo/src/lib.rs\"));",
            "let s = std::fs::read(std::path::Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"../..\").join(file!()));",
            "let s = std::fs::File::open(b\"src/lib.rs\");",
        ] {
            assert!(own(body), "{body}");
        }
        for body in [
            // Other packages' sources, data next to the package, temp trees.
            "let r = std::path::Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"../..\"); let s = std::fs::read(r.join(\"crates/other/src/x.rs\"));",
            "let s = std::fs::read(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/tests/fixtures/a.txt\"));",
            "let d = tmp(); std::fs::create_dir_all(d.join(\"src\")).unwrap(); std::fs::write(d.join(\"src/lib.rs\"), \"\").unwrap();",
            "let t = [(\"crates/x/src/lib.rs\", \"\")];",
            "assert_eq!(add(1), 1, \"{}\", file!());",
        ] {
            assert!(!own(body), "{body}");
        }
        // Shipped code is not test code: no hatch.
        assert!(
            !kinds_of("pub fn f() -> Vec<u8> { std::fs::read(\"src/lib.rs\").unwrap() }")
                .contains(&"own-source")
        );
        // An unlisted one is refused under its own rule.
        let r = crate::escapes::check(
            Some(&Default::default()),
            Some(&Default::default()),
            &[HatchHit {
                kind: Hatch::OwnSource,
                file: "crates/demo/src/lib.rs".into(),
                item: "tests::t".into(),
                hash: "0123456789abcdef".into(),
            }],
        );
        assert!(
            r.errors.len() == 1 && r.errors[0].starts_with(crate::escapes::OWN_SOURCE),
            "{:?}",
            r.errors
        );
        assert!(!Hatch::OwnSource.is_early_exit());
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
            oids: Default::default(),
            rs_paths: Default::default(),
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
        // Rust files outside crates/ are never read (the git tree reader only
        // loads crates/ and locks/*.lock), but the unreached-source rule
        // refuses them: no target of any package reaches them.
        let e = scan(&t).unwrap_err();
        assert!(e.contains("unreached-source: 2 Rust file(s)"), "{e}");
        assert!(e.contains("locks/x.rs (outside every package)"), "{e}");
        assert!(e.contains("other/x.rs (outside every package)"), "{e}");
        assert!(!e.contains("notes.txt") && !e.contains("lib.rs"), "{e}");
        let mut t = t;
        t.rs_paths.retain(|p| p.starts_with("crates/"));
        let s = scan(&t).unwrap();
        assert!(s.hatches.is_empty(), "{:?}", s.hatches);
        // A Rust file in no package at all is refused as unreached...
        let t = tree(&[("crates/loose/x.rs", "todo!()\n")]);
        let e = scan(&t).unwrap_err();
        assert!(
            e.contains("crates/loose/x.rs (outside every package)"),
            "{e}"
        );
        // ...and, when only the file contents are scanned, still read as shipped code.
        let mut t = t;
        t.rs_paths.clear();
        let s = scan(&t).unwrap();
        assert_eq!(kinds(&s), vec![("todo!", "(file)".into())]);
        assert_eq!(s.hatches[0].file, "crates/loose/x.rs");
    }

    #[test]
    fn attribute_arguments_are_scanned_for_hatches_and_the_body_too() {
        // The bundle now scans macro calls in attribute arguments (an
        // attribute macro can expand them into code); the body is scanned as well.
        assert_eq!(kinds_of("#[foo(todo!())] fn f() {}"), vec!["todo!"]);
        assert_eq!(
            kinds_of("#[foo(unimplemented!(), cfg!(test))] fn f() {}"),
            vec!["unimplemented!", "cfg-test-divergence"]
        );
        assert_eq!(
            kinds_of("#[foo(todo!())] fn f() { unimplemented!() }"),
            vec!["todo!", "unimplemented!"],
            "the body is still scanned"
        );
    }

    fn demo_tree(files: &[(&str, &str)]) -> Result<Scan, String> {
        let mut v = vec![("crates/demo/Cargo.toml", MANIFEST)];
        v.extend_from_slice(files);
        scan(&tree(&v))
    }

    /// R7 (review-2 J-10.c): `todo!()` moved into `include!("api.inc")`
    /// escaped every source rule (only `.rs` files are read): refused.
    #[test]
    fn include_of_a_non_rust_file_is_refused() {
        let e = demo_tree(&[
            (
                "crates/demo/src/lib.rs",
                "pub fn f() -> u8 { include!(\"api.inc\") }\n",
            ),
            ("crates/demo/src/api.inc", "todo!()\n"),
        ])
        .unwrap_err();
        assert!(e.starts_with(INCLUDE_NON_RS), "{e}");
        // An included `.rs` file in shipped code is refused too, by main's
        // include-in-shipped rule.
        let e = demo_tree(&[
            (
                "crates/demo/src/lib.rs",
                "pub fn f() -> u8 { include!(\"gen.rs\") }\n",
            ),
            ("crates/demo/src/gen.rs", "1\n"),
        ])
        .unwrap_err();
        assert!(e.starts_with(INCLUDE_IN_SHIPPED), "{e}");
    }

    /// R7 (review-2 J-10.b): a test that hashes `include_str!("lib.rs")`
    /// "catches" every mutant; test code may not read its own `src/**`.
    #[test]
    fn test_code_may_not_include_its_own_source() {
        for (path, text) in [
            (
                "crates/demo/src/lib.rs",
                "pub fn f() {}\n#[cfg(test)]\nmod t {\n    #[test]\n    fn h() { let _ = include_str!(\"lib.rs\"); }\n}\n",
            ),
            (
                "crates/demo/src/lib.rs",
                "pub fn f() {}\n#[test]\nfn h() { let _ = include_bytes!(\"../src/lib.rs\"); }\n",
            ),
            (
                "crates/demo/tests/it.rs",
                "#[test]\nfn h() { assert_eq!(include_str!(\"../src/lib.rs\").len(), 14); }\n",
            ),
        ] {
            let mut files = vec![(path, text)];
            if path != "crates/demo/src/lib.rs" {
                files.push(("crates/demo/src/lib.rs", "pub fn f() {}\n"));
            }
            let e = demo_tree(&files).unwrap_err();
            assert!(e.starts_with(INCLUDE_OWN_SOURCE), "{path}: {e}");
        }
        // Fixtures and shared data are fine.
        assert!(
            demo_tree(&[
                ("crates/demo/src/lib.rs", "pub fn f() {}\n"),
                (
                    "crates/demo/tests/it.rs",
                    "#[test]\nfn h() { let _ = include_str!(\"fixtures/x.txt\"); }\n",
                ),
            ])
            .is_ok()
        );
    }

    /// R7 (review-2 J-10.e): `use std::{todo as later}; later!()`.
    #[test]
    fn a_stub_renamed_in_a_use_group_is_a_hatch() {
        let s = demo_tree(&[(
            "crates/demo/src/lib.rs",
            "use std::{todo as later};\npub fn f() -> u8 { later!() }\n",
        )])
        .unwrap_err();
        // main's macro-alias rule refuses the whole file first (stricter)...
        assert!(s.starts_with(MACRO_ALIAS), "{s}");
        // ...and behind it the hatch scan still sees the renamed stub.
        let hits = |src: &str| {
            let mut v = vec![];
            scan_tokens(&src.parse().unwrap(), false, &mut v);
            v
        };
        assert_eq!(hits("use std::{todo as later};"), vec![Hatch::Todo]);
        assert_eq!(
            hits("use core::{unimplemented as soon, convert};"),
            vec![Hatch::Unimplemented]
        );
        assert!(hits("use core::{convert as todo};").is_empty());
    }

    /// Units (mutants.rs rule 1): shipped fns with their body lines and
    /// fn-holding macros; never test code or `#[mutants::skip]`.
    #[test]
    fn units_of_shipped_code() {
        let s = demo_tree(&[
            (
                "crates/demo/src/lib.rs",
                "pub fn a() -> u8 {\n    1\n}\npub struct S;\nimpl S { fn new() -> Self { S } }\n\
                 trait T { fn d(&self) -> u8 { 2 } fn r(&self); }\n\
                 #[cfg(test)]\nmod tests { fn h() {} #[test] fn t() {} }\n\
                 keep! { fn w() {} }\n#[mutants::skip]\nfn s() { 1; }\n\
                 mod inner { pub fn i() {} }\npub fn g() -> u8 { 3 }\n",
            ),
            (
                "crates/demo/tests/it.rs",
                "fn helper() {}\n#[test]\nfn x() { helper() }\n",
            ),
        ])
        .unwrap();
        let got: Vec<(&str, &str, usize, usize)> = s
            .units
            .iter()
            .map(|u| (u.kind, u.label.as_str(), u.start, u.end))
            .collect();
        assert_eq!(
            got,
            vec![
                ("fn", "<impl S>::new", 5, 5),
                ("fn", "T::d", 6, 6),
                ("fn", "a", 1, 3),
                ("fn", "g", 13, 13),
                ("fn", "inner::i", 12, 12),
                ("macro", "(keep!)", 9, 9),
            ],
            "{:?}",
            s.units
        );
    }

    /// Units of one file, as the walker hands items to `collect_units`
    /// (every item but modules), with (kind, label, exempt).
    fn units_in(src: &str) -> Vec<(&'static str, String, bool)> {
        let f = syn::parse_file(src).unwrap();
        let mut out = vec![];
        for item in f.items.iter().filter(|i| !matches!(i, syn::Item::Mod(_))) {
            collect_units(std::slice::from_ref(item), "f.rs", &[], &mut out);
        }
        out.into_iter()
            .map(|u| (u.kind, u.label, u.exempt))
            .collect()
    }

    /// Judge round 1 (mutants): every item kind that can hold logic is a
    /// unit, and each of `#[cfg(test)]`, `#[test]` and `#[mutants::skip]`
    /// alone takes it out, at every level.
    #[test]
    fn collect_units_covers_every_item_kind_and_each_exclusion() {
        let body = "static S: u8 = f(); const C: u8 = f();\n\
                    impl X { fn m() {} const K: u8 = f(); keep! { fn w() {} } }\n\
                    trait T { fn d() {} const D: u8 = f(); keep! { fn v() {} } }\n\
                    keep! { fn top() {} }\nfn free() {}\n";
        let all: Vec<String> = units_in(body).into_iter().map(|u| u.1).collect();
        assert_eq!(
            all,
            [
                "S",
                "C",
                "<impl X>::m",
                "<impl X>::K",
                "<impl X>::(keep!)",
                "T::d",
                "T::D",
                "T::(keep!)",
                "(keep!)",
                "free"
            ]
        );
        for attr in ["#[cfg(test)]", "#[test]", "#[mutants::skip]"] {
            // On each item.
            let each = body
                .replace("static", &format!("{attr} static"))
                .replace("const C", &format!("{attr} const C"))
                .replace("fn m", &format!("{attr} fn m"))
                .replace("const K", &format!("{attr} const K"))
                .replace("keep! { fn w", &format!("{attr} keep! {{ fn w"))
                .replace("fn d", &format!("{attr} fn d"))
                .replace("const D", &format!("{attr} const D"))
                .replace("keep! { fn v", &format!("{attr} keep! {{ fn v"))
                .replace("keep! { fn top", &format!("{attr} keep! {{ fn top"))
                .replace("fn free", &format!("{attr} fn free"));
            assert!(units_in(&each).is_empty(), "{attr}: {:?}", units_in(&each));
            // On the impl and the trait as a whole.
            let whole = body
                .replace("impl X", &format!("{attr} impl X"))
                .replace("trait T", &format!("{attr} trait T"));
            let left: Vec<String> = units_in(&whole).into_iter().map(|u| u.1).collect();
            assert_eq!(left, ["S", "C", "(keep!)", "free"], "{attr}");
        }
        // Any other attribute leaves a unit in.
        let other = body.replace("fn free", "#[inline] fn free");
        assert_eq!(units_in(&other).len(), 10);
        // A skipped inline module (the walker's job): none of its units.
        let s = lib_scan(
            "#[mutants::skip]\nmod m { pub fn f() -> u8 { 1 } mod n { pub fn g() {} } }\npub fn h() {}\n",
        );
        let labels: Vec<&str> = s.units.iter().map(|u| u.label.as_str()).collect();
        assert_eq!(labels, ["h"]);
    }

    /// Judge round 1 (mutants): which initializers are plain (no unit) and
    /// which constructors are exempt, arm by arm.
    #[test]
    fn plain_initializers_and_exempt_constructors_arm_by_arm() {
        let plain = |e: &str| units_in(&format!("static X: T = {e};")).is_empty();
        for e in [
            "1",
            "A",
            "[1, A]",
            "(1, A)",
            "&A",
            "(A)",
            "1 as u8",
            "-1",
            "S { a: 1, ..D }",
        ] {
            assert!(plain(e), "{e}");
        }
        for e in [
            "<T as Tr>::X",
            "!A",
            "S { a: f() }",
            "S { a: 1, ..f() }",
            "[f()]",
            "&f()",
            "(f())",
            "f() as u8",
            "-f()",
        ] {
            assert!(!plain(e), "{e}");
        }
        let exempt = |b: &str| units_in(&format!("impl S {{ fn new() -> Self {{ {b} }} }}"))[0].2;
        for b in [
            "Self(1, 2)",
            "(1, A)",
            "S { a: A }",
            "T::new()",
            "T::default()",
            "A",
        ] {
            assert!(exempt(b), "{b}");
        }
        for b in [
            "<S as X>::Y",
            "(1, f())",
            "<T as D>::default()",
            "new()",
            "T::make()",
            "T::new(1)",
            "T::<U>::new()",
        ] {
            assert!(!exempt(b), "{b}");
        }
    }

    /// Judge round 1 (mutants): the attributes that make an item test code
    /// (the D-104 cover reads this).
    #[test]
    fn test_code_attributes() {
        for (a, want) in [
            ("#[cfg(test)]", true),
            ("#[cfg(not(test))]", true),
            ("#[cfg(any(test, unix))]", true),
            ("#[test]", true),
            ("#[tokio::test]", true),
            ("#[inline]", false),
            ("#[cfg(unix)]", false),
        ] {
            assert_eq!(is_test_code_attr(&fn_with(a).attrs[0]), want, "{a}");
        }
    }

    /// Judge round 1 (mutants): an attribute's group is read once and the
    /// token right after it is read too; a unit's columns are exact.
    #[test]
    fn attributes_are_read_once_and_columns_are_exact() {
        assert_eq!(hatches_of("#[cfg(x)] todo!();", false), ["todo!"]);
        assert_eq!(
            hatches_of("#[doc = stringify!(todo!())] fn f() {}", false),
            ["todo!"]
        );
        assert_eq!(
            hatches_of("#![allow(x)] unimplemented!()", false),
            ["allow", "unimplemented!"]
        );
        let s = lib_scan("pub fn a() -> u8 {\n    1\n}\n");
        assert_eq!((s.units[0].start_col, s.units[0].end_col), (18, 1));
    }

    // ---- token-level helpers ----

    fn toks(s: &str) -> TokenStream {
        s.parse().unwrap()
    }

    fn fn_with(src: &str) -> syn::ItemFn {
        syn::parse_str(&format!("{src} fn f() {{}}")).unwrap()
    }

    fn hatches_of(src: &str, in_test: bool) -> Vec<&'static str> {
        let mut out = vec![];
        scan_tokens(&toks(src), in_test, &mut out);
        out.iter().map(|h| h.label()).collect()
    }

    #[test]
    fn resolve_walks_dots_and_refuses_what_leaves_the_root() {
        let ok = |d: &str, r: &str| resolve(d, r);
        assert_eq!(ok("a/b", "c.rs"), Ok("a/b/c.rs".to_string()));
        assert_eq!(ok("a/b", "../c.rs"), Ok("a/c.rs".to_string()));
        assert_eq!(ok("a/b", "./c.rs"), Ok("a/b/c.rs".to_string()));
        assert_eq!(ok("a/b", "x//c.rs"), Ok("a/b/x/c.rs".to_string()));
        // A parent step that lands exactly on the root is fine; one more is not.
        assert_eq!(ok("a", "x/.."), Ok("a".to_string()));
        assert_eq!(ok("", "a/.."), Ok(String::new()));
        assert_eq!(ok("a", ".."), Ok(String::new()));
        for (d, r) in [
            ("a", "../.."),
            ("a", "../../.."),
            ("a", "./../.."),
            ("a", "x//../../.."),
            ("", ".."),
            ("a/b", "../../.."),
        ] {
            let e = resolve(d, r).unwrap_err();
            assert!(
                e.contains("absolute or not a plain relative path"),
                "{d} {r}: {e}"
            );
        }
        // Each of the four plain-path refusals fires on its own.
        for r in ["/etc/x.rs", "a\\b.rs", "c:x.rs", ""] {
            let e = resolve("a/b", r).unwrap_err();
            assert!(e.starts_with(&format!("{r:?}")), "{r:?}: {e}");
        }
    }

    #[test]
    fn hashes_are_stable_and_cover_the_tokens() {
        assert_eq!(hash_str(""), "e3b0c44298fc1c14");
        assert_eq!(hash_str("abc"), "ba7816bf8f01cfea");
        let a: syn::ItemFn = syn::parse_str("fn a() {}").unwrap();
        let b: syn::ItemFn = syn::parse_str("fn b() {}").unwrap();
        assert_eq!(hash_tokens(&a), hash_str("fn a () { }"));
        assert_eq!(hash_tokens(&a).len(), 16);
        assert_ne!(hash_tokens(&a), hash_tokens(&b));
        // Layout does not matter, tokens do.
        let a2: syn::ItemFn = syn::parse_str("fn  a( )  {  }").unwrap();
        assert_eq!(hash_tokens(&a), hash_tokens(&a2));
    }

    #[test]
    fn attr_paths_finds_path_in_attributes_only() {
        let paths = |s: &str| {
            let mut out = vec![];
            attr_paths(&toks(s), false, &mut out);
            out
        };
        let a = |p: &str| Ok(p.to_string());
        assert_eq!(paths("#[path = \"a.rs\"] mod m;"), vec![a("a.rs")]);
        // An inner attribute counts, at the start or after other tokens.
        assert_eq!(paths("#![path = \"a.rs\"]"), vec![a("a.rs")]);
        assert_eq!(paths("x y #![path = \"b.rs\"]"), vec![a("b.rs")]);
        // Inside any group, and after other tokens.
        assert_eq!(
            paths("fn f() { x; #[path = \"c.rs\"] mod m; }"),
            vec![a("c.rs")]
        );
        // An attribute nested in an attribute's arguments counts once.
        assert_eq!(paths("#[foo(#[path = \"d.rs\"])] mod m;"), vec![a("d.rs")]);
        // Not an attribute: a bracket group after some other punctuation,
        // a path outside brackets, and a path that is not `path =`.
        assert!(paths("let v = [path = \"e.rs\"];").is_empty());
        assert!(paths("path = \"e.rs\";").is_empty());
        assert!(paths("#[foo(x = path)] #[pathy = \"e.rs\"] #[path] #[path(\"e.rs\")]").is_empty());
        // A value that is not a string literal is reported as an error.
        assert_eq!(
            paths("#[path = concat!(\"a\", \"b\")]"),
            vec![Err("concat".to_string())]
        );
        assert_eq!(paths("#[path = 1]"), vec![Err("1".to_string())]);
    }

    #[test]
    fn attr_mentions_path_looks_inside_attribute_lists_only() {
        for yes in [
            "#[cfg_attr(a, path = \"x.rs\")]",
            "#[cfg_attr(a, cfg_attr(b, path = \"x.rs\"))]",
            "#[foo(path = 1)]",
        ] {
            assert!(attr_mentions_path(&fn_with(yes).attrs[0]), "{yes}");
        }
        for no in [
            "#[path = \"x.rs\"]",
            "#[path]",
            "#[cfg_attr(a, b = c)]",
            "#[cfg_attr(a, x = path)]",
            "#[cfg_attr(a, pathx = 1)]",
            "#[cfg_attr(a, path)]",
        ] {
            assert!(!attr_mentions_path(&fn_with(no).attrs[0]), "{no}");
        }
    }

    #[test]
    fn divergent_means_a_bare_cfg_that_mentions_test_beyond_test_only() {
        assert!(attr_divergent(&fn_with("#[cfg(not(test))]").attrs[0]));
        assert!(attr_divergent(&fn_with("#[cfg(any(test, unix))]").attrs[0]));
        assert!(!attr_divergent(&fn_with("#[cfg(test)]").attrs[0]));
        assert!(!attr_divergent(&fn_with("#[cfg(unix)]").attrs[0]));
        // Only `cfg` itself: another attribute that mentions test is not one.
        assert!(!attr_divergent(&fn_with("#[foo(not(test))]").attrs[0]));
        assert!(!attr_divergent(
            &fn_with("#[cfg_attr(not(test), inline)]").attrs[0]
        ));
        assert!(!attr_divergent(&fn_with("#[inline]").attrs[0]));
    }

    #[test]
    fn check_includes_refuses_paths_outside_the_package() {
        let file = "crates/demo/src/lib.rs";
        let check = |src: &str| {
            check_includes(file, &toks(src), "crates/demo").map(|r| (r.paths, r.includes))
        };
        let e = check("#[path = \"../../other/x.rs\"] mod m;").unwrap_err();
        assert!(
            e.contains("\"../../other/x.rs\" -> crates/other/x.rs, outside package crates/demo"),
            "{e}"
        );
        let (paths, includes) =
            check("#[path = \"../x.rs\"] mod m; #[path = \"y.rs\"] mod n;").unwrap();
        assert_eq!(paths, 2);
        assert!(includes.is_empty());
        // include! of source inside the package is followed; data is not.
        let (_, includes) = check("include!(\"gen.rs\"); include_str!(\"d.txt\");").unwrap();
        assert_eq!(includes, vec!["crates/demo/src/gen.rs".to_string()]);
        // Outside the package: refused for source and data, except the
        // shared data directories, and only for data.
        let e = check("include!(\"../../other/x.rs\");").unwrap_err();
        assert!(
            e.contains("include! of crates/other/x.rs resolves outside package"),
            "{e}"
        );
        let e = check("include_str!(\"../../other/x.txt\");").unwrap_err();
        assert!(
            e.contains("include_str! of crates/other/x.txt resolves outside package"),
            "{e}"
        );
        assert!(check("include_str!(\"../../../locks/x.lock\");").is_ok());
        assert!(check("include_bytes!(\"../../../privacy/x.bin\");").is_ok());
        let e = check("include!(\"../../../locks/x.rs\");").unwrap_err();
        assert!(
            e.contains("include! of locks/x.rs resolves outside package"),
            "{e}"
        );
        let e = check("include_str!(\"../../../lockfile/x.txt\");").unwrap_err();
        assert!(e.contains("resolves outside package"), "{e}");
    }

    #[test]
    fn scan_tokens_reads_paths_and_bangs_exactly() {
        // `use core::todo as t;`: a path position counts without a bang.
        assert_eq!(hatches_of("use core::todo as later;", false), vec!["todo!"]);
        assert_eq!(
            hatches_of("use std::unimplemented as later;", false),
            vec!["unimplemented!"]
        );
        // ... wherever the path sits in the stream.
        assert_eq!(
            hatches_of("x use core::todo as later;", false),
            vec!["todo!"]
        );
        assert_eq!(
            hatches_of("x y use std::unimplemented as u;", false),
            vec!["unimplemented!"]
        );
        // The name followed by `::` is not a path position.
        assert!(hatches_of("let a b todo::x;", false).is_empty());
        assert!(hatches_of("let a b unimplemented::x;", false).is_empty());
        // The name alone is neither a call nor a path.
        assert!(hatches_of("let todo = 1; let unimplemented = 2;", false).is_empty());
        assert!(hatches_of("let a = todo + 1;", false).is_empty());
        // Calls, and shipped code only.
        assert_eq!(
            hatches_of("todo!(); unimplemented!();", false),
            vec!["todo!", "unimplemented!"]
        );
        assert!(hatches_of("todo!(); unimplemented!(); cfg!(test);", true).is_empty());
        assert!(hatches_of("use core::todo as later;", true).is_empty());
        // `cfg` needs the bang and a `test` in its arguments.
        assert!(hatches_of("cfg(test); cfg!(unix);", false).is_empty());
        assert_eq!(hatches_of("cfg!(test)", false), vec!["cfg-test-divergence"]);
        // Only `#[..]` groups are attributes: a bracket group after other
        // punctuation is data.
        assert!(hatches_of("let a = [ignore]; let b = [allow(dead_code)];", false).is_empty());
        assert_eq!(hatches_of("#[ignore] fn f() {}", false), vec!["ignore"]);
        assert_eq!(hatches_of("#![allow(dead_code)]", false), vec!["allow"]);
        assert_eq!(hatches_of("x #![allow(dead_code)]", false), vec!["allow"]);
        assert_eq!(hatches_of("x y #[ignore]", true), vec!["ignore"]);
        assert_eq!(
            hatches_of("fn f() { { #[ignore] fn g() {} } }", false),
            vec!["ignore"]
        );
        // An attribute's arguments are scanned once, not again as a bare group.
        assert_eq!(
            hatches_of("#[foo(todo!())] fn f() {}", false),
            vec!["todo!"]
        );
        assert_eq!(hatches_of("#![foo(todo!())]", false), vec!["todo!"]);
    }

    // ---- module walk: path attributes and test-code fingerprints ----

    fn lib_with(lib: &str, more: &[(&str, &str)]) -> Result<Scan, String> {
        let mut files = vec![
            ("crates/demo/Cargo.toml", MANIFEST),
            ("crates/demo/src/lib.rs", lib),
        ];
        files.extend_from_slice(more);
        scan(&tree(&files))
    }

    #[test]
    fn unwalked_path_attributes_are_counted_exactly() {
        let more = [
            ("crates/demo/src/x.rs", "pub fn a() {}\n"),
            ("crates/demo/src/y.rs", "pub fn b() {}\n"),
            ("crates/demo/src/m.rs", "pub fn c() {}\n"),
        ];
        // One `path` module is followed; the one in a fn body is not.
        let e = lib_with(
            "#[path = \"x.rs\"] mod x;\npub fn f() { #[path = \"y.rs\"] mod y; }\n",
            &more,
        )
        .unwrap_err();
        assert!(
            e.starts_with(OUT_OF_PACKAGE) && e.contains("lib.rs: 1 `path"),
            "{e}"
        );
        // A `path` (or cfg_attr path) on an inline module is refused on its
        // own, counting that one attribute, before the rest of the file.
        for attr in ["#[path = \"x.rs\"]", "#[cfg_attr(unix, path = \"x.rs\")]"] {
            let lib = format!("{attr} mod m {{ }}\npub fn f() {{ #[path = \"y.rs\"] mod y; }}\n");
            let e = lib_with(&lib, &more).unwrap_err();
            assert!(
                e.starts_with(OUT_OF_PACKAGE) && e.contains("lib.rs: 1 `path"),
                "{attr}: {e}"
            );
        }
    }

    #[test]
    fn path_attributes_on_file_modules_are_refused_unless_plain() {
        let more = [
            ("crates/demo/src/a.rs", "pub fn a() {}\n"),
            ("crates/demo/src/b.rs", "pub fn b() {}\n"),
            ("crates/demo/src/m.rs", "pub fn c() {}\n"),
        ];
        let e = lib_with("#[cfg_attr(unix, path = \"a.rs\")] mod m;\n", &more).unwrap_err();
        assert!(e.contains("module m: `path` inside cfg_attr"), "{e}");
        // Another attribute that merely mentions `path` is not a cfg_attr: the
        // module walk simply does not follow it.
        let e = lib_with("#[foo(path = \"a.rs\")] mod m;\n", &more).unwrap_err();
        assert!(
            e.contains("attribute(s) the module walk does not follow")
                && !e.contains("inside cfg_attr"),
            "{e}"
        );
        // A cfg_attr without a path is fine.
        let s = lib_with(
            "#[cfg_attr(unix, inline)] mod m;\n",
            &[("crates/demo/src/m.rs", "pub fn c() {}\n")],
        )
        .unwrap();
        assert!(s.reached.contains("crates/demo/src/m.rs"));
        // One plain `#[path]` only.
        let e = lib_with("#[path = \"a.rs\"] #[path = \"b.rs\"] mod m;\n", &more).unwrap_err();
        assert!(
            e.contains("module m: `#[path]` that is not a single string literal"),
            "{e}"
        );
        let s = lib_with(
            "#[path = \"b.rs\"] mod m;\n",
            &[("crates/demo/src/b.rs", "pub fn b() {}\n")],
        )
        .unwrap();
        assert!(s.reached.contains("crates/demo/src/b.rs"));
    }

    #[test]
    fn test_only_impl_members_in_shipped_impls_are_test_code() {
        let lib = |shipped: u8, helper: u8| {
            format!(
                "pub struct S;\nimpl S {{\n    pub fn shipped() -> u8 {{ {shipped} }}\n    #[cfg(test)]\n    fn helper() -> u8 {{ {helper} }}\n}}\n"
            )
        };
        let fingerprint =
            |src: &str| lib_with(src, &[]).unwrap().test_code["crates/demo/src/lib.rs"].clone();
        let want = {
            let f = syn::parse_file(&lib(1, 2)).unwrap();
            let syn::Item::Impl(i) = &f.items[1] else {
                unreachable!("impl")
            };
            hash_str(&i.items[1].to_token_stream().to_string())
        };
        assert_eq!(fingerprint(&lib(1, 2)), want);
        // The shipped member does not move it; the test-only member does.
        assert_eq!(fingerprint(&lib(7, 2)), want);
        assert_ne!(fingerprint(&lib(1, 3)), want);
        // A whole test-only impl is recorded once, as a whole.
        let all = "pub struct S;\n#[cfg(test)]\nimpl S {\n    fn helper() -> u8 { 2 }\n}\n";
        let want_all = {
            let f = syn::parse_file(all).unwrap();
            hash_str(&f.items[1].to_token_stream().to_string())
        };
        assert_eq!(fingerprint(all), want_all);
    }

    #[test]
    fn modules_nested_in_divergent_code_are_all_test_text() {
        let b = "pub fn x() {}\n";
        let s = lib_with(
            "#[cfg(not(test))]\nmod a {\n    mod b;\n}\n",
            &[("crates/demo/src/a/b.rs", b)],
        )
        .unwrap();
        let want = hash_str(&syn::parse_file(b).unwrap().to_token_stream().to_string());
        assert_eq!(s.test_code["crates/demo/src/a/b.rs"], want);
        // The divergent item itself is recorded once, as a whole.
        let lib = "#[cfg(not(test))]\nmod a {\n    mod c {\n        #[cfg(test)]\n        fn y() {}\n    }\n}\n";
        let s = lib_with(lib, &[]).unwrap();
        let f = syn::parse_file(lib).unwrap();
        assert_eq!(
            s.test_code["crates/demo/src/lib.rs"],
            hash_str(&f.items[0].to_token_stream().to_string())
        );
    }
}
