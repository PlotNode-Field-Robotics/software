//! D-104: what the judge's `packages` mutation run covers.
//!
//! A PR that changes a package's tests used to mutate the whole package
//! (D-038). D-104 narrows that to the code the changed tests can reach, so a
//! PR pays for what it touched; the full-crate run lives in
//! mutants-baseline (main, nightly). The narrowing is a synthetic unified
//! diff (`cover.diff`) handed to `cargo mutants --in-diff`, so the same
//! sealed, sharded path runs it. Everything here is a pure function of two
//! git trees (main's xtask, PR read as data).
//!
//! Which functions? A name-based closure, an over-approximation by design:
//! - roots: every identifier in the test code of each test file the PR
//!   changed, read from BOTH the merge base and the head (a deleted or
//!   weakened test still points at what it used to protect);
//! - edges: identifier -> every function, const, static, `macro_rules!` or
//!   `use .. as` rename of that name in the package (test helpers included,
//!   so a helper in an unchanged file still leads to the code it calls);
//! - every trait-impl fn is always covered (operators, `Drop`, `Display`,
//!   `Iterator`, `From` are reached without their name appearing);
//! - covered = the package's mutation units (`rustsrc::Unit`) so reached.
//!
//! The whole package (today's behaviour) is kept whenever the narrowing
//! cannot be trusted or the PR has nothing else to run: the package has a
//! changed non-test file (fixture, manifest, unreached source), the PR
//! changed no code of the package (a test-only PR), a test file does not
//! parse, a changed test spawns a process (`Command`, `CARGO_BIN_EXE`: it
//! can run any code), or the closure holds no mutable unit (nothing to test
//! is not caught, D-058).
use crate::rustsrc::{Package, Scan, Tree, Unit, is_test_code_attr};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use syn::{ImplItem, Item, TraitItem, UseTree};

/// Identifiers that mean a test can run arbitrary code of the package (a
/// spawned binary), so no static closure is sound.
const SPAWN: [&str; 3] = ["Command", "cargo_bin", "current_exe"];

#[derive(Default)]
struct Names {
    names: BTreeSet<String>,
    spawns: bool,
}

fn collect(ts: proc_macro2::TokenStream, out: &mut Names) {
    use proc_macro2::TokenTree;
    for t in ts {
        match t {
            TokenTree::Ident(i) => {
                let s = i.to_string();
                let s = s.strip_prefix("r#").unwrap_or(&s).to_string();
                if SPAWN.contains(&s.as_str()) || s.starts_with("CARGO_BIN_EXE") {
                    out.spawns = true;
                }
                out.names.insert(s);
            }
            TokenTree::Group(g) => collect(g.stream(), out),
            TokenTree::Literal(l) => {
                if l.to_string().contains("CARGO_BIN_EXE") {
                    out.spawns = true;
                }
            }
            TokenTree::Punct(_) => {}
        }
    }
}

fn names_of<T: ToTokens>(t: &T) -> Names {
    let mut n = Names::default();
    collect(t.to_token_stream(), &mut n);
    n
}

fn item_attrs(i: &Item) -> &[syn::Attribute] {
    match i {
        Item::Fn(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::Const(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        _ => &[],
    }
}

/// Identifiers of the test items of one file (the whole file when it is a
/// test-only file).
fn roots(items: &[Item], in_test: bool, out: &mut Names) {
    for item in items {
        if in_test || item_attrs(item).iter().any(is_test_code_attr) {
            merge(out, names_of(item));
            continue;
        }
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    roots(inner, false, out);
                }
            }
            Item::Impl(i) => {
                for it in &i.items {
                    let (attrs, whole) = match it {
                        ImplItem::Fn(f) => (&f.attrs, names_of(f)),
                        ImplItem::Const(c) => (&c.attrs, names_of(c)),
                        _ => continue,
                    };
                    if attrs.iter().any(is_test_code_attr) {
                        merge(out, whole);
                    }
                }
            }
            Item::Trait(t) => {
                for it in &t.items {
                    if let TraitItem::Fn(f) = it
                        && f.attrs.iter().any(is_test_code_attr)
                    {
                        merge(out, names_of(f));
                    }
                }
            }
            _ => {}
        }
    }
}

fn merge(out: &mut Names, n: Names) {
    out.names.extend(n.names);
    out.spawns |= n.spawns;
}

type Edges = BTreeMap<String, BTreeSet<String>>;

fn edge(e: &mut Edges, name: String, n: Names) {
    e.entry(name).or_default().extend(n.names);
}

fn use_renames(t: &UseTree, e: &mut Edges) {
    match t {
        UseTree::Rename(r) => {
            let n = |i: &proc_macro2::Ident| i.to_string();
            e.entry(n(&r.rename)).or_default().insert(n(&r.ident));
        }
        UseTree::Path(p) => use_renames(&p.tree, e),
        UseTree::Group(g) => g.items.iter().for_each(|t| use_renames(t, e)),
        _ => {}
    }
}

/// name -> identifiers its definition mentions, for every definition a
/// call can go through by name.
fn edges(items: &[Item], e: &mut Edges) {
    for item in items {
        match item {
            Item::Fn(f) => edge(e, f.sig.ident.to_string(), names_of(f)),
            Item::Const(c) => edge(e, c.ident.to_string(), names_of(c)),
            Item::Static(s) => edge(e, s.ident.to_string(), names_of(s)),
            Item::Macro(m) => {
                if let Some(id) = &m.ident {
                    edge(e, id.to_string(), names_of(&m.mac.tokens));
                }
            }
            Item::Use(u) => use_renames(&u.tree, e),
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    edges(inner, e);
                }
            }
            Item::Impl(i) => {
                for it in &i.items {
                    match it {
                        ImplItem::Fn(f) => edge(e, f.sig.ident.to_string(), names_of(f)),
                        ImplItem::Const(c) => edge(e, c.ident.to_string(), names_of(c)),
                        _ => {}
                    }
                }
            }
            Item::Trait(t) => {
                for it in &t.items {
                    if let TraitItem::Fn(f) = it {
                        edge(e, f.sig.ident.to_string(), names_of(f));
                    }
                }
            }
            _ => {}
        }
    }
}

fn unit_name(u: &Unit) -> &str {
    u.label.rsplit("::").next().unwrap_or(&u.label)
}

fn trait_impl(u: &Unit) -> bool {
    u.label.contains("<impl ") && u.label.contains(" for ")
}

/// Lines of `file` as 1-based inclusive ranges, merged.
fn merge_ranges(mut v: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    v.sort();
    let mut out: Vec<(usize, usize)> = vec![];
    for (a, b) in v {
        match out.last_mut() {
            Some(l) if a <= l.1 + 1 => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// A unified diff that marks `ranges` of each file as added. The text is the
/// head's own, so `--in-diff` sees a diff that matches the tree.
pub fn render(head: &Tree, ranges: &BTreeMap<String, Vec<(usize, usize)>>) -> String {
    let mut out = String::new();
    for (file, r) in ranges {
        let Some(text) = head.get(file) else { continue };
        let lines: Vec<&str> = text.lines().collect();
        let mut hunks = String::new();
        for (a, b) in merge_ranges(r.clone()) {
            let b = b.min(lines.len());
            if a == 0 || a > b {
                continue;
            }
            hunks.push_str(&format!("@@ -{},0 +{},{} @@\n", a - 1, a, b - a + 1));
            for l in &lines[a - 1..b] {
                hunks.push('+');
                hunks.push_str(l);
                hunks.push('\n');
            }
        }
        if !hunks.is_empty() {
            out.push_str(&format!("--- a/{file}\n+++ b/{file}\n{hunks}"));
        }
    }
    out
}

pub struct Cover {
    /// The `--in-diff` file for the packages run.
    pub diff: String,
    /// Packages mutated whole (see the module docs).
    pub whole: BTreeSet<String>,
}

/// The cover of every planned package. `non_test` are the packages with a
/// changed non-test file; `test_files` the changed test files per package.
pub fn cover(
    base: (&Tree, &Scan),
    head: (&Tree, &Scan),
    packages: &BTreeSet<String>,
    non_test: &BTreeSet<String>,
    test_files: &BTreeMap<String, BTreeSet<String>>,
    changed: &[Unit],
) -> Cover {
    let mut ranges: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let mut whole = BTreeSet::new();
    for name in packages {
        let Some(pkg) = head.1.packages.iter().find(|p| &p.name == name) else {
            continue;
        };
        let prefix = format!("{}/", pkg.dir);
        let code_changed = changed.iter().any(|u| u.file.starts_with(&prefix));
        let narrowed = if non_test.contains(name) || !code_changed {
            None
        } else {
            test_files
                .get(name)
                .and_then(|f| closure_units(base, head, pkg, f))
        };
        match narrowed {
            Some(units) => {
                for u in units {
                    ranges
                        .entry(u.file.clone())
                        .or_default()
                        .push((u.start, u.end));
                }
            }
            None => {
                whole.insert(name.clone());
                for f in head.0.files.keys() {
                    if f.starts_with(&prefix) && f.ends_with(".rs") {
                        let n = head.0.get(f).map_or(0, |t| t.lines().count());
                        ranges.entry(f.clone()).or_default().push((1, n));
                    }
                }
            }
        }
    }
    Cover {
        diff: render(head.0, &ranges),
        whole,
    }
}

fn closure_units<'a>(
    base: (&Tree, &Scan),
    head: (&'a Tree, &'a Scan),
    pkg: &Package,
    files: &BTreeSet<String>,
) -> Option<Vec<&'a Unit>> {
    let prefix = format!("{}/", pkg.dir);
    let mut root = Names::default();
    for f in files {
        for (tree, scan) in [base, head] {
            let Some(text) = tree.get(f) else { continue };
            let file = syn::parse_file(text).ok()?;
            roots(&file.items, !scan.shipped.contains(f), &mut root);
        }
    }
    if root.spawns {
        return None;
    }
    let mut e = Edges::new();
    for (f, text) in &head.0.files {
        if f.starts_with(&prefix) && f.ends_with(".rs") {
            edges(&syn::parse_file(text).ok()?.items, &mut e);
        }
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<String> = root.names.into_iter().collect();
    let units: Vec<&Unit> = head
        .1
        .units
        .iter()
        .filter(|u| u.file.starts_with(&prefix) && u.kind != "macro" && !u.exempt)
        .collect();
    // Trait-impl fns are reached without their name (operators, Drop, ...).
    queue.extend(
        units
            .iter()
            .filter(|u| trait_impl(u))
            .map(|u| unit_name(u).to_string()),
    );
    while let Some(n) = queue.pop() {
        if seen.insert(n.clone())
            && let Some(next) = e.get(&n)
        {
            queue.extend(next.iter().cloned());
        }
    }
    let covered: Vec<&Unit> = units
        .into_iter()
        .filter(|u| trait_impl(u) || seen.contains(unit_name(u)))
        .collect();
    (!covered.is_empty()).then_some(covered)
}
