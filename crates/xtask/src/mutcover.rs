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

/// The outer attributes of any item: read from its tokens, so every item
/// kind has them (judge round 1: a match over the kinds had an arm per kind
/// that no test could tell apart).
fn item_attrs(i: &Item) -> Vec<syn::Attribute> {
    struct Lead(Vec<syn::Attribute>);
    impl syn::parse::Parse for Lead {
        fn parse(input: syn::parse::ParseStream) -> syn::Result<Lead> {
            let a = syn::Attribute::parse_outer(input)?;
            input.parse::<proc_macro2::TokenStream>()?;
            Ok(Lead(a))
        }
    }
    syn::parse2::<Lead>(i.to_token_stream()).map_or_else(|_| vec![], |l| l.0)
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

#[cfg(test)]
mod tests {
    //! Judge round 1: the closure's pieces, kind by kind (the scenario
    //! tests are in `mut_tests/mutcover.rs`).
    use super::*;

    fn file(src: &str) -> Vec<Item> {
        syn::parse_file(src).unwrap().items
    }

    #[test]
    fn roots_take_test_code_of_every_kind_and_nothing_else() {
        let items = file(
            "fn shipped() { no_a }\n\
             mod m { #[test] fn t() { r_mod } fn s() { no_mod } }\n\
             impl X { #[cfg(test)] fn h() { r_impl_fn } #[cfg(test)] const C: u8 = r_impl_const; fn p() { no_impl } }\n\
             trait T { #[cfg(test)] fn d() { r_trait } fn q() { no_trait } }\n\
             #[cfg(test)] static S: u8 = r_static;\n\
             #[cfg(test)] const K: u8 = r_const;\n\
             #[cfg(test)] use r_use;\n\
             #[cfg(test)] r_macro!();\n\
             #[cfg(test)] struct R(r_struct);\n\
             #[cfg(test)] enum E { V(r_enum) }\n\
             #[cfg(test)] type Y = r_type;\n\
             #[cfg(test)] fn ft() { r_fn }\n\
             #[cfg(test)] mod mt { r_modt!(); }\n\
             #[cfg(test)] impl Z { fn z() { r_impl } }\n\
             #[cfg(test)] trait W { fn w() { r_trait_whole } }\n\
             #[cfg(test)] union U { r_union: u8 }\n",
        );
        let mut n = Names::default();
        roots(&items, false, &mut n);
        for r in [
            "r_mod",
            "r_impl_fn",
            "r_impl_const",
            "r_trait",
            "r_static",
            "r_const",
            "r_use",
            "r_macro",
            "r_struct",
            "r_enum",
            "r_type",
            "r_fn",
            "r_modt",
            "r_impl",
            "r_trait_whole",
            "r_union",
        ] {
            assert!(n.names.contains(r), "{r}");
        }
        for no in ["no_a", "no_mod", "no_impl", "no_trait"] {
            assert!(!n.names.contains(no), "{no}");
        }
        assert!(!n.spawns);
        // A whole test-only file, and a spawning test merged in.
        let mut all = Names::default();
        roots(&file("fn x() { no_a }"), true, &mut all);
        assert!(all.names.contains("no_a"));
        roots(
            &file("#[test] fn t() { Command::new(\"x\"); }"),
            false,
            &mut all,
        );
        assert!(all.spawns);
        for spawn in [
            "cargo_bin(\"x\")",
            "current_exe()",
            "CARGO_BIN_EXE_v",
            "env!(\"CARGO_BIN_EXE_v\")",
        ] {
            let ts: proc_macro2::TokenStream = spawn.parse().unwrap();
            let mut n = Names::default();
            collect(ts, &mut n);
            assert!(n.spawns, "{spawn}");
        }
    }

    #[test]
    fn edges_follow_every_definition_by_name() {
        let mut e = Edges::new();
        edges(
            &file(
                "static S: u8 = e_static;\n\
                 macro_rules! mac { () => { e_mac } }\n\
                 mod m { fn inner() { e_mod } }\n\
                 impl X { fn f() { e_impl_fn } const C: u8 = e_impl_const; }\n\
                 trait T { fn t() { e_trait } }\n\
                 use a::{b as c, d::{e as g}};\n",
            ),
            &mut e,
        );
        for (k, v) in [
            ("S", "e_static"),
            ("mac", "e_mac"),
            ("inner", "e_mod"),
            ("f", "e_impl_fn"),
            ("C", "e_impl_const"),
            ("t", "e_trait"),
            ("c", "b"),
            ("g", "e"),
        ] {
            assert!(e.get(k).is_some_and(|s| s.contains(v)), "{k} -> {v}: {e:?}");
        }
    }

    #[test]
    fn ranges_merge_when_adjacent_and_render_exactly() {
        assert_eq!(merge_ranges(vec![(4, 6), (1, 3)]), [(1, 6)]);
        assert_eq!(merge_ranges(vec![(1, 3), (5, 6)]), [(1, 3), (5, 6)]);
        assert_eq!(merge_ranges(vec![(1, 5), (2, 3)]), [(1, 5)]);
        let head = crate::rustsrc::tests::tree(&[("a.rs", "l1\nl2\nl3\nl4\n")]);
        let one =
            |r: Vec<(usize, usize)>| render(&head, &BTreeMap::from([("a.rs".to_string(), r)]));
        assert_eq!(
            one(vec![(3, 3)]),
            "--- a/a.rs\n+++ b/a.rs\n@@ -2,0 +3,1 @@\n+l3\n"
        );
        assert_eq!(
            one(vec![(2, 9)]),
            "--- a/a.rs\n+++ b/a.rs\n@@ -1,0 +2,3 @@\n+l2\n+l3\n+l4\n"
        );
        assert_eq!(one(vec![(0, 2)]), "");
        assert_eq!(one(vec![(6, 9)]), "");
    }

    #[test]
    fn only_trait_impls_are_trait_impls() {
        let u = |label: &str| Unit {
            file: "f.rs".into(),
            kind: "fn",
            label: label.into(),
            start: 1,
            end: 1,
            start_col: 1,
            end_col: 1,
            hash: String::new(),
            exempt: false,
        };
        assert!(trait_impl(&u("<impl Drop for X>::drop")));
        assert!(!trait_impl(&u("<impl X>::new")));
        assert!(!trait_impl(&u("m::for_each")));
    }
}
