//! D-153: the test-attribute allowlist for product code (rule
//! `product-test-attribute`). A cardless dependency, or a cardless product
//! proc macro, can ship an attribute that rewrites the test it sits on. So
//! under the product root a test function or test module may carry only
//! `#[test]` and the attributes named in the carded list
//! `locks/product/test-attributes`.
//!
//! The list: one `<kind> <path>` per line, `#` comments.
//! - `test PATH`: an attribute that makes one test, named like its fn;
//! - `cases PATH`: an attribute that makes one test per case, named like
//!   the fn or under a module named like the fn;
//! - `with PATH`: an attribute a crate supplies that may sit beside them;
//! - `builtin NAME`: a compiler built-in attribute (rustc refuses an import
//!   that shadows one, so these names are not guarded);
//! - `macro PATH`: a function-like macro that may be handed test functions.
//!
//! A written attribute matches an entry when the paths are equal, or when
//! it is the entry's last segment alone (`#[rstest]` for `rstest::rstest`).
//! `cfg_attr(pred, a, b)` and `unsafe(a)` are read through: every attribute
//! inside counts as written, whatever the predicate.
//!
//! What is checked (the scan reads syntax; it resolves no names):
//! 1. A test function: an `fn` item with `#[test]`, an attribute whose last
//!    segment is `test`, or a `test` / `cases` entry. Every attribute on it,
//!    and every attribute at any depth of its body, must be allowed.
//! 2. Test code (`#[cfg(test)]` items and modules, integration tests,
//!    benches): every attribute on every item, on impl and trait members,
//!    in fn bodies, and the inner attributes of its modules and files.
//! 3. Every module around a test function or test code, up to the file:
//!    the attributes on its `mod` item.
//! 4. Names (the list is checked by spelling, so a listed spelling may
//!    not be given another meaning): a `use` or `extern crate` that binds
//!    `test` at all, or binds another guarded name (the first and last
//!    segment of every non-builtin entry) to anything but the listed path
//!    itself; a module named like a listed crate; `#[macro_use] extern
//!    crate`. In manifests the first segment of an entry is its crates.io
//!    package: no dependency renamed to it, no `[patch]` / `[replace]` of
//!    it (inside the product root too), no `path` / `git` / `registry`
//!    source for it, no product package or lib target named like it.
//! 5. Glob imports: a module that holds tests (test code, or a module
//!    with a test function or `#[cfg(test)]` item of its own) may not
//!    glob-import another crate (any path that does not start with
//!    `crate`, `self` or `super`). `use super::*` and other globs of the
//!    crate's own modules are allowed there only while no module of the
//!    same package glob-imports another crate: the scan resolves no names,
//!    so it cannot tell which module such a glob passes on.
//! 6. Macros: a `macro_rules!` body that holds a test-making attribute is
//!    checked like a test function; any other macro call whose arguments
//!    hold one must be a `macro` entry.
//!
//! Also here: `#![no_main]` anywhere in product code (rule
//! `product-no-main`).

use super::{ident_name, is_punct, path_follows, split_commas, table};
use crate::util::truncate;
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;

pub const RULE: &str = "product-test-attribute";
/// Rule id (B3 of the v2 review): `#![no_main]` in product code. With a
/// dependency's `main` symbol it is a custom test harness without
/// `harness = false`.
pub const NO_MAIN: &str = "product-no-main";
/// The carded list (`locks/` is protected: adding a name needs a card).
pub const LIST: &str = "locks/product/test-attributes";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Test,
    Cases,
    With,
    Builtin,
    Macro,
}

#[derive(Debug, Default)]
pub struct Allow {
    entries: Vec<(Kind, Vec<String>)>,
}

fn plain_ident(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

impl Allow {
    pub fn parse(text: &str) -> Result<Allow, String> {
        let mut entries: Vec<(Kind, Vec<String>)> = vec![];
        for (n, l) in text.lines().enumerate() {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let bad = |why: &str| format!("{RULE}: {LIST}:{}: {why}", n + 1);
            let f: Vec<&str> = l.split_whitespace().collect();
            let [kind, path] = f.as_slice() else {
                return Err(bad("want `<kind> <path>`"));
            };
            let kind = match *kind {
                "test" => Kind::Test,
                "cases" => Kind::Cases,
                "with" => Kind::With,
                "builtin" => Kind::Builtin,
                "macro" => Kind::Macro,
                _ => {
                    return Err(bad(
                        "unknown kind (want test, cases, with, builtin or macro)",
                    ));
                }
            };
            let segs: Vec<String> = path.split("::").map(str::to_string).collect();
            if !segs.iter().all(|s| plain_ident(s)) {
                return Err(bad("the path is not `name` or `a::b::name`"));
            }
            if kind == Kind::Builtin && segs.len() != 1 {
                return Err(bad("a builtin attribute is a single name"));
            }
            if segs == ["test"] {
                return Err(bad("`test` is always allowed and may not be listed"));
            }
            let is_macro = kind == Kind::Macro;
            if entries
                .iter()
                .any(|(k, s)| (*k == Kind::Macro) == is_macro && *s == segs)
            {
                return Err(bad("duplicate entry"));
            }
            entries.push((kind, segs));
        }
        Ok(Allow { entries })
    }

    fn find(&self, path: &[String], macros: bool) -> Option<Kind> {
        self.entries
            .iter()
            .filter(|(k, _)| (*k == Kind::Macro) == macros)
            .find(|(_, e)| e == path || (path.len() == 1 && e.len() > 1 && e.last() == path.last()))
            .map(|(k, _)| *k)
    }

    /// The kind of a written attribute, if it is allowed.
    pub fn attr(&self, path: &[String]) -> Option<Kind> {
        if path == ["test"] {
            return Some(Kind::Test);
        }
        self.find(path, false)
    }

    /// Does this attribute make a test (or claim to: any `..::test`)?
    pub fn making(&self, path: &[String]) -> bool {
        path.last().is_some_and(|l| l == "test")
            || matches!(self.find(path, false), Some(Kind::Test | Kind::Cases))
    }

    /// Names a `use` may not re-bind: `test`, and the first and last
    /// segment of every entry that is not a builtin attribute.
    fn guarded(&self, name: &str) -> bool {
        name == "test"
            || self
                .entries
                .iter()
                .filter(|(k, _)| *k != Kind::Builtin)
                .any(|(_, e)| {
                    e.first().is_some_and(|f| f == name) || e.last().is_some_and(|l| l == name)
                })
    }

    /// Crates the list names: the first segment of an entry with a path.
    fn names_crate(&self, name: &str) -> bool {
        self.entries
            .iter()
            .any(|(_, e)| e.len() > 1 && e[0] == super::product::fold_name(name))
    }

    /// Is `path` exactly a listed path (of any kind)?
    fn listed(&self, path: &[String]) -> bool {
        self.entries.iter().any(|(_, e)| e == path)
    }
}

/// A path at the start of `v`: (segments, tokens used). A leading `::` is
/// read over.
fn read_path(v: &[TokenTree]) -> (Vec<String>, usize) {
    let mut i = 0;
    if is_punct(v.first(), ':') && is_punct(v.get(1), ':') {
        i = 2;
    }
    let mut segs = vec![];
    while let Some(TokenTree::Ident(id)) = v.get(i) {
        segs.push(ident_name(id));
        i += 1;
        if path_follows(v, i - 1) && matches!(v.get(i + 2), Some(TokenTree::Ident(_))) {
            i += 2;
        } else {
            break;
        }
    }
    (segs, i)
}

/// The attributes one written attribute stands for (the tokens between
/// its brackets): itself, or what `cfg_attr(..)` / `unsafe(..)` wrap. A
/// macro variable (`#[$m]`) stands for nothing here: its tokens are checked
/// where they are written. `Err`: tokens that are no attribute path.
pub fn flatten(ts: &TokenStream) -> Result<Vec<Vec<String>>, String> {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    if is_punct(v.first(), '$') {
        return Ok(vec![]);
    }
    let (path, used) = read_path(&v);
    if path.is_empty() {
        return Err(truncate(&ts.to_string(), 80));
    }
    let inner = match v.get(used) {
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => Some(g.stream()),
        _ => None,
    };
    match (path.len() == 1, path[0].as_str(), inner) {
        (true, "cfg_attr", Some(g)) => {
            let mut out = vec![];
            for part in split_commas(&g).iter().skip(1) {
                out.extend(flatten(part)?);
            }
            Ok(out)
        }
        (true, "unsafe", Some(g)) => flatten(&g),
        _ => Ok(vec![path]),
    }
}

fn refusal(file: &str, what: &str, attr: &str) -> String {
    format!(
        "{RULE}: {}: {what} carries `#[{}]`, which is not in {LIST}; a test function or test module under the product root may carry only `#[test]` and the attributes that list names (adding a name needs a FLYNN KEY card); refused",
        truncate(file, 160),
        truncate(attr, 80)
    )
}

/// The first attribute among `attrs` (as the tokens between the brackets)
/// that is not allowed.
fn first_bad(allow: &Allow, attrs: impl IntoIterator<Item = TokenStream>) -> Option<String> {
    for ts in attrs {
        match flatten(&ts) {
            Ok(paths) => {
                if let Some(p) = paths.iter().find(|p| allow.attr(p).is_none()) {
                    return Some(p.join("::"));
                }
            }
            Err(t) => return Some(t),
        }
    }
    None
}

fn metas(attrs: &[syn::Attribute]) -> impl Iterator<Item = TokenStream> + '_ {
    attrs.iter().map(|a| a.meta.to_token_stream())
}

/// The first attribute on an item that is not allowed (`path::name`).
pub fn bad_attr(allow: &Allow, attrs: &[syn::Attribute]) -> Option<String> {
    first_bad(allow, metas(attrs))
}

/// Every attribute on an item must be allowed.
pub fn check_attrs(
    allow: &Allow,
    file: &str,
    what: &str,
    attrs: &[syn::Attribute],
) -> Result<(), String> {
    match bad_attr(allow, attrs) {
        Some(a) => Err(refusal(file, what, &a)),
        None => Ok(()),
    }
}

/// The attribute groups (the tokens between `#[` and `]`, also `#![..]`)
/// at any depth of a token stream.
fn attr_groups(ts: &TokenStream, out: &mut Vec<TokenStream>) {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    for (i, t) in v.iter().enumerate() {
        if let TokenTree::Group(g) = t {
            let hash = |k: usize| i >= k && is_punct(v.get(i - k), '#');
            if g.delimiter() == Delimiter::Bracket
                && (hash(1) || (hash(2) && is_punct(v.get(i - 1), '!')))
            {
                out.push(g.stream());
            }
            attr_groups(&g.stream(), out);
        }
    }
}

/// Every attribute at any depth of `ts` (a fn body, a macro body, a file
/// only test code includes) must be allowed.
pub fn check_tokens(allow: &Allow, file: &str, what: &str, ts: &TokenStream) -> Result<(), String> {
    let mut groups = vec![];
    attr_groups(ts, &mut groups);
    match first_bad(allow, groups) {
        Some(a) => Err(refusal(file, what, &a)),
        None => Ok(()),
    }
}

/// What makes this fn a test, if anything: `Cases` when a `cases` entry
/// is among its attributes, else `Test`.
pub fn made_by(allow: &Allow, attrs: &[syn::Attribute]) -> Option<Kind> {
    let mut made = None;
    for ts in metas(attrs) {
        for p in flatten(&ts).unwrap_or_default() {
            if allow.find(&p, false) == Some(Kind::Cases) {
                return Some(Kind::Cases);
            }
            if allow.making(&p) {
                made = Some(Kind::Test);
            }
        }
    }
    made
}

/// Does a token stream hold a test-making attribute at any depth?
fn holds_test(allow: &Allow, ts: &TokenStream) -> bool {
    let mut groups = vec![];
    attr_groups(ts, &mut groups);
    groups
        .iter()
        .any(|g| flatten(g).is_ok_and(|ps| ps.iter().any(|p| allow.making(p))))
}

/// The leaves of the `use` tree in `v` (the tokens after `use`, up to its
/// `;`): (imported path, bound name). A glob binds `*`, `as _` no name.
fn use_leaves(v: &[TokenTree], prefix: &[String], out: &mut Vec<(Vec<String>, Option<String>)>) {
    let mut path = prefix.to_vec();
    let mut i = 0;
    if is_punct(v.first(), ':') && is_punct(v.get(1), ':') {
        i = 2;
    }
    while i < v.len() {
        match &v[i] {
            TokenTree::Punct(p) if p.as_char() == ';' => break,
            TokenTree::Punct(p) if p.as_char() == '*' => {
                out.push((path, Some("*".to_string())));
                return;
            }
            TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => {
                for part in split_commas(&g.stream()) {
                    let pv: Vec<TokenTree> = part.into_iter().collect();
                    use_leaves(&pv, &path, out);
                }
                return;
            }
            TokenTree::Ident(id) if ident_name(id) == "as" => {
                let name = match v.get(i + 1) {
                    Some(TokenTree::Ident(n)) if ident_name(n) != "_" => Some(ident_name(n)),
                    _ => None,
                };
                out.push((path, name));
                return;
            }
            TokenTree::Ident(id) => {
                let s = ident_name(id);
                // `a::b::{self}` imports `a::b` under the name `b`.
                if s != "self" || path.is_empty() {
                    path.push(s);
                }
            }
            _ => {}
        }
        i += 1;
    }
    if !path.is_empty() {
        let name = path.last().cloned();
        out.push((path, name));
    }
}

/// The path of the macro called at `v[i]` (`v[i]` is its last segment,
/// before the `!`).
fn macro_path(v: &[TokenTree], i: usize) -> Vec<String> {
    let mut segs = vec![];
    let mut k = i;
    while let Some(TokenTree::Ident(id)) = v.get(k) {
        segs.push(ident_name(id));
        let more = k >= 3
            && is_punct(v.get(k - 1), ':')
            && is_punct(v.get(k - 2), ':')
            && matches!(v.get(k - 3), Some(TokenTree::Ident(_)));
        if !more {
            break;
        }
        k -= 3;
    }
    segs.reverse();
    segs
}

/// Rules 4 and 5 of the module docs, over the whole token stream of one
/// product file (any depth).
pub fn check_file(allow: &Allow, file: &str, ts: &TokenStream) -> Result<(), String> {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    let refuse = |why: String| Err(format!("{RULE}: {}: {why}; refused", truncate(file, 160)));
    for (i, t) in v.iter().enumerate() {
        let word = |k: usize| match v.get(k) {
            Some(TokenTree::Ident(id)) => Some(ident_name(id)),
            _ => None,
        };
        match t {
            TokenTree::Group(g) => {
                let hash = |k: usize| i >= k && is_punct(v.get(i - k), '#');
                let attr = g.delimiter() == Delimiter::Bracket
                    && (hash(1) || (hash(2) && is_punct(v.get(i - 1), '!')));
                let names = |n: &str| {
                    attr && flatten(&g.stream()).is_ok_and(|ps| ps.iter().any(|p| p == &[n]))
                };
                if names("no_main") {
                    return Err(format!(
                        "{NO_MAIN}: {}: `#![no_main]` in product code: with a `main` symbol from elsewhere it is a test harness of its own, which needs a FLYNN KEY card (`harness = false`); refused",
                        truncate(file, 160)
                    ));
                }
                // `#[macro_use] extern crate x;` puts every macro of `x`,
                // attribute macros too, in scope under no path.
                if names("macro_use") {
                    let mut k = i + 1;
                    while is_punct(v.get(k), '#') || matches!(v.get(k), Some(TokenTree::Group(_))) {
                        k += 1;
                    }
                    if word(k).as_deref() == Some("pub") {
                        k += 1;
                        if matches!(v.get(k), Some(TokenTree::Group(_))) {
                            k += 1;
                        }
                    }
                    if word(k).as_deref() == Some("extern")
                        && word(k + 1).as_deref() == Some("crate")
                    {
                        return refuse(format!(
                            "`#[macro_use] extern crate {}` brings every macro of that crate into scope under no name the scan can read (one of them could be `test` or a listed attribute); import macros by path",
                            word(k + 2).unwrap_or_default()
                        ));
                    }
                }
                check_file(allow, file, &g.stream())?
            }
            TokenTree::Ident(id) => match ident_name(id).as_str() {
                // Not the `use<..>` of a precise-capturing bound.
                "use" if !is_punct(v.get(i + 1), '<') => {
                    let mut leaves = vec![];
                    use_leaves(&v[i + 1..], &[], &mut leaves);
                    for (path, name) in leaves {
                        let Some(name) = name.filter(|n| allow.guarded(n)) else {
                            continue;
                        };
                        // `test` may not be bound at all: a plain `#[test]`
                        // would then be the import.
                        let itself = path.len() == 1 && path[0] == name;
                        let listed = allow.listed(&path) && path.last() == Some(&name);
                        if name == "test" || !(itself || listed) {
                            return refuse(format!(
                                "`use {}` binds the name `{name}`, which {LIST} or `#[test]` gives a meaning (an attribute written `#[{name}]` would then be another macro); import a listed attribute by its own path and name only",
                                truncate(&path.join("::"), 120)
                            ));
                        }
                    }
                }
                "extern" if word(i + 1).as_deref() == Some("crate") => {
                    let Some(from) = word(i + 2) else { continue };
                    let to = match word(i + 3).as_deref() {
                        Some("as") => word(i + 4).unwrap_or_default(),
                        _ => from.clone(),
                    };
                    if to == "test" || (from != to && allow.guarded(&to)) {
                        return refuse(format!(
                            "`extern crate {from} as {to}` binds a crate to a name {LIST} or `#[test]` gives a meaning"
                        ));
                    }
                }
                "mod" => {
                    if let Some(name) = word(i + 1).filter(|n| allow.names_crate(n)) {
                        return refuse(format!(
                            "module `{name}` is named like a crate {LIST} names (`#[{name}::..]` would then be this module's macro)"
                        ));
                    }
                }
                name if is_punct(v.get(i + 1), '!') => {
                    let k = if matches!(v.get(i + 2), Some(TokenTree::Ident(_))) {
                        i + 3
                    } else {
                        i + 2
                    };
                    let Some(TokenTree::Group(g)) = v.get(k) else {
                        continue;
                    };
                    if !holds_test(allow, &g.stream()) {
                        continue;
                    }
                    let path = macro_path(&v, i);
                    if name != "macro_rules" && allow.find(&path, true).is_none() {
                        return refuse(format!(
                            "macro `{}!` is handed test functions and is not a `macro` entry of {LIST} (a macro can rewrite the tests it is given)",
                            truncate(&path.join("::"), 120)
                        ));
                    }
                    check_tokens(
                        allow,
                        file,
                        &format!("a test inside `{}!`", truncate(&path.join("::"), 80)),
                        &g.stream(),
                    )?;
                }
                _ => {}
            },
            _ => {}
        }
    }
    Ok(())
}

/// Rule 4 for one product manifest: no dependency renamed to a listed
/// crate, no product package or lib target named like one.
pub fn check_manifest(allow: &Allow, path: &str, m: &toml::Table) -> Result<(), String> {
    let refuse = |why: String| {
        Err(format!(
            "{RULE}: {}: {why} (its attributes would then come from another crate); refused",
            truncate(path, 160)
        ))
    };
    for (what, key, v) in super::product::dep_entries(m) {
        // `[replace]` keys are `name:version`.
        let name = key.split(':').next().unwrap_or(&key);
        if !allow.names_crate(name) {
            continue;
        }
        if what.starts_with("[patch.") || what == "[replace]" {
            return refuse(format!("{what} `{key}` replaces a crate {LIST} names"));
        }
        if let Some(k) = ["path", "git", "registry", "registry-index"]
            .into_iter()
            .find(|k| v.get(k).is_some())
        {
            return refuse(format!(
                "{what} `{key}` takes a crate {LIST} names from `{k}`, not from crates.io"
            ));
        }
        if allow.names_crate(&key)
            && let Some(p) = v.get("package")
            && !p
                .as_str()
                .is_some_and(|p| super::product::fold_name(p) == super::product::fold_name(&key))
        {
            return refuse(format!(
                "{what} `{key}` renames package {} to a crate {LIST} names",
                truncate(&p.to_string(), 80)
            ));
        }
    }
    for (t, what) in [
        ("package", "product package"),
        ("lib", "product lib target"),
    ] {
        if let Some(n) = table(m, t)
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            && allow.names_crate(n)
        {
            return refuse(format!(
                "{what} `{}` is named like a crate {LIST} names",
                truncate(n, 80)
            ));
        }
    }
    Ok(())
}

/// The glob imports of one `use` item: (written path, from another crate).
/// Only `crate::`, `self::` and `super::` paths stay inside the crate.
pub fn globs(u: &syn::ItemUse) -> Vec<(String, bool)> {
    let v: Vec<TokenTree> = u.tree.to_token_stream().into_iter().collect();
    let mut leaves = vec![];
    use_leaves(&v, &[], &mut leaves);
    leaves
        .into_iter()
        .filter(|(_, n)| n.as_deref() == Some("*"))
        .map(|(p, _)| {
            let own = matches!(
                p.first().map(String::as_str),
                Some("crate" | "self" | "super")
            ) && u.leading_colon.is_none();
            (p.join("::"), !own)
        })
        .collect()
}

/// A glob import from another crate in a module that holds tests.
pub fn glob_refusal(file: &str, path: &str) -> String {
    format!(
        "{RULE}: {}: `use {}::*` is a glob import from another crate in a module that holds tests (it could bind `test` or a listed name to another macro); import by name; refused",
        truncate(file, 160),
        truncate(path, 120)
    )
}

/// A glob import of the crate's own modules in a module that holds tests,
/// in a package that also glob-imports another crate somewhere: the scan
/// resolves no names, so the first could pass on what the second brings.
pub fn glob_chain_refusal(test_glob: &str, ext_glob: &str) -> String {
    format!(
        "{RULE}: {} in a module that holds tests can pass on what {} brings in from another crate (it could bind `test` or a listed name to another macro); import by name on one side; refused",
        truncate(test_glob, 200),
        truncate(ext_glob, 200)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rustsrc::{Scan, scan, tests::tree};

    const SEED: &str = include_str!("../../../../locks/product/test-attributes");
    const LIB: &str = "flynnos/crates/nav/src/lib.rs";
    const NAV: &str = "flynnos/crates/nav/Cargo.toml";
    const NAV_TOML: &str = "[package]\nname = \"nav\"\nversion = \"0.0.0\"\n";

    /// A product crate `nav` with `files` (a later entry replaces an
    /// earlier one), scanned against `list`.
    fn scan_with(list: &str, files: &[(&str, &str)]) -> Result<Scan, String> {
        let mut all = vec![
            (
                "flynnos/Cargo.toml",
                "[workspace]\nmembers = [\"crates/*\"]\n",
            ),
            (NAV, NAV_TOML),
            (LIB, "pub fn n() {}\n"),
            (LIST, list),
        ];
        for f in files {
            all.retain(|(p, _)| *p != f.0);
            all.push(*f);
        }
        scan(&tree(&all))
    }

    /// The seed plus what a later carded change could add: table tests
    /// and a few more attributes, to exercise every kind.
    fn full() -> String {
        format!(
            "{SEED}cases rstest::rstest\nwith rstest::fixture\nwith case\ncases test_case::test_case\nwith rustfmt::skip\nbuiltin must_use\nbuiltin track_caller\n"
        )
    }

    fn lib(src: &str) -> Result<Scan, String> {
        scan_with(&full(), &[(LIB, src)])
    }

    fn refused(what: &str, attr: &str) -> String {
        format!(
            "product-test-attribute: {LIB}: {what} carries `#[{attr}]`, which is not in locks/product/test-attributes; a test function or test module under the product root may carry only `#[test]` and the attributes that list names (adding a name needs a FLYNN KEY card); refused"
        )
    }

    fn p(s: &str) -> Vec<String> {
        s.split("::").map(str::to_string).collect()
    }

    fn toks(s: &str) -> TokenStream {
        s.parse().unwrap()
    }

    #[test]
    fn the_list_parses_and_refuses_bad_lines() {
        let a = Allow::parse("# c\n\n test  tokio::test \ncases rstest::rstest\nwith case\nbuiltin doc\nmacro proptest::proptest\n").unwrap();
        assert_eq!(
            a.entries,
            vec![
                (Kind::Test, p("tokio::test")),
                (Kind::Cases, p("rstest::rstest")),
                (Kind::With, p("case")),
                (Kind::Builtin, p("doc")),
                (Kind::Macro, p("proptest::proptest")),
            ]
        );
        assert!(Allow::parse("").unwrap().entries.is_empty());
        let bad = |text: &str| Allow::parse(text).unwrap_err();
        assert_eq!(
            bad("with a\ntokio::test\n"),
            "product-test-attribute: locks/product/test-attributes:2: want `<kind> <path>`"
        );
        assert!(bad("with a b\n").ends_with(":1: want `<kind> <path>`"));
        assert!(
            bad("attr a\n")
                .ends_with(":1: unknown kind (want test, cases, with, builtin or macro)")
        );
        for path in ["a::", "::a", "a:b", "a::1b", "a-b", "a::b!", "r#a"] {
            assert!(
                bad(&format!("with {path}\n"))
                    .ends_with(":1: the path is not `name` or `a::b::name`"),
                "{path}"
            );
        }
        assert!(Allow::parse("with _a::b1\n").is_ok());
        assert!(bad("builtin a::b\n").ends_with(":1: a builtin attribute is a single name"));
        assert!(
            bad("builtin test\n").ends_with(":1: `test` is always allowed and may not be listed")
        );
        assert!(Allow::parse("test a::test\n").is_ok());
        assert!(bad("with a\ntest a\n").ends_with(":2: duplicate entry"));
        // An attribute and a macro of the same path are two entries.
        assert!(Allow::parse("with a::b\nmacro a::b\n").is_ok());
        assert!(bad("macro a::b\nmacro a::b\n").ends_with(":2: duplicate entry"));
    }

    #[test]
    fn the_seed_list_is_what_the_docs_say() {
        let a = Allow::parse(SEED).unwrap();
        let of = |k: Kind| -> Vec<String> {
            a.entries
                .iter()
                .filter(|(x, _)| *x == k)
                .map(|(_, e)| e.join("::"))
                .collect()
        };
        // Only markers whose test names the scan computes (v2 review B1).
        assert_eq!(of(Kind::Test), ["tokio::test"]);
        assert!(of(Kind::Cases).is_empty() && of(Kind::With).is_empty());
        assert_eq!(
            of(Kind::Builtin),
            [
                "ignore",
                "should_panic",
                "cfg",
                "doc",
                "allow",
                "expect",
                "warn",
                "deny",
                "forbid",
                "derive"
            ]
        );
        assert!(of(Kind::Macro).is_empty());
    }

    #[test]
    fn a_written_attribute_matches_a_whole_entry_or_its_last_segment() {
        let a = Allow::parse(
            "test tokio::test\ncases rstest::rstest\nwith x::y::z\nbuiltin doc\nmacro m::go\n",
        )
        .unwrap();
        assert_eq!(a.attr(&p("test")), Some(Kind::Test));
        assert_eq!(a.attr(&p("tokio::test")), Some(Kind::Test));
        assert_eq!(a.attr(&p("rstest::rstest")), Some(Kind::Cases));
        assert_eq!(a.attr(&p("rstest")), Some(Kind::Cases));
        assert_eq!(a.attr(&p("z")), Some(Kind::With));
        assert_eq!(a.attr(&p("x::y::z")), Some(Kind::With));
        assert_eq!(a.attr(&p("doc")), Some(Kind::Builtin));
        for no in [
            "y::z",
            "x::z",
            "evil::test",
            "tokio",
            "tokio::test::x",
            "go",
            "m::go",
            "docs",
        ] {
            assert_eq!(a.attr(&p(no)), None, "{no}");
        }
        assert_eq!(a.find(&p("go"), true), Some(Kind::Macro));
        assert_eq!(a.find(&p("m::go"), true), Some(Kind::Macro));
        assert_eq!(a.find(&p("z"), true), None);
        // Making a test: `test`, anything that ends in `test`, test and cases entries.
        for yes in [
            "test",
            "tokio::test",
            "evil::test",
            "rstest",
            "rstest::rstest",
        ] {
            assert!(a.making(&p(yes)), "{yes}");
        }
        for no in ["z", "doc", "tests", "test::x", "go"] {
            assert!(!a.making(&p(no)), "{no}");
        }
        // Guarded: `test`, first and last segments, never a builtin's name.
        for yes in ["test", "tokio", "rstest", "x", "z", "m", "go"] {
            assert!(a.guarded(yes), "{yes}");
        }
        for no in ["doc", "y", "other"] {
            assert!(!a.guarded(no), "{no}");
        }
        assert!(a.names_crate("tokio") && a.names_crate("x") && a.names_crate("M"));
        assert!(!a.names_crate("z") && !a.names_crate("doc") && !a.names_crate("test"));
        assert!(
            Allow::parse("with test_case::t\n")
                .unwrap()
                .names_crate("test-case")
        );
        assert!(a.listed(&p("x::y::z")) && a.listed(&p("m::go")) && !a.listed(&p("z")));
    }

    #[test]
    fn flatten_reads_through_cfg_attr_and_unsafe() {
        let f =
            |s: &str| flatten(&toks(s)).map(|v| v.iter().map(|p| p.join("::")).collect::<Vec<_>>());
        assert_eq!(f("test"), Ok(vec!["test".to_string()]));
        assert_eq!(
            f("::tokio::test(flavor = \"x\")"),
            Ok(vec!["tokio::test".to_string()])
        );
        assert_eq!(f("doc = \"x\""), Ok(vec!["doc".to_string()]));
        assert_eq!(
            f("cfg_attr(feature = \"a\", ignore, cfg_attr(test, evil::x(1), unsafe(no_mangle)))"),
            Ok(vec![
                "ignore".to_string(),
                "evil::x".to_string(),
                "no_mangle".to_string()
            ])
        );
        assert_eq!(f("cfg_attr(test)"), Ok(vec![]));
        assert_eq!(f("unsafe(evil::y)"), Ok(vec!["evil::y".to_string()]));
        // Only the bare names wrap; a path or a missing list is the attribute itself.
        assert_eq!(
            f("x::cfg_attr(test, evil)"),
            Ok(vec!["x::cfg_attr".to_string()])
        );
        assert_eq!(f("cfg_attr"), Ok(vec!["cfg_attr".to_string()]));
        assert_eq!(f("unsafe"), Ok(vec!["unsafe".to_string()]));
        assert_eq!(f("cfg_attr[test, evil]"), Ok(vec!["cfg_attr".to_string()]));
        // A macro variable stands for nothing; other tokens are refused.
        assert_eq!(f("$m"), Ok(vec![]));
        assert_eq!(f("= 1"), Err("= 1".to_string()));
        assert_eq!(f(""), Err(String::new()));
        assert_eq!(f("cfg_attr(test, 5)"), Err("5".to_string()));
        assert_eq!(
            read_path(&toks("a::b::c(d)").into_iter().collect::<Vec<_>>()),
            (p("a::b::c"), 7)
        );
        assert_eq!(
            read_path(&toks("a::<T>").into_iter().collect::<Vec<_>>()),
            (p("a"), 1)
        );
        assert_eq!(
            read_path(&toks("a:b").into_iter().collect::<Vec<_>>()),
            (p("a"), 1)
        );
    }

    #[test]
    fn ordinary_product_tests_pass() {
        let s = lib(
            "//! Docs.\n#![no_std]\n#![forbid(unsafe_code)]\nuse tokio::{self, time};\npub fn n() -> u32 {\n    #[allow(unused)]\n    let a = 1;\n    a\n}\n#[tracing::instrument]\npub fn traced() {}\n#[cfg(feature = \"x\")]\n#[my::wrap]\nmod shipped {\n    pub fn y() {}\n}\n/// Tests.\n#[cfg(test)]\n#[allow(clippy::all)]\nmod tests {\n    #![allow(dead_code)]\n    use super::*;\n    use rstest::{fixture, rstest};\n    use std::path;\n    use test_case::test_case;\n\n    #[derive(Debug, PartialEq)]\n    struct Pose {\n        #[allow(unused)]\n        x: i32,\n    }\n\n    impl Pose {\n        #[must_use]\n        fn zero() -> Pose {\n            Pose { x: 0 }\n        }\n    }\n\n    #[fixture]\n    fn start() -> Pose {\n        Pose::zero()\n    }\n\n    #[track_caller]\n    fn check(p: &Pose) {\n        assert_eq!(p.x, 0);\n    }\n\n    /// A plain test.\n    #[test]\n    #[should_panic(expected = \"boom\")]\n    fn plain() {\n        #[rustfmt::skip]\n        let t = [1, 2];\n        panic!(\"boom {t:?}\")\n    }\n\n    #[cfg_attr(miri, ignore)]\n    #[tokio::test]\n    async fn waits() {}\n\n    #[rstest]\n    #[case(1)]\n    #[::rstest::rstest]\n    fn table(start: Pose, #[case] a: i32, #[values(1, 2)] b: i32) {\n        check(&start);\n    }\n\n    #[test_case(1 ; \"one\")]\n    #[test_case::test_case(2 ; \"two\")]\n    fn cases(a: i32) {}\n\n    macro_rules! each {\n        ($($n:ident)*) => { $( $(#[$m])* #[test] #[allow(unused)] fn $n() {} )* };\n    }\n    each!(a b);\n    fn takes<T>(x: impl Sized + use<T>) {}\n}\n",
        )
        .unwrap();
        let names: Vec<(&str, bool)> = s.tests.iter().map(|t| (t.name.as_str(), t.cases)).collect();
        assert_eq!(
            names,
            vec![
                ("tests::cases", true),
                ("tests::plain", false),
                ("tests::table", true),
                ("tests::waits", false),
            ]
        );
    }

    #[test]
    fn a_test_function_may_carry_only_listed_attributes() {
        assert_eq!(
            lib("#[evil::rewrite]\n#[test]\nfn t() {}\n").unwrap_err(),
            refused("fn `t`", "evil::rewrite")
        );
        // Outside a test module too, in any order, with arguments, behind
        // cfg_attr or unsafe, and for anything that ends in `test`.
        for (src, attr) in [
            ("#[test]\n#[evil(1)]\nfn t() {}\n", "evil"),
            (
                "#[test]\n#[cfg_attr(test, allow(unused), evil::rewrite)]\nfn t() {}\n",
                "evil::rewrite",
            ),
            ("#[test]\n#[unsafe(evil)]\nfn t() {}\n", "evil"),
            ("#[evil::test]\nfn t() {}\n", "evil::test"),
            ("#[evil::test(a = 1)]\nfn t() {}\n", "evil::test"),
            ("#[cfg_attr(all(), evil::test)]\nfn t() {}\n", "evil::test"),
            ("#[tokio::test]\n#[serial]\nasync fn t() {}\n", "serial"),
            ("#[rstest]\n#[trace]\nfn t() {}\n", "trace"),
            ("#[test]\n#[tokio]\nfn t() {}\n", "tokio"),
            ("#[test]\n#[no_mangle]\nfn t() {}\n", "no_mangle"),
        ] {
            assert_eq!(lib(src).unwrap_err(), refused("fn `t`", attr), "{src}");
        }
        assert_eq!(
            lib("mod a {\n    mod b {\n        #[evil]\n        #[test]\n        fn t() {}\n    }\n}\n").unwrap_err(),
            refused("fn `a::b::t`", "evil")
        );
        // A function that is no test, outside test code, carries what it likes.
        let s = lib(
            "#[evil::rewrite]\npub fn t() {}\n#[cfg_attr(feature = \"x\", evil)]\npub fn u() {}\n",
        )
        .unwrap();
        assert!(s.tests.is_empty());
        // A listed attribute alone makes it a test; the list decides.
        let s = scan_with(
            "test evil::rewrite\n",
            &[(LIB, "#[evil::rewrite]\nfn t() {}\n")],
        )
        .unwrap();
        assert_eq!(s.tests.len(), 1);
        assert_eq!((s.tests[0].name.as_str(), s.tests[0].cases), ("t", false));
        // With an empty list only `#[test]` is left: not even a doc comment.
        assert!(scan_with("", &[(LIB, "#[test]\nfn t() {}\n")]).is_ok());
        assert_eq!(
            scan_with("", &[(LIB, "/// Doc.\n#[test]\nfn t() {}\n")]).unwrap_err(),
            refused("fn `t`", "doc")
        );
    }

    #[test]
    fn attributes_inside_a_test_body_are_read_too() {
        assert_eq!(
            lib("#[test]\nfn t() {\n    #[evil::rewrite]\n    fn inner() {\n        assert!(false);\n    }\n    inner();\n}\n").unwrap_err(),
            refused("fn `t`", "evil::rewrite")
        );
        assert_eq!(
            lib("#[test]\nfn t() {\n    let c = || {\n        #![evil]\n    };\n}\n").unwrap_err(),
            refused("fn `t`", "evil")
        );
        // Parameters are not: rstest's `#[values]` is no macro of its own.
        assert!(
            lib("use rstest::rstest;\n#[rstest]\nfn t(#[values(1)] a: u8, #[anything] b: u8) {}\n")
                .is_ok()
        );
        // A shipped fn's body is not test code.
        assert!(lib("pub fn s() {\n    #[evil]\n    fn inner() {}\n}\n").is_ok());
    }

    #[test]
    fn every_item_of_test_code_is_held_to_the_list() {
        let t = |body: &str| lib(&format!("#[cfg(test)]\nmod tests {{\n{body}\n}}\n")).unwrap_err();
        assert_eq!(
            t("#[evil]\nfn helper() {}"),
            refused("fn `tests::helper`", "evil")
        );
        assert_eq!(
            t("#[evil]\nstruct S;"),
            refused("an item of test code", "evil")
        );
        assert_eq!(
            t("#[evil]\nuse a::b;"),
            refused("an item of test code", "evil")
        );
        assert_eq!(
            t("#[evil]\nimpl S {}"),
            refused("an item of test code", "evil")
        );
        assert_eq!(
            t("impl S {\n#[evil]\nfn m() {}\n}"),
            refused("fn `m`", "evil")
        );
        assert_eq!(
            t("impl S {\nfn m() {\n#[evil]\nfn i() {}\n}\n}"),
            refused("fn `m`", "evil")
        );
        assert_eq!(
            t("impl S {\n#[evil]\nconst C: u8 = 1;\n}"),
            refused("an impl item", "evil")
        );
        assert_eq!(
            t("impl T for S {\n#[evil]\ntype A = u8;\n}"),
            refused("an impl item", "evil")
        );
        assert_eq!(
            t("impl S {\n#[evil]\nm!();\n}"),
            refused("an impl item", "evil")
        );
        assert_eq!(
            t("trait T {\n#[evil]\nfn m();\n}"),
            refused("fn `m`", "evil")
        );
        assert_eq!(
            t("trait T {\nfn m() {\n#[evil]\nfn i() {}\n}\n}"),
            refused("fn `m`", "evil")
        );
        assert_eq!(
            t("trait T {\n#[evil]\nconst C: u8;\n}"),
            refused("a trait item", "evil")
        );
        assert_eq!(
            t("trait T {\n#[evil]\ntype A;\n}"),
            refused("a trait item", "evil")
        );
        assert_eq!(
            t("trait T {\n#[evil]\nm!();\n}"),
            refused("a trait item", "evil")
        );
        assert_eq!(
            t("#[evil]\nmod deep {}"),
            refused("module `tests::deep`", "evil")
        );
        assert_eq!(
            t("mod deep {\n#![evil]\n}"),
            refused("module `tests::deep`", "evil")
        );
        // A cfg(test) item outside a module, and an integration test file.
        assert_eq!(
            lib("#[cfg(test)]\n#[evil]\nfn helper() {}\n").unwrap_err(),
            refused("fn `helper`", "evil")
        );
        let it = "flynnos/crates/nav/tests/it.rs";
        assert_eq!(
            scan_with(&full(), &[(it, "#[evil]\nfn helper() {}\n")]).unwrap_err(),
            refused("fn `helper`", "evil").replace(LIB, it)
        );
        assert_eq!(
            scan_with(&full(), &[(it, "#![evil::all]\n#[test]\nfn t() {}\n")]).unwrap_err(),
            refused("test file (inner attribute)", "evil::all").replace(LIB, it)
        );
        let bench = "flynnos/crates/nav/benches/b.rs";
        assert_eq!(
            scan_with(&full(), &[(bench, "#[evil]\nfn main() {}\n")]).unwrap_err(),
            refused("fn `main`", "evil").replace(LIB, bench)
        );
        // Not test code: an example, a build script, the shipped lib's inner attributes.
        for free in [
            "flynnos/crates/nav/examples/e.rs",
            "flynnos/crates/nav/build.rs",
        ] {
            let r = scan_with(&full(), &[(free, "#![evil::all]\n#[evil]\nfn main() {}\n")]);
            assert!(r.is_ok(), "{free}: {r:?}");
        }
        assert!(lib("#![evil::all]\n#[test]\nfn t() {}\n").is_ok());
    }

    #[test]
    fn the_modules_around_a_test_are_held_to_the_list() {
        let e = lib("#[evil::wrap(1)]\nmod outer {\n    mod inner {\n        #[test]\n        fn t() {}\n    }\n}\n").unwrap_err();
        assert_eq!(
            e,
            "product-test-attribute: flynnos/crates/nav/src/lib.rs: module `outer` around a test function or test code carries `#[evil::wrap]`, which is not in locks/product/test-attributes; a test function or test module under the product root may carry only `#[test]` and the attributes that list names (adding a name needs a FLYNN KEY card); refused"
        );
        // The nearest... the outermost bad module is named; test code inside counts as well.
        let e = lib("#[a]\nmod outer {\n    #[b]\n    mod inner {\n        #[cfg(test)]\n        fn helper() {}\n    }\n}\n").unwrap_err();
        assert!(
            e.contains("module `outer` around a test function or test code carries `#[a]`"),
            "{e}"
        );
        let e = lib("mod outer {\n    #[b]\n    mod inner {\n        #[cfg(test)]\n        mod tests {}\n    }\n}\n").unwrap_err();
        assert!(
            e.contains("module `outer::inner` around a test function or test code carries `#[b]`"),
            "{e}"
        );
        // A `mod x;` declaration counts for the file it names.
        let e = scan_with(
            SEED,
            &[
                (LIB, "#[evil]\nmod sub;\n"),
                ("flynnos/crates/nav/src/sub.rs", "#[test]\nfn t() {}\n"),
            ],
        )
        .unwrap_err();
        assert_eq!(
            e,
            "product-test-attribute: flynnos/crates/nav/src/sub.rs: module `sub` around a test function or test code carries `#[evil]`, which is not in locks/product/test-attributes; a test function or test module under the product root may carry only `#[test]` and the attributes that list names (adding a name needs a FLYNN KEY card); refused"
        );
        // No test inside: the module's attributes are its own business.
        assert!(
            lib("#[evil::wrap]\nmod outer {\n    pub fn y() {}\n}\n#[test]\nfn t() {}\n").is_ok()
        );
        // Listed attributes on the way down are fine.
        assert!(
            lib("#[cfg(unix)]\n#[allow(unused)]\nmod outer {\n    #[test]\n    fn t() {}\n}\n")
                .is_ok()
        );
    }

    #[test]
    fn a_guarded_name_may_not_be_bound_to_something_else() {
        let bind = |stmt: &str, path: &str, name: &str| {
            assert_eq!(
                lib(&format!("{stmt}\n#[test]\nfn t() {{}}\n")).unwrap_err(),
                format!(
                    "product-test-attribute: {LIB}: `use {path}` binds the name `{name}`, which locks/product/test-attributes or `#[test]` gives a meaning (an attribute written `#[{name}]` would then be another macro); import a listed attribute by its own path and name only; refused"
                ),
                "{stmt}"
            );
        };
        bind("use evil::rewrite as test;", "evil::rewrite", "test");
        bind("use evil::test;", "evil::test", "test");
        // `test` may not be bound at all, not even to a listed attribute.
        bind("use ::tokio::test;", "tokio::test", "test");
        bind("use test;", "test", "test");
        bind("pub(crate) use ::evil::x as rstest;", "evil::x", "rstest");
        bind("use evil::{a, deep::{b as case}};", "evil::deep::b", "case");
        bind("use evil::{self as tokio};", "evil", "tokio");
        bind("use evil::tokio::{self};", "evil::tokio", "tokio");
        bind(
            "use rstest::rstest as fixture;",
            "rstest::rstest",
            "fixture",
        );
        bind("use crate::rstest;", "crate::rstest", "rstest");
        bind("use tokio::test as rustfmt;", "tokio::test", "rustfmt");
        bind("fn f() {\n    use evil::skip;\n}", "evil::skip", "skip");
        bind(
            "macro_rules! m {\n    () => { use evil::x as test_case; };\n}",
            "evil::x",
            "test_case",
        );
        for ok in [
            "use rstest::rstest;",
            "use rstest::{fixture, rstest};",
            "use tokio;",
            "use tokio::{self, time::{self, Duration}};",
            "use evil::test as _;",
            "use evil::test as other;",
            "use super::*;",
            "use std::path;",
            "use crate::doc;",
            "use a::test::b;",
            "use a::tokio::b;",
            "extern crate tokio;",
            "extern crate tokio as tokio;",
            "extern crate evil as other;",
            "mod test {}",
            "mod case {}",
            "mod tokio_util {}",
        ] {
            let r = lib(&format!("{ok}\n#[test]\nfn t() {{}}\n"));
            assert!(r.is_ok(), "{ok}: {r:?}");
        }
        let ext = |from: &str, to: &str| {
            format!(
                "product-test-attribute: {LIB}: `extern crate {from} as {to}` binds a crate to a name locks/product/test-attributes or `#[test]` gives a meaning; refused"
            )
        };
        assert_eq!(
            lib("extern crate evil as tokio;\n").unwrap_err(),
            ext("evil", "tokio")
        );
        assert_eq!(
            lib("extern crate evil as test;\n").unwrap_err(),
            ext("evil", "test")
        );
        assert_eq!(
            lib("extern crate test;\n").unwrap_err(),
            ext("test", "test")
        );
        assert_eq!(
            lib("mod rstest {\n    pub fn x() {}\n}\n").unwrap_err(),
            format!(
                "product-test-attribute: {LIB}: module `rstest` is named like a crate locks/product/test-attributes names (`#[rstest::..]` would then be this module's macro); refused"
            )
        );
        assert!(lib("fn f() {\n    mod test_case {}\n}\n").is_err());
        // Gate code is not held to any of this.
        let gate = scan(&tree(&[
            (
                "crates/demo/Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n",
            ),
            (
                "crates/demo/src/lib.rs",
                "use evil::rewrite as test;\nmod tokio {}\n#[evil]\n#[test]\nfn t() {}\nevil::wrap! {\n    #[test]\n    fn u() {}\n}\n",
            ),
        ]));
        assert_eq!(gate.unwrap().tests.len(), 1);
    }

    #[test]
    fn macro_use_on_a_crate_and_no_main_are_refused() {
        let mu = |name: &str| {
            format!(
                "product-test-attribute: {LIB}: `#[macro_use] extern crate {name}` brings every macro of that crate into scope under no name the scan can read (one of them could be `test` or a listed attribute); import macros by path; refused"
            )
        };
        assert_eq!(
            lib("#[macro_use]\nextern crate evil;\n").unwrap_err(),
            mu("evil")
        );
        for src in [
            "#[macro_use(a, b)]\n#[allow(unused)]\npub(crate) extern crate evil;\n",
            "#[cfg_attr(test, macro_use)]\npub extern crate evil;\n",
            "#[allow(unused)]\n#[macro_use]\n/// Doc.\nextern crate evil;\n",
            "fn f() {\n    #[macro_use]\n    extern crate evil;\n}\n",
        ] {
            assert_eq!(lib(src).unwrap_err(), mu("evil"), "{src}");
        }
        // On a module it names local macro_rules only; without it a crate is a crate.
        for ok in [
            "#[macro_use]\nmod macros {}\n",
            "extern crate evil;\n",
            "#[allow(unused)]\nextern crate evil;\n",
            "#[macro_use]\npub mod m {}\nextern crate evil;\n",
        ] {
            let r = lib(ok);
            assert!(r.is_ok(), "{ok}: {r:?}");
        }
        // ...but a test module may not carry it (it is not on the list).
        assert_eq!(
            lib("#[cfg(test)]\n#[macro_use]\nmod tests {}\n").unwrap_err(),
            refused("module `tests`", "macro_use")
        );
        let nm = |file: &str| {
            format!(
                "product-no-main: {file}: `#![no_main]` in product code: with a `main` symbol from elsewhere it is a test harness of its own, which needs a FLYNN KEY card (`harness = false`); refused"
            )
        };
        assert_eq!(lib("#![no_main]\n").unwrap_err(), nm(LIB));
        assert_eq!(
            lib("#![cfg_attr(test, no_main)]\npub fn n() {}\n").unwrap_err(),
            nm(LIB)
        );
        assert_eq!(
            lib("mod m {\n    #![cfg_attr(all(), allow(unused), no_main)]\n}\n").unwrap_err(),
            nm(LIB)
        );
        let it = "flynnos/crates/nav/tests/it.rs";
        assert_eq!(
            scan_with(SEED, &[(it, "#![no_main]\n")]).unwrap_err(),
            nm(it)
        );
        let bin = "flynnos/crates/nav/src/main.rs";
        assert_eq!(
            scan_with(SEED, &[(bin, "#![no_main]\n")]).unwrap_err(),
            nm(bin)
        );
        // Other inner attributes of shipped code, and the words elsewhere, are fine.
        assert!(
            lib("#![no_std]\npub fn no_main() {}\n#[doc = \"no_main\"]\npub fn d() {}\n").is_ok()
        );
        // Gate code keeps its own rules.
        let gate = scan(&tree(&[
            (
                "crates/demo/Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n",
            ),
            (
                "crates/demo/src/lib.rs",
                "#![no_main]\n#[macro_use]\nextern crate evil;\n",
            ),
        ]));
        assert!(gate.is_ok(), "{gate:?}");
    }

    #[test]
    fn glob_imports_may_not_reach_a_module_that_holds_tests() {
        let glob = |path: &str| {
            format!(
                "product-test-attribute: {LIB}: `use {path}::*` is a glob import from another crate in a module that holds tests (it could bind `test` or a listed name to another macro); import by name; refused"
            )
        };
        // In a test module, in a module with a test function, with test-only code.
        assert_eq!(
            lib("#[cfg(test)]\nmod tests {\n    use evil::prelude::*;\n    #[test]\n    fn t() {}\n}\n").unwrap_err(),
            glob("evil::prelude")
        );
        assert_eq!(
            lib("use evil::*;\n#[test]\nfn t() {}\n").unwrap_err(),
            glob("evil")
        );
        assert_eq!(
            lib("use a::{b, c::*};\n#[tokio::test]\nasync fn t() {}\n").unwrap_err(),
            glob("a::c")
        );
        assert_eq!(
            lib("use std::collections::*;\n#[cfg(test)]\nfn helper() {}\n").unwrap_err(),
            glob("std::collections")
        );
        assert_eq!(
            lib("pub use ::crate_x::*;\n#[test]\nfn t() {}\n").unwrap_err(),
            glob("crate_x")
        );
        assert_eq!(
            lib("use ::self::x::*;\n#[test]\nfn t() {}\n").unwrap_err(),
            glob("self::x")
        );
        for item in [
            "use x::y;",
            "impl S {}",
            "struct S;",
            "const C: u8 = 1;",
            "static C: u8 = 1;",
            "m!();",
        ] {
            let e = lib(&format!("use evil::*;\n#[cfg(test)]\n{item}\n")).unwrap_err();
            assert_eq!(e, glob("evil"), "{item}");
        }
        let it = "flynnos/crates/nav/tests/it.rs";
        assert_eq!(
            scan_with(SEED, &[(it, "use evil::*;\n")]).unwrap_err(),
            glob("evil").replace(LIB, it)
        );
        // A glob of the crate's own modules is fine on its own...
        let own = "pub fn n() {}\nmod a {\n    pub fn x() {}\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    use crate::a::*;\n    use self::inner::*;\n    mod inner {}\n    #[test]\n    fn t() {}\n}\n";
        assert!(lib(own).is_ok());
        // ...and a glob of another crate is fine where no test is held and
        // no test module globs the crate's own modules...
        let ext = "use dep::prelude::*;\npub fn n() {}\n#[cfg(test)]\nmod tests {\n    use super::n;\n    #[test]\n    fn t() {}\n}\n";
        assert!(lib(ext).is_ok());
        // ...but both in one package are refused, in one file or two.
        let both = lib(
            "use dep::prelude::*;\npub fn n() {}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() {}\n}\n",
        );
        assert_eq!(
            both.unwrap_err(),
            format!(
                "product-test-attribute: `use super::*` ({LIB}) in a module that holds tests can pass on what `use dep::prelude::*` ({LIB}) brings in from another crate (it could bind `test` or a listed name to another macro); import by name on one side; refused"
            )
        );
        let two = scan_with(
            SEED,
            &[
                (
                    LIB,
                    "mod a;\n#[cfg(test)]\nmod tests {\n    use crate::a::*;\n}\n",
                ),
                ("flynnos/crates/nav/src/a.rs", "use dep::*;\n"),
            ],
        );
        assert!(
            two.unwrap_err().starts_with(&format!("product-test-attribute: `use crate::a::*` ({LIB}) in a module that holds tests can pass on what `use dep::*` (flynnos/crates/nav/src/a.rs)")),
        );
        // Another product package's glob is not this package's.
        let other = scan_with(
            SEED,
            &[
                (LIB, "#[cfg(test)]\nmod tests {\n    use super::*;\n}\n"),
                (
                    "flynnos/crates/b/Cargo.toml",
                    "[package]\nname = \"b\"\nversion = \"0.0.0\"\n",
                ),
                ("flynnos/crates/b/src/lib.rs", "use dep::*;\n"),
            ],
        );
        assert!(other.is_ok(), "{other:?}");
        // A parent module that only holds a test module is not itself a holder.
        assert!(
            lib("use dep::*;\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n").is_ok()
        );
        // Gate code: untouched.
        let gate = scan(&tree(&[
            (
                "crates/demo/Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n",
            ),
            (
                "crates/demo/src/lib.rs",
                "use evil::*;\n#[test]\nfn t() {}\n",
            ),
        ]));
        assert!(gate.is_ok());
    }

    #[test]
    fn use_leaves_reads_every_shape() {
        let l = |s: &str| {
            let v: Vec<TokenTree> = toks(s).into_iter().collect();
            let mut out = vec![];
            use_leaves(&v, &[], &mut out);
            out.into_iter()
                .map(|(p, n)| format!("{}={}", p.join("::"), n.unwrap_or_else(|| "-".into())))
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(l("a::b; c::d"), "a::b=b");
        assert_eq!(l("::a::b as c;"), "a::b=c");
        assert_eq!(l("a::*;"), "a=*");
        assert_eq!(l("a::b as _;"), "a::b=-");
        assert_eq!(
            l("a::{self, b::{c, d as e, *}, f};"),
            "a=a a::b::c=c a::b::d=e a::b=* a::f=f"
        );
        assert_eq!(l("self::x;"), "self::x=x");
        assert_eq!(l("{a, b};"), "a=a b=b");
        assert_eq!(l(";"), "");
        let m =
            |s: &str, i: usize| macro_path(&toks(s).into_iter().collect::<Vec<_>>(), i).join("::");
        assert_eq!(m("a::b::c!()", 6), "a::b::c");
        assert_eq!(m("x + c!()", 2), "c");
        assert_eq!(m("::c!()", 2), "c");
        assert_eq!(m("a:c!()", 2), "c");
    }

    #[test]
    fn macros_that_hold_tests_are_checked() {
        // A macro_rules body is read like a test function.
        assert_eq!(
            lib("macro_rules! each {\n    ($n:ident) => {\n        #[evil::rewrite]\n        #[test]\n        fn $n() {}\n    };\n}\n").unwrap_err(),
            refused("a test inside `macro_rules!`", "evil::rewrite")
        );
        assert!(lib("macro_rules! each {\n    ($n:ident) => {\n        #[test]\n        #[ignore]\n        fn $n() {}\n    };\n}\n").is_ok());
        // No test inside: its attributes are not this rule's.
        assert!(
            lib(
                "macro_rules! other {\n    () => {\n        #[evil]\n        fn x() {}\n    };\n}\n"
            )
            .is_ok()
        );
        // Another macro handed test functions must be a `macro` entry.
        let wrapped = "evil::wrap! {\n    #[test]\n    fn t() {}\n}\n";
        assert_eq!(
            lib(wrapped).unwrap_err(),
            format!(
                "product-test-attribute: {LIB}: macro `evil::wrap!` is handed test functions and is not a `macro` entry of locks/product/test-attributes (a macro can rewrite the tests it is given); refused"
            )
        );
        assert!(
            lib("fn f() {\n    wrap!(#[tokio::test] async fn t() {});\n}\n")
                .unwrap_err()
                .contains("macro `wrap!` is handed test functions")
        );
        assert!(
            lib("each! { #[rstest] fn t() {} }\n")
                .unwrap_err()
                .contains("macro `each!`")
        );
        let listed = format!("{SEED}macro evil::wrap\n");
        assert!(scan_with(&listed, &[(LIB, wrapped)]).is_ok());
        assert!(
            scan_with(
                &listed,
                &[(LIB, "wrap! {\n    #[test]\n    fn t() {}\n}\n")]
            )
            .is_ok()
        );
        assert!(
            scan_with(
                &listed,
                &[(LIB, "other::wrap! {\n    #[test]\n    fn t() {}\n}\n")]
            )
            .is_err()
        );
        // ...and what it is handed is still read.
        assert_eq!(
            scan_with(
                &listed,
                &[(
                    LIB,
                    "evil::wrap! {\n    #[bad]\n    #[test]\n    fn t() {}\n}\n"
                )]
            )
            .unwrap_err(),
            refused("a test inside `evil::wrap!`", "bad")
        );
        // A `with` entry of the same path is not a macro entry.
        assert!(scan_with(&format!("{SEED}with evil::wrap\n"), &[(LIB, wrapped)]).is_err());
        // Macros without tests in their arguments are plain code.
        assert!(lib("evil::make! { a b c }\nfn f() {\n    println!(\"#[test]\");\n    let _ = vec![1];\n}\n").is_ok());
    }

    #[test]
    fn files_no_target_walks_are_read_as_tokens() {
        let fx = "flynnos/crates/nav/tests/fixtures/x.rs";
        // Included by a test: test code throughout.
        let it = (
            "flynnos/crates/nav/tests/it.rs",
            "include!(\"fixtures/x.rs\");\n",
        );
        assert_eq!(
            scan_with(&full(), &[it, (fx, "#[evil]\n#[test]\nfn t() {}\n")]).unwrap_err(),
            refused("a file test code includes", "evil").replace(LIB, fx)
        );
        assert!(scan_with(&full(), &[it, (fx, "#[test]\n#[ignore]\nfn t() {}\n")]).is_ok());
        // Built by nothing: names and macros are still read.
        assert!(
            scan_with(&full(), &[(fx, "use evil::x as test;\n")])
                .unwrap_err()
                .contains("binds the name `test`")
        );
        assert!(scan_with(&full(), &[(fx, "#[evil]\nfn data() {}\n")]).is_ok());
    }

    #[test]
    fn a_manifest_may_not_rename_a_listed_crate() {
        let nav = |more: &str| {
            let m = format!("{NAV_TOML}{more}");
            scan_with(&full(), &[(NAV, &m)])
        };
        assert_eq!(
            nav("[dev-dependencies]\ntokio = { package = \"evil-rt\", version = \"1\" }\n")
                .unwrap_err(),
            "product-test-attribute: flynnos/crates/nav/Cargo.toml: [dev-dependencies] `tokio` renames package \"evil-rt\" to a crate locks/product/test-attributes names (its attributes would then come from another crate); refused"
        );
        assert!(
            nav("[dependencies]\ntest-case = { package = \"x\", version = \"1\" }\n")
                .unwrap_err()
                .contains("[dependencies] `test-case` renames package \"x\"")
        );
        assert!(
            nav("[dependencies]\nrstest = { package = 1 }\n")
                .unwrap_err()
                .contains("`rstest` renames package 1")
        );
        assert!(nav("[workspace.dependencies]\nrstest = { package = \"y\" }\n").is_err());
        for ok in [
            "[dependencies]\ntokio = { package = \"tokio\", version = \"1\" }\n",
            "[dependencies]\ntest_case = { package = \"test-case\", version = \"3\" }\n",
            "[dependencies]\nrt = { package = \"tokio\", version = \"1\" }\n",
            "[dependencies]\nserde = { package = \"serde_fork\", version = \"1\" }\n",
            "[dependencies]\ntokio = \"1\"\n",
        ] {
            assert!(nav(ok).is_ok(), "{ok}");
        }
        // A listed crate may not be patched, replaced or taken from
        // anywhere but crates.io: inside the product root too.
        let ws = |more: &str| {
            let m = format!("[workspace]\nmembers = [\"crates/*\"]\n{more}");
            scan_with(SEED, &[("flynnos/Cargo.toml", &m)])
        };
        assert_eq!(
            ws("[patch.crates-io]\ntokio = { path = \"crates/mytokio\" }\n").unwrap_err(),
            "product-test-attribute: flynnos/Cargo.toml: [patch.crates-io] `tokio` replaces a crate locks/product/test-attributes names (its attributes would then come from another crate); refused"
        );
        assert!(
            ws("[patch.\"https://x\"]\ntokio = { version = \"1\" }\n")
                .unwrap_err()
                .contains("` replaces a crate")
        );
        assert_eq!(
            ws("[replace]\n\"tokio:1.0.0\" = { path = \"crates/t\" }\n").unwrap_err(),
            "product-test-attribute: flynnos/Cargo.toml: [replace] `tokio:1.0.0` replaces a crate locks/product/test-attributes names (its attributes would then come from another crate); refused"
        );
        assert!(ws("[patch.crates-io]\nserde = { path = \"crates/serde\" }\n").is_ok());
        for (key, val) in [
            ("path", "\"../t\""),
            ("git", "\"https://x\""),
            ("registry", "\"mine\""),
            ("registry-index", "\"https://x\""),
        ] {
            assert_eq!(
                nav(&format!("[dependencies]\ntokio = {{ {key} = {val} }}\n")).unwrap_err(),
                format!(
                    "product-test-attribute: flynnos/crates/nav/Cargo.toml: [dependencies] `tokio` takes a crate locks/product/test-attributes names from `{key}`, not from crates.io (its attributes would then come from another crate); refused"
                ),
            );
            assert!(
                nav(&format!("[dependencies]\nother = {{ {key} = {val} }}\n")).is_ok(),
                "{key}"
            );
        }
        let named = |manifest: &str| scan_with(&full(), &[(NAV, manifest)]).unwrap_err();
        assert_eq!(
            named("[package]\nname = \"test-case\"\nversion = \"0.0.0\"\n"),
            "product-test-attribute: flynnos/crates/nav/Cargo.toml: product package `test-case` is named like a crate locks/product/test-attributes names (its attributes would then come from another crate); refused"
        );
        assert_eq!(
            named("[package]\nname = \"nav\"\nversion = \"0.0.0\"\n[lib]\nname = \"tokio\"\n"),
            "product-test-attribute: flynnos/crates/nav/Cargo.toml: product lib target `tokio` is named like a crate locks/product/test-attributes names (its attributes would then come from another crate); refused"
        );
        assert!(
            scan_with(
                SEED,
                &[(
                    NAV,
                    "[package]\nname = \"nav\"\nversion = \"0.0.0\"\n[lib]\nname = \"navlib\"\n"
                )]
            )
            .is_ok()
        );
        // A bad list is refused as soon as there is product code.
        assert_eq!(
            scan_with("oops\n", &[]).unwrap_err(),
            "product-test-attribute: locks/product/test-attributes:1: want `<kind> <path>`"
        );
    }
}
