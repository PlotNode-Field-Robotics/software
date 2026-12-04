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
//! - `macro PATH`: a function-like macro that may be handed test functions;
//! - `reserved NAME`: a crate name guarded like a listed crate (rule 4),
//!   though none of its attributes is allowed (D-159).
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
//!    crate`; a `use` or `extern crate` that binds one of Rust's standard
//!    derive names to anything outside `std`, `core`, `alloc` or the crate
//!    itself (`derive` takes only those names, D-159). In manifests the
//!    first segment of an entry (or a reserved name) is its crates.io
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
//! 7. Standard derive names through the crate's own paths: a `use` that
//!    binds one of them from a path starting with `crate`, `self` or
//!    `super` must name a struct, enum, trait or `macro_rules!` the same
//!    crate defines, through modules it defines (`extern crate evil;` or
//!    `use evil;` at the root, then `use crate::evil::PartialEq;`, is
//!    refused). The scan follows the target's module tree for this.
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
    Reserved,
}

/// One line of the list: kind, path, and the argument names the
/// attribute may be written with (B1 of the v3 review: `crate = ".."` on
/// `tokio::test` swaps the runtime).
type Entry = (Kind, Vec<String>, Vec<String>);

/// Crate roots a product crate may glob-import and may not re-bind.
const STD_ROOTS: [&str; 3] = ["std", "core", "alloc"];

/// D-159: the only names `derive` takes in product test code, Rust's
/// standard derives. A `use` from another crate may not bind them.
const STD_DERIVES: [&str; 9] = [
    "Clone",
    "Copy",
    "Debug",
    "Default",
    "Eq",
    "Hash",
    "Ord",
    "PartialEq",
    "PartialOrd",
];

#[derive(Debug, Default)]
pub struct Allow {
    entries: Vec<Entry>,
}

fn plain_ident(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

impl Allow {
    pub fn parse(text: &str) -> Result<Allow, String> {
        let mut entries: Vec<Entry> = vec![];
        for (n, l) in text.lines().enumerate() {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let bad = |why: &str| format!("{RULE}: {LIST}:{}: {why}", n + 1);
            let f: Vec<&str> = l.split_whitespace().collect();
            let [kind, path, args @ ..] = f.as_slice() else {
                return Err(bad("want `<kind> <path> [argument ..]`"));
            };
            let kind = match *kind {
                "test" => Kind::Test,
                "cases" => Kind::Cases,
                "with" => Kind::With,
                "builtin" => Kind::Builtin,
                "macro" => Kind::Macro,
                "reserved" => Kind::Reserved,
                _ => {
                    return Err(bad(
                        "unknown kind (want test, cases, with, builtin, macro or reserved)",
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
            if kind == Kind::Reserved && segs.len() != 1 {
                return Err(bad("a reserved crate is a single name"));
            }
            if !args.iter().all(|a| plain_ident(a)) {
                return Err(bad("an argument is not a plain name"));
            }
            if !args.is_empty() && matches!(kind, Kind::Builtin | Kind::Macro | Kind::Reserved) {
                return Err(bad("only test, cases and with entries take argument names"));
            }
            if segs == ["test"] {
                return Err(bad("`test` is always allowed and may not be listed"));
            }
            let is_macro = kind == Kind::Macro;
            if entries
                .iter()
                .any(|(k, s, _)| (*k == Kind::Macro) == is_macro && *s == segs)
            {
                return Err(bad("duplicate entry"));
            }
            entries.push((kind, segs, args.iter().map(|a| a.to_string()).collect()));
        }
        Ok(Allow { entries })
    }

    /// The entry a written attribute (or, `macros`, a macro call) is;
    /// a reserved name is none.
    fn entry(&self, path: &[String], macros: bool) -> Option<&Entry> {
        self.entries
            .iter()
            .filter(|(k, _, _)| *k != Kind::Reserved && (*k == Kind::Macro) == macros)
            .find(|(_, e, _)| {
                e == path || (path.len() == 1 && e.len() > 1 && e.last() == path.last())
            })
    }

    fn find(&self, path: &[String], macros: bool) -> Option<Kind> {
        self.entry(path, macros).map(|(k, _, _)| *k)
    }

    /// The kind of a written attribute, if it is allowed.
    #[cfg(test)]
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

    /// Names nothing in a product crate may bind (a `use`, an `extern
    /// crate`, a module, a `macro_rules!`): `test`, the first and last
    /// segment of every entry that is not a builtin attribute, and `std`,
    /// `core`, `alloc` (the only crates a glob import may name).
    fn guarded(&self, name: &str) -> bool {
        name == "test"
            || STD_ROOTS.contains(&name)
            || self
                .entries
                .iter()
                .filter(|(k, _, _)| *k != Kind::Builtin)
                .any(|(_, e, _)| {
                    e.first().is_some_and(|f| f == name) || e.last().is_some_and(|l| l == name)
                })
    }

    /// Crates the list names: the first segment of an entry with a path,
    /// and every reserved name.
    fn names_crate(&self, name: &str) -> bool {
        self.entries.iter().any(|(k, e, _)| {
            (e.len() > 1 || *k == Kind::Reserved) && e[0] == super::product::fold_name(name)
        })
    }

    /// A root no module or macro may be named like: `test`, a listed
    /// crate, `std`, `core`, `alloc`.
    fn root(&self, name: &str) -> bool {
        name == "test" || STD_ROOTS.contains(&name) || self.names_crate(name)
    }

    /// Is `path` exactly a listed path (of any kind)?
    fn listed(&self, path: &[String]) -> bool {
        self.entries.iter().any(|(_, e, _)| e == path)
    }

    /// Why this written attribute is not allowed, if it is not: an
    /// unlisted path, or arguments the list does not allow for it.
    fn problem(&self, path: &[String], args: &Args) -> Option<String> {
        let shown = path.join("::");
        if path == ["test"] {
            return (*args != Args::None).then(|| {
                "`#[test]` with arguments, which the built-in `#[test]` never takes".to_string()
            });
        }
        let Some((kind, _, allowed)) = self.entry(path, false) else {
            return Some(format!(
                "`#[{}]`, which is not in {LIST}",
                truncate(&shown, 80)
            ));
        };
        if *kind == Kind::Builtin && shown == "derive" {
            return derive_problem(args);
        }
        if *kind == Kind::Builtin {
            // S1: a bare `should_panic` passes on any panic at all.
            let expected = |ts: &TokenStream| {
                let v: Vec<TokenTree> = ts.clone().into_iter().collect();
                match v.as_slice() {
                    [
                        TokenTree::Ident(i),
                        TokenTree::Punct(p),
                        TokenTree::Literal(l),
                    ] => {
                        ident_name(i) == "expected"
                            && p.as_char() == '='
                            && syn::parse_str::<syn::LitStr>(&l.to_string())
                                .is_ok_and(|s| !s.value().is_empty())
                    }
                    _ => false,
                }
            };
            let ok = shown != "should_panic" || matches!(args, Args::List(ts) if expected(ts));
            return (!ok).then(|| {
                "`#[should_panic]` without exactly one non-empty `expected = \"..\"` (a bare or empty one passes on any panic)".to_string()
            });
        }
        let bad = match args {
            Args::None => None,
            Args::Value => Some("=".to_string()),
            Args::List(ts) => split_commas(ts).iter().find_map(|part| {
                let v: Vec<TokenTree> = part.clone().into_iter().collect();
                let name = match v.first() {
                    Some(TokenTree::Ident(i)) => ident_name(i),
                    _ => return Some(truncate(&part.to_string(), 40)),
                };
                let plain = v.len() == 1 || is_punct(v.get(1), '=');
                (!(plain && allowed.contains(&name))).then_some(name)
            }),
        };
        bad.map(|b| {
            format!(
                "`#[{}]` with argument `{}`, which {LIST} does not allow for it (allowed: {})",
                truncate(&shown, 80),
                truncate(&b, 40),
                if allowed.is_empty() {
                    "none".to_string()
                } else {
                    allowed.join(", ")
                }
            )
        })
    }
}

/// D-159: `derive` in product test code takes a list of Rust's standard
/// derives, each a single name; why these arguments are not that, if not.
fn derive_problem(args: &Args) -> Option<String> {
    let want = format!(
        "in product test code `derive` takes only a list of Rust's standard derives ({}), each by its single name",
        STD_DERIVES.join(", ")
    );
    let Args::List(ts) = args else {
        return Some(format!("`#[derive]` without a list of derives; {want}"));
    };
    split_commas(ts).iter().find_map(|part| {
        let v: Vec<TokenTree> = part.clone().into_iter().collect();
        let ok = matches!(v.as_slice(), [TokenTree::Ident(i)] if STD_DERIVES.contains(&ident_name(i).as_str()));
        (!ok).then(|| {
            format!(
                "`#[derive(..)]` with `{}`; {want}",
                truncate(&part.to_string(), 80)
            )
        })
    })
}

/// How an attribute is written after its path.
#[derive(Clone, Debug)]
pub enum Args {
    /// `#[a]`
    None,
    /// `#[a = ..]`
    Value,
    /// `#[a(..)]`
    List(TokenStream),
}

impl PartialEq for Args {
    fn eq(&self, o: &Args) -> bool {
        match (self, o) {
            (Args::None, Args::None) | (Args::Value, Args::Value) => true,
            (Args::List(a), Args::List(b)) => a.to_string() == b.to_string(),
            _ => false,
        }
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
/// its brackets): itself, or what `cfg_attr(..)` / `unsafe(..)` wrap, each
/// with its arguments. A macro variable (`#[$m]`) stands for nothing here:
/// its tokens are checked where they are written. `Err`: tokens that are no
/// attribute path.
pub fn flatten_args(ts: &TokenStream) -> Result<Vec<(Vec<String>, Args)>, String> {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    if is_punct(v.first(), '$') {
        return Ok(vec![]);
    }
    let (path, used) = read_path(&v);
    if path.is_empty() {
        return Err(truncate(&ts.to_string(), 80));
    }
    let args = match v.get(used) {
        None => Args::None,
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
            Args::List(g.stream())
        }
        Some(_) => Args::Value,
    };
    match (path.len() == 1, path[0].as_str(), &args) {
        (true, "cfg_attr", Args::List(g)) => {
            let mut out = vec![];
            for part in split_commas(g).iter().skip(1) {
                out.extend(flatten_args(part)?);
            }
            Ok(out)
        }
        (true, "unsafe", Args::List(g)) => flatten_args(g),
        _ => Ok(vec![(path, args)]),
    }
}

/// As [`flatten_args`], the paths alone.
pub fn flatten(ts: &TokenStream) -> Result<Vec<Vec<String>>, String> {
    flatten_args(ts).map(|v| v.into_iter().map(|(p, _)| p).collect())
}

/// The refusal for `what` carrying a disallowed attribute; `why` is the
/// clause [`Allow::problem`] gives.
pub fn refusal(file: &str, what: &str, why: &str) -> String {
    format!(
        "{RULE}: {}: {what} carries {why}; a test function or test module under the product root may carry only `#[test]` and the attributes that list names (adding a name needs a FLYNN KEY card); refused",
        truncate(file, 160)
    )
}

/// Why the first disallowed attribute among `attrs` (the tokens between
/// the brackets) is not allowed.
fn first_bad(allow: &Allow, attrs: impl IntoIterator<Item = TokenStream>) -> Option<String> {
    for ts in attrs {
        match flatten_args(&ts) {
            Ok(all) => {
                if let Some(why) = all.iter().find_map(|(p, a)| allow.problem(p, a)) {
                    return Some(why);
                }
            }
            Err(t) => return Some(format!("`#[{t}]`, which is not in {LIST}")),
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
pub fn attr_groups(ts: &TokenStream, out: &mut Vec<TokenStream>) {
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
                        // B2 (a): `use super::*` passes on what a parent
                        // glob-imports, so no product module may
                        // glob-import another crate.
                        let own = ["crate", "self", "super"];
                        if name.as_deref() == Some("*")
                            && !path.first().is_some_and(|f| {
                                own.contains(&f.as_str()) || STD_ROOTS.contains(&f.as_str())
                            })
                        {
                            return refuse(format!(
                                "`use {}::*` is a glob import from another crate (it could bind `test` or a listed name to another macro, here or behind a `use super::*`); import by name",
                                truncate(&path.join("::"), 120)
                            ));
                        }
                        // D-159: `#[derive(PartialEq)]` would resolve to
                        // the import.
                        if let Some(n) = name.as_deref().filter(|n| STD_DERIVES.contains(n))
                            && !path.first().is_some_and(|f| {
                                own.contains(&f.as_str()) || STD_ROOTS.contains(&f.as_str())
                            })
                        {
                            return refuse(format!(
                                "`use {}` binds the name `{n}` of a standard derive to another crate's item (`#[derive({n})]` would then run it); derive only Rust's own",
                                truncate(&path.join("::"), 120)
                            ));
                        }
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
                    let derive = STD_DERIVES.contains(&to.as_str())
                        && !STD_ROOTS.contains(&from.as_str())
                        && from != "self";
                    if to == "test" || (from != to && allow.guarded(&to)) || derive {
                        return refuse(format!(
                            "`extern crate {from} as {to}` binds a crate to a name {LIST} or `#[test]` gives a meaning"
                        ));
                    }
                }
                "mod" => {
                    if let Some(name) = word(i + 1).filter(|n| allow.root(n)) {
                        return refuse(format!(
                            "module `{name}` is named like `test` or a crate {LIST} relies on (`#[{name}::..]` would then be this module's macro)"
                        ));
                    }
                }
                "macro_rules"
                    if is_punct(v.get(i + 1), '!')
                        && word(i + 2).is_some_and(|n| allow.guarded(&n)) =>
                {
                    return refuse(format!(
                        "macro `{}` is named like `test` or a name {LIST} gives a meaning",
                        word(i + 2).unwrap_or_default()
                    ));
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

/// Rule 7 of the module docs: what one crate (a target's module tree)
/// defines, as the scan can see it: every module path (the root is the
/// empty path), and the full path of every struct, enum, trait and
/// `macro_rules!` written directly in a module (not in a fn body, an impl
/// or a macro).
#[derive(Debug, Default)]
pub struct Defs {
    mods: std::collections::BTreeSet<Vec<String>>,
    items: std::collections::BTreeSet<Vec<String>>,
}

/// A keyword as written (`r#mod` is a name, not the keyword).
fn keyword(t: Option<&TokenTree>, k: &str) -> bool {
    matches!(t, Some(TokenTree::Ident(id)) if *id == k)
}

/// Adds what one file of module `modpath` defines to `defs`; inline
/// modules are followed, other groups are not module scope.
pub fn collect_defs(ts: &TokenStream, modpath: &[String], defs: &mut Defs) {
    defs.mods.insert(modpath.to_vec());
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    for (i, t) in v.iter().enumerate() {
        let Some(TokenTree::Ident(name)) = v.get(i + 1) else {
            continue;
        };
        let mut path = modpath.to_vec();
        path.push(ident_name(name));
        if keyword(Some(t), "mod") {
            if let Some(TokenTree::Group(g)) = v.get(i + 2)
                && g.delimiter() == Delimiter::Brace
            {
                collect_defs(&g.stream(), &path, defs);
            }
            defs.mods.insert(path);
        } else if ["struct", "enum", "trait"]
            .iter()
            .any(|k| keyword(Some(t), k))
        {
            defs.items.insert(path);
        }
    }
    for (i, t) in v.iter().enumerate() {
        if keyword(Some(t), "macro_rules")
            && is_punct(v.get(i + 1), '!')
            && let Some(TokenTree::Ident(n)) = v.get(i + 2)
        {
            let mut path = modpath.to_vec();
            path.push(ident_name(n));
            defs.items.insert(path);
        }
    }
}

/// A `use` that binds a standard derive's name through the crate's own
/// path (`crate`, `self`, `super`): the module it is written in, the
/// imported path and the bound name.
pub type DeriveUse = (Vec<String>, Vec<String>, String);

/// Every [`DeriveUse`] in one file of module `modpath`, at any depth (a fn
/// body resolves `self` and `super` from its module; inline modules are
/// followed).
pub fn derive_uses(ts: &TokenStream, modpath: &[String], out: &mut Vec<DeriveUse>) {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    for (i, t) in v.iter().enumerate() {
        match t {
            TokenTree::Group(g) => {
                let inline_mod = g.delimiter() == Delimiter::Brace
                    && i >= 2
                    && keyword(v.get(i - 2), "mod")
                    && matches!(v.get(i - 1), Some(TokenTree::Ident(_)));
                let mut inner = modpath.to_vec();
                if inline_mod && let Some(TokenTree::Ident(n)) = v.get(i - 1) {
                    inner.push(ident_name(n));
                }
                derive_uses(&g.stream(), &inner, out);
            }
            TokenTree::Ident(id) if *id == "use" && !is_punct(v.get(i + 1), '<') => {
                let mut leaves = vec![];
                use_leaves(&v[i + 1..], &[], &mut leaves);
                for (path, name) in leaves {
                    let own = path
                        .first()
                        .is_some_and(|f| ["crate", "self", "super"].contains(&f.as_str()));
                    if let Some(n) = name.filter(|n| own && STD_DERIVES.contains(&n.as_str())) {
                        out.push((modpath.to_vec(), path, n));
                    }
                }
            }
            _ => {}
        }
    }
}

/// Does `path`, written in module `at`, name an item [`Defs`] holds: a
/// `crate`, `self` or `super` start, then modules the crate defines, then
/// the item?
pub fn resolves_locally(defs: &Defs, at: &[String], path: &[String]) -> bool {
    let (mut cur, mut rest) = match path.first().map(String::as_str) {
        Some("crate") => (vec![], &path[1..]),
        Some("self") => (at.to_vec(), &path[1..]),
        Some("super") => (at.to_vec(), path),
        _ => return false,
    };
    while rest.first().is_some_and(|s| s == "super") {
        if cur.pop().is_none() {
            return false;
        }
        rest = &rest[1..];
    }
    let Some((last, mods)) = rest.split_last() else {
        return false;
    };
    for m in mods {
        cur.push(m.clone());
        if !defs.mods.contains(&cur) {
            return false;
        }
    }
    cur.push(last.clone());
    defs.items.contains(&cur)
}

/// Rule 7: the first [`DeriveUse`] of one crate that does not resolve to
/// one of its own items, as a refusal.
pub fn check_derive_uses(defs: &Defs, uses: &[(String, DeriveUse)]) -> Result<(), String> {
    match uses
        .iter()
        .find(|(_, (at, path, _))| !resolves_locally(defs, at, path))
    {
        Some((file, (_, path, name))) => Err(format!(
            "{RULE}: {}: `use {}` binds the name `{name}` of a standard derive through a path the scan cannot see is a struct, enum, trait or macro defined in this crate (a re-export of another crate there would make `#[derive({name})]` run its derive); derive only Rust's own; refused",
            truncate(file, 160),
            truncate(&path.join("::"), 120)
        )),
        None => Ok(()),
    }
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
    // A dependency key is the extern name its crate is seen under.
    for (what, key, _) in super::product::dep_entries(m) {
        let name = super::product::fold_name(key.split(':').next().unwrap_or(&key));
        if name == "test" || name == "proc_macro" || STD_ROOTS.contains(&name.as_str()) {
            return refuse(format!(
                "{what} `{key}` gives a dependency the name of a compiler crate"
            ));
        }
    }
    // A lib or target name is the extern name its dependents see; a
    // package name is the default lib name.
    let mut names: Vec<(String, String)> = vec![];
    for t in ["package", "lib"] {
        if let Some(n) = table(m, t)
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
        {
            names.push((format!("`{t}.name`"), n.to_string()));
        }
    }
    for t in ["bin", "test", "example", "bench"] {
        let all = m.get(t).and_then(toml::Value::as_array);
        for n in all
            .into_iter()
            .flatten()
            .filter_map(|x| x.get("name"))
            .filter_map(toml::Value::as_str)
        {
            names.push((format!("`{t}.name`"), n.to_string()));
        }
    }
    for (what, n) in names {
        let f = super::product::fold_name(&n);
        if f == "proc_macro" || allow.root(&f) {
            return Err(format!(
                "{}: {}: {what} is `{}`: a product package or target may not be named like `std`, `core`, `alloc`, `test`, `proc_macro` or a crate {LIST} names (dependents would see it under that name); refused",
                super::product::NAME_COLLISION,
                truncate(path, 160),
                truncate(&n, 80)
            ));
        }
    }
    Ok(())
}

/// B2 (d): the product's `Cargo.lock` must take every package named like
/// a listed crate from crates.io. (The scan reads git data and runs no
/// `cargo metadata`; see the module docs for what this cannot see.)
pub fn check_lock(allow: &Allow, path: &str, text: &str) -> Result<(), String> {
    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
    let t: toml::Table = toml::from_str(text).map_err(|e| {
        format!(
            "{RULE}: {}: bad TOML ({}); refused",
            truncate(path, 160),
            truncate(&e.to_string(), 120)
        )
    })?;
    let packages = t.get("package").and_then(toml::Value::as_array);
    for p in packages.into_iter().flatten() {
        let name = p.get("name").and_then(toml::Value::as_str).unwrap_or("");
        let source = p.get("source").and_then(toml::Value::as_str);
        if allow.names_crate(name) && source != Some(CRATES_IO) {
            return Err(format!(
                "{RULE}: {}: package `{}` is named like a crate {LIST} names and comes from {}, not from crates.io; refused",
                truncate(path, 160),
                truncate(name, 80),
                match source {
                    Some(s) => format!("`{}`", truncate(s, 120)),
                    None => "the workspace or a path".to_string(),
                }
            ));
        }
    }
    Ok(())
}

/// The two spellings of crates.io as a package source in `cargo metadata`.
const CRATES_IO_SOURCES: [&str; 2] = [
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];

/// B2 (d) (D-159): why a product crate may not see package
/// `pkg` (from `source`, `None` for a path) under the extern name `ext`,
/// if it may not.
fn extern_problem(allow: &Allow, ext: &str, pkg: &str, source: Option<&str>) -> Option<String> {
    if ext == "test" || ext == "proc_macro" || STD_ROOTS.contains(&ext) {
        return Some("is the name of a compiler crate".to_string());
    }
    let crates_io = source.is_some_and(|s| CRATES_IO_SOURCES.contains(&s));
    let same = super::product::fold_name(pkg) == super::product::fold_name(ext);
    (allow.names_crate(ext) && !(crates_io && same))
        .then(|| format!("is a crate {LIST} names, and the package is not that crates.io package"))
}

/// B2 (d) (D-159): the names each product crate sees its
/// dependencies under, bound from `cargo metadata` resolve data (made in
/// the product-fetch container, where no PR build code runs): what a
/// manifest's text does not show (a dependency whose own `[lib] name` is
/// `tokio`, a rename through `[workspace.dependencies]`, a target-specific
/// table) is in it. `product`: the product packages the source scan knows;
/// the metadata's workspace members must be exactly those. `Err`: the
/// metadata is unusable; `Ok`: the refusals (rule [`RULE`], or
/// product-evidence for the members).
pub fn check_metadata(
    allow: &Allow,
    text: &str,
    product: &std::collections::BTreeSet<String>,
) -> Result<Vec<String>, String> {
    use serde_json::Value;
    let v: Value = serde_json::from_str(text).map_err(|e| format!("bad JSON: {e}"))?;
    let s = |x: Option<&Value>, what: &str| -> Result<String, String> {
        x.and_then(Value::as_str)
            .map(str::to_string)
            .ok_or(format!("{what} is not a string"))
    };
    let arr = |x: Option<&Value>, what: &str| -> Result<Vec<Value>, String> {
        x.and_then(Value::as_array)
            .cloned()
            .ok_or(format!("no {what} array"))
    };
    // id -> (name, version, source)
    let mut by_id: std::collections::BTreeMap<String, (String, String, Option<String>)> =
        std::collections::BTreeMap::new();
    for p in arr(v.get("packages"), "`packages`")? {
        let source = match p.get("source") {
            None | Some(Value::Null) => None,
            x => Some(s(x, "a package source")?),
        };
        by_id.insert(
            s(p.get("id"), "a package id")?,
            (
                s(p.get("name"), "a package name")?,
                s(p.get("version"), "a package version")?,
                source,
            ),
        );
    }
    let mut members = std::collections::BTreeSet::new();
    for m in arr(v.get("workspace_members"), "`workspace_members`")? {
        let id = s(Some(&m), "a workspace member id")?;
        if !by_id.contains_key(&id) {
            return Err(format!(
                "workspace member {} is not among the packages",
                truncate(&id, 120)
            ));
        }
        members.insert(id);
    }
    let names: std::collections::BTreeSet<String> =
        members.iter().map(|id| by_id[id].0.clone()).collect();
    let mut out = vec![];
    if &names != product {
        let list = |s: &std::collections::BTreeSet<String>| {
            truncate(&s.iter().cloned().collect::<Vec<_>>().join(", "), 200)
        };
        out.push(format!(
            "{}: the product metadata's workspace members ({}) are not the product packages the source scan knows ({})",
            crate::evidence::PRODUCT_EVIDENCE,
            list(&names),
            list(product)
        ));
    }
    let nodes = arr(
        v.get("resolve").and_then(|r| r.get("nodes")),
        "`resolve.nodes` (resolve data; was it made with --no-deps?)",
    )?;
    let mut seen = std::collections::BTreeSet::new();
    for n in nodes {
        let id = s(n.get("id"), "a resolve node id")?;
        if !members.contains(&id) {
            continue;
        }
        let member = &by_id[&id].0;
        seen.insert(id);
        for d in arr(n.get("deps"), "`deps`")? {
            let ext = s(d.get("name"), "a dependency's extern name")?;
            let pid = s(d.get("pkg"), "a dependency's package id")?;
            let Some((pkg, version, source)) = by_id.get(&pid) else {
                return Err(format!(
                    "dependency {} is not among the packages",
                    truncate(&pid, 120)
                ));
            };
            if let Some(why) = extern_problem(allow, &ext, pkg, source.as_deref()) {
                out.push(format!(
                    "{RULE}: product package `{}` sees package `{} {}` ({}) under the name `{}`, which {why} (bound from cargo metadata resolve data); refused",
                    truncate(member, 80),
                    truncate(pkg, 80),
                    truncate(version, 40),
                    match source {
                        Some(s) => truncate(s, 120),
                        None => "a path".to_string(),
                    },
                    truncate(&ext, 80)
                ));
            }
        }
    }
    if seen.len() != members.len() {
        return Err("a workspace member has no resolve node".to_string());
    }
    Ok(out)
}

/// The names of the `macro_rules!` macros a file defines (any depth).
pub fn local_macros(ts: &TokenStream, out: &mut Vec<String>) {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    for (i, t) in v.iter().enumerate() {
        match t {
            TokenTree::Ident(id)
                if ident_name(id) == "macro_rules" && is_punct(v.get(i + 1), '!') =>
            {
                if let Some(TokenTree::Ident(n)) = v.get(i + 2) {
                    out.push(ident_name(n));
                }
            }
            TokenTree::Group(g) => local_macros(&g.stream(), out),
            _ => {}
        }
    }
}

/// S4 of the v3 review: a macro called as an item of test code can emit
/// anything there (a test, a `use .. as test`). It must be a `macro_rules!`
/// of the same file (its body is read like any tokens) or a `macro` entry.
pub fn check_item_macro(
    allow: &Allow,
    file: &str,
    path: &[String],
    local: &[String],
) -> Result<(), String> {
    // The compiler's own item macros: `include!` has its own rules
    // (out-of-package-source, include-own-source, macro-alias).
    const STD: [&str; 3] = ["include", "thread_local", "compile_error"];
    let own = path.len() == 1 && (local.contains(&path[0]) || STD.contains(&path[0].as_str()));
    if own || allow.find(path, true).is_some() {
        return Ok(());
    }
    Err(format!(
        "{RULE}: {}: macro `{}!` is called as an item of test code and is neither a `macro_rules!` of this file nor a `macro` entry of {LIST} (it could emit a test or re-bind `test`); refused",
        truncate(file, 160),
        truncate(&path.join("::"), 120)
    ))
}

/// S2 of the v3 review: does test code switch statements or expressions
/// off inside a body? `#[cfg(..)]` or `#[cfg_attr(..)]` inside a `{ .. }`
/// block, or `cfg!(..)`, `env!(..)` / `option_env!(..)` anywhere, at any
/// depth. (`cfg` on a whole test is test-not-run's; on a whole helper item,
/// [`item_cfg`].) `inside`: within a block.
pub fn body_cfg(ts: &TokenStream, inside: bool) -> bool {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    v.iter().enumerate().any(|(i, t)| match t {
        TokenTree::Ident(id) => {
            matches!(ident_name(id).as_str(), "cfg" | "env" | "option_env")
                && is_punct(v.get(i + 1), '!')
        }
        TokenTree::Group(g) => {
            let hash = |k: usize| i >= k && is_punct(v.get(i - k), '#');
            let attr = g.delimiter() == Delimiter::Bracket
                && (hash(1) || (hash(2) && is_punct(v.get(i - 1), '!')));
            let first = g.stream().into_iter().next();
            let cfg = matches!(&first, Some(TokenTree::Ident(id)) if matches!(ident_name(id).as_str(), "cfg" | "cfg_attr"));
            (attr && cfg && inside)
                || body_cfg(&g.stream(), inside || g.delimiter() == Delimiter::Brace)
        }
        _ => false,
    })
}

/// S2 of the PR #16 review: is this attribute (the tokens between the
/// brackets) a `cfg(..)` or `cfg_attr(..)` other than a plain `cfg(test)`?
fn cfg_switch(meta: &TokenStream) -> bool {
    let v: Vec<TokenTree> = meta.clone().into_iter().collect();
    match v.as_slice() {
        [TokenTree::Ident(id), TokenTree::Group(g)] if g.delimiter() == Delimiter::Parenthesis => {
            match ident_name(id).as_str() {
                "cfg" => !super::is_word(&g.stream(), "test"),
                "cfg_attr" => true,
                _ => false,
            }
        }
        _ => false,
    }
}

/// S2 of the PR #16 review: a `cfg` or `cfg_attr` (other than a plain
/// `cfg(test)`) among these attributes of a whole item of test code that
/// is no test (a helper fn, const, type, impl member, module or file): a
/// build script's `rustc-cfg` would choose which helper a test calls.
pub fn attrs_cfg(attrs: &[syn::Attribute]) -> bool {
    metas(attrs).any(|m| cfg_switch(&m))
}

/// [`attrs_cfg`] for the outer attributes at the start of an item's tokens.
pub fn item_cfg(ts: &TokenStream) -> bool {
    let v: Vec<TokenTree> = ts.clone().into_iter().collect();
    let mut i = 0;
    while is_punct(v.get(i), '#') {
        let Some(TokenTree::Group(g)) = v.get(i + 1) else {
            return false;
        };
        if cfg_switch(&g.stream()) {
            return true;
        }
        i += 2;
    }
    false
}

/// The `#[should_panic..]` attribute of an item, also behind `cfg_attr`
/// (S1: listing it is a card; so is changing its `expected`).
pub fn should_panic(attrs: &[syn::Attribute]) -> Option<TokenStream> {
    attrs
        .iter()
        .map(|a| a.meta.to_token_stream())
        .find(|ts| flatten(ts).is_ok_and(|ps| ps.iter().any(|p| p == &["should_panic"])))
}

/// Does an attribute's tokens (between the brackets) name `name`, also
/// behind `cfg_attr` / `unsafe`?
pub fn names_attr(ts: &TokenStream, name: &str) -> bool {
    flatten(ts).is_ok_and(|ps| ps.iter().any(|p| p == &[name]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rustsrc::{Scan, scan, tests::tree};

    const SEED: &str = include_str!("../../../../locks/product/test-attributes");
    const LIB: &str = "flynnos/crates/nav/src/lib.rs";
    const NAV: &str = "flynnos/crates/nav/Cargo.toml";
    const NAV_TOML: &str = "[package]\nname = \"nav\"\nversion = \"0.0.0\"\nedition = \"2024\"\n";
    const WS: &str = "flynnos/Cargo.toml";

    /// A product crate `nav` with `files` (a later entry replaces an
    /// earlier one), scanned against `list`.
    fn scan_with(list: &str, files: &[(&str, &str)]) -> Result<Scan, String> {
        let mut all = vec![
            (WS, "[workspace]\nmembers = [\"crates/*\"]\n"),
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

    /// The seed plus what a later carded change could add, to exercise
    /// every kind (`tokio::test` returns after a follow-up, D-159).
    fn full() -> String {
        format!(
            "{SEED}test tokio::test flavor worker_threads start_paused\ncases rstest::rstest\nwith rstest::fixture\nwith case\ncases test_case::test_case\nwith rustfmt::skip\nbuiltin track_caller\n"
        )
    }

    fn lib(src: &str) -> Result<Scan, String> {
        scan_with(&full(), &[(LIB, src)])
    }

    fn at(file: &str, what: &str, why: &str) -> String {
        format!(
            "product-test-attribute: {file}: {what} carries {why}; a test function or test module under the product root may carry only `#[test]` and the attributes that list names (adding a name needs a FLYNN KEY card); refused"
        )
    }

    fn refused(what: &str, attr: &str) -> String {
        at(
            LIB,
            what,
            &format!("`#[{attr}]`, which is not in locks/product/test-attributes"),
        )
    }

    fn other(why: &str) -> String {
        format!("product-test-attribute: {LIB}: {why}; refused")
    }

    fn p(s: &str) -> Vec<String> {
        s.split("::").map(str::to_string).collect()
    }

    fn toks(s: &str) -> TokenStream {
        s.parse().unwrap()
    }

    #[test]
    fn the_list_parses_and_refuses_bad_lines() {
        let a = Allow::parse("# c\n\n test  tokio::test  flavor start_paused \ncases rstest::rstest\nwith case\nbuiltin doc\nmacro proptest::proptest\n").unwrap();
        let none: Vec<String> = vec![];
        assert_eq!(
            a.entries,
            vec![
                (
                    Kind::Test,
                    p("tokio::test"),
                    vec!["flavor".to_string(), "start_paused".to_string()]
                ),
                (Kind::Cases, p("rstest::rstest"), none.clone()),
                (Kind::With, p("case"), none.clone()),
                (Kind::Builtin, p("doc"), none.clone()),
                (Kind::Macro, p("proptest::proptest"), none),
            ]
        );
        assert!(Allow::parse("").unwrap().entries.is_empty());
        let bad = |text: &str| Allow::parse(text).unwrap_err();
        assert_eq!(
            bad("with a\nwith\n"),
            "product-test-attribute: locks/product/test-attributes:2: want `<kind> <path> [argument ..]`"
        );
        assert!(
            bad("attr a\n")
                .ends_with(":1: unknown kind (want test, cases, with, builtin, macro or reserved)")
        );
        for path in ["a::", "::a", "a:b", "a::1b", "a-b", "a::b!", "r#a"] {
            assert!(
                bad(&format!("with {path}\n"))
                    .ends_with(":1: the path is not `name` or `a::b::name`"),
                "{path}"
            );
        }
        assert!(Allow::parse("with _a::b1 x_1\n").is_ok());
        assert!(bad("with a b-c\n").ends_with(":1: an argument is not a plain name"));
        for k in ["builtin", "macro", "reserved"] {
            assert!(
                bad(&format!("{k} a x\n"))
                    .ends_with(":1: only test, cases and with entries take argument names")
            );
        }
        assert!(bad("builtin a::b\n").ends_with(":1: a builtin attribute is a single name"));
        assert!(bad("reserved a::b\n").ends_with(":1: a reserved crate is a single name"));
        assert_eq!(
            Allow::parse("reserved tokio\n").unwrap().entries,
            vec![(Kind::Reserved, p("tokio"), vec![])]
        );
        assert!(bad("reserved tokio\nreserved tokio\n").ends_with(":2: duplicate entry"));
        assert!(
            bad("builtin test\n").ends_with(":1: `test` is always allowed and may not be listed")
        );
        assert!(Allow::parse("test a::test\n").is_ok());
        assert!(bad("with a\ntest a\n").ends_with(":2: duplicate entry"));
        assert!(Allow::parse("with a::b\nmacro a::b\n").is_ok());
        assert!(bad("macro a::b\nmacro a::b\n").ends_with(":2: duplicate entry"));
    }

    #[test]
    fn the_seed_list_is_what_the_design_allows() {
        let a = Allow::parse(SEED).unwrap();
        let got: Vec<String> = a
            .entries
            .iter()
            .map(|(k, e, args)| format!("{k:?} {} {}", e.join("::"), args.join(",")))
            .collect();
        assert_eq!(
            got,
            [
                "Reserved tokio ",
                "Builtin doc ",
                "Builtin should_panic ",
                "Builtin ignore ",
                "Builtin cfg ",
                "Builtin allow ",
                "Builtin expect ",
                "Builtin deny ",
                "Builtin warn ",
                "Builtin forbid ",
                "Builtin no_std ",
                "Builtin derive ",
                "Builtin repr ",
                "Builtin inline ",
                "Builtin must_use ",
            ]
        );
    }

    #[test]
    fn a_written_attribute_matches_a_whole_entry_or_its_last_segment() {
        let a = Allow::parse(
            "test tokio::test\ncases rstest::rstest\nwith x::y::z\nbuiltin doc\nmacro m::go\n",
        )
        .unwrap();
        assert_eq!(a.attr(&p("test")), Some(Kind::Test));
        assert_eq!(a.attr(&p("tokio::test")), Some(Kind::Test));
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
        for yes in [
            "test", "tokio", "rstest", "x", "z", "m", "go", "std", "core", "alloc",
        ] {
            assert!(a.guarded(yes), "{yes}");
        }
        for no in ["doc", "y", "other", "tests"] {
            assert!(!a.guarded(no), "{no}");
        }
        assert!(a.names_crate("tokio") && a.names_crate("x") && a.names_crate("M"));
        assert!(!a.names_crate("z") && !a.names_crate("doc") && !a.names_crate("test"));
        assert!(
            Allow::parse("with test_case::t\n")
                .unwrap()
                .names_crate("test-case")
        );
        for yes in ["test", "std", "core", "alloc", "tokio", "m"] {
            assert!(a.root(yes), "{yes}");
        }
        for no in ["z", "go", "doc", "stdx"] {
            assert!(!a.root(no), "{no}");
        }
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
        assert_eq!(
            f("x::cfg_attr(test, evil)"),
            Ok(vec!["x::cfg_attr".to_string()])
        );
        assert_eq!(f("cfg_attr"), Ok(vec!["cfg_attr".to_string()]));
        assert_eq!(f("unsafe"), Ok(vec!["unsafe".to_string()]));
        assert_eq!(f("cfg_attr[test, evil]"), Ok(vec!["cfg_attr".to_string()]));
        assert_eq!(f("$m"), Ok(vec![]));
        assert_eq!(f("= 1"), Err("= 1".to_string()));
        assert_eq!(f(""), Err(String::new()));
        assert_eq!(f("cfg_attr(test, 5)"), Err("5".to_string()));
        let args = |s: &str| flatten_args(&toks(s)).unwrap()[0].1.clone();
        assert_eq!(args("a"), Args::None);
        assert_eq!(args("a = 1"), Args::Value);
        assert_eq!(args("a(b, c)"), Args::List(toks("b, c")));
        assert_ne!(args("a(b)"), Args::List(toks("c")));
        assert_ne!(args("a()"), Args::None);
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
            "//! Docs.\n#![no_std]\n#![forbid(unsafe_code)]\nuse std::collections::*;\nuse tokio::{self, time};\npub fn n() -> u32 {\n    let a = 1;\n    a\n}\n#[tracing::instrument]\npub fn traced() {}\n#[cfg(feature = \"x\")]\n#[my::wrap]\nmod shipped {\n    pub fn y() {}\n}\n/// Tests.\n#[cfg(test)]\n#[allow(clippy::all)]\nmod tests {\n    #![allow(dead_code)]\n    use super::*;\n    use rstest::{fixture, rstest};\n    use std::path;\n    use test_case::test_case;\n\n    #[derive(Debug, PartialEq)]\n    struct Pose {\n        #[allow(unused)]\n        x: i32,\n    }\n\n    impl Pose {\n        #[must_use]\n        fn zero() -> Pose {\n            Pose { x: 0 }\n        }\n    }\n\n    #[fixture]\n    fn start() -> Pose {\n        Pose::zero()\n    }\n\n    #[track_caller]\n    fn check(p: &Pose) {\n        assert_eq!(p.x, 0);\n    }\n\n    /// A plain test.\n    #[test]\n    fn plain() {\n        #[rustfmt::skip]\n        let t = [1, 2];\n        assert_eq!(t.len(), 2);\n    }\n\n    #[tokio::test(flavor = \"multi_thread\", worker_threads = 2, start_paused)]\n    async fn waits() {}\n\n    #[rstest]\n    #[case]\n    #[::rstest::rstest]\n    fn table(start: Pose, #[case] a: i32, #[values(1, 2)] b: i32) {\n        check(&start);\n    }\n\n    #[test_case]\n    #[test_case::test_case]\n    fn cases() {}\n\n    macro_rules! each {\n        ($($n:ident)*) => { $( $(#[$m])* #[test] #[allow(unused)] fn $n() {} )* };\n    }\n    each!(a b);\n    fn takes<T>(x: impl Sized + use<T>) {}\n}\n",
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
        assert!(s.hatches.is_empty(), "{:?}", s.hatches);
        // With the seed alone (D-159): plain tests with standard derives;
        // `tokio::test` is not listed, with or without arguments.
        let s = scan_with(
            SEED,
            &[(LIB, "/// Docs.\n#[cfg(test)]\nmod tests {\n    use super::*;\n    use std::fmt::Debug;\n    #[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]\n    struct P;\n    #[test]\n    #[allow(unused)]\n    fn a() {}\n    #[test]\n    fn b() {}\n}\n")],
        )
        .unwrap();
        assert_eq!(s.tests.len(), 2);
        for attr in ["tokio::test", "tokio::test(start_paused = true)"] {
            assert_eq!(
                scan_with(SEED, &[(LIB, &format!("#[{attr}]\nasync fn t() {{}}\n"))]).unwrap_err(),
                refused("fn `t`", "tokio::test"),
                "{attr}"
            );
        }
    }

    #[test]
    fn a_test_function_may_carry_only_listed_attributes() {
        assert_eq!(
            lib("#[evil::rewrite]\n#[test]\nfn t() {}\n").unwrap_err(),
            refused("fn `t`", "evil::rewrite")
        );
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
        // A function that is no test, in a file without tests, carries what it likes.
        let s = lib("#![feature(x)]\n#[evil::rewrite]\npub fn t() {}\n#[cfg_attr(feature = \"x\", evil)]\npub fn u() {}\n").unwrap();
        assert!(s.tests.is_empty());
        // A listed attribute alone makes it a test; the list decides.
        let s = scan_with(
            "test evil::rewrite\n",
            &[(LIB, "#[evil::rewrite]\nfn t() {}\n")],
        )
        .unwrap();
        assert_eq!((s.tests[0].name.as_str(), s.tests[0].cases), ("t", false));
        // With an empty list only `#[test]` is left: not even a doc comment.
        assert!(scan_with("", &[(LIB, "#[test]\nfn t() {}\n")]).is_ok());
        assert_eq!(
            scan_with("", &[(LIB, "/// Doc.\n#[test]\nfn t() {}\n")]).unwrap_err(),
            refused("fn `t`", "doc")
        );
    }

    #[test]
    fn a_listed_attribute_takes_only_its_listed_arguments() {
        let arg = |attr: &str, a: &str, allowed: &str| {
            at(
                LIB,
                "fn `t`",
                &format!(
                    "`#[{attr}]` with argument `{a}`, which locks/product/test-attributes does not allow for it (allowed: {allowed})"
                ),
            )
        };
        let tokio = "flavor, worker_threads, start_paused";
        assert_eq!(
            lib("#[tokio::test(crate = \"evil_rt\")]\nasync fn t() {}\n").unwrap_err(),
            arg("tokio::test", "crate", tokio)
        );
        for (src, a) in [
            (
                "#[tokio::test(flavor = \"current_thread\", crate = \"x\")]",
                "crate",
            ),
            ("#[tokio::test(unhandled_panic = \"x\")]", "unhandled_panic"),
            ("#[tokio::test(flavor(x))]", "flavor"),
            ("#[tokio::test(\"x\")]", "\"x\""),
            ("#[tokio::test = \"x\"]", "="),
            ("#[cfg_attr(all(), tokio::test(crate = \"x\"))]", "crate"),
        ] {
            assert_eq!(
                lib(&format!("{src}\nasync fn t() {{}}\n")).unwrap_err(),
                arg("tokio::test", a, tokio),
                "{src}"
            );
        }
        for ok in [
            "#[tokio::test]",
            "#[tokio::test()]",
            "#[tokio::test(flavor = \"multi_thread\", worker_threads = 2)]",
            "#[tokio::test(start_paused)]",
        ] {
            assert!(lib(&format!("{ok}\nasync fn t() {{}}\n")).is_ok(), "{ok}");
        }
        // An entry without names takes no argument; `#[test]` never does.
        assert_eq!(
            lib("#[rstest(a)]\nfn t() {}\n").unwrap_err(),
            arg("rstest", "a", "none")
        );
        assert_eq!(
            lib("#[test(x)]\nfn t() {}\n").unwrap_err(),
            at(
                LIB,
                "fn `t`",
                "`#[test]` with arguments, which the built-in `#[test]` never takes"
            )
        );
        // Builtins keep their own syntax.
        assert!(
            lib("#[test]\n#[cfg(any(unix, windows))]\n#[allow(a, b)]\n#[doc = \"x\"]\nfn t() {}\n")
                .is_ok()
        );
    }

    #[test]
    fn should_panic_needs_an_expected_message_and_is_a_hatch() {
        let bare = at(
            LIB,
            "fn `t`",
            "`#[should_panic]` without exactly one non-empty `expected = \"..\"` (a bare or empty one passes on any panic)",
        );
        for sp in [
            "#[should_panic]",
            "#[should_panic()]",
            "#[should_panic(expected = \"\")]",
            "#[should_panic = \"boom\"]",
            "#[should_panic(expected = \"a\", expected = \"b\")]",
            "#[should_panic(expect = \"a\")]",
            "#[should_panic(expected = 1)]",
            "#[cfg_attr(all(), should_panic)]",
        ] {
            assert_eq!(
                lib(&format!("#[test]\n{sp}\nfn t() {{}}\n")).unwrap_err(),
                bare,
                "{sp}"
            );
        }
        let one = |sp: &str| {
            let s = lib(&format!(
                "#[test]\n{sp}\nfn t() {{\n    panic!(\"boom\")\n}}\n#[test]\nfn u() {{}}\n"
            ))
            .unwrap();
            s.hatches
                .iter()
                .map(|h| (h.kind.label(), h.item.clone(), h.hash.clone()))
                .collect::<Vec<_>>()
        };
        let a = one("#[should_panic(expected = \"boom\")]");
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].0, a[0].1.as_str()), ("should-panic", "t"));
        // The hash is the attribute's: a new message is a new hatch, a
        // new body is not.
        let b = one("#[should_panic(expected = \"bo\")]");
        assert_ne!(a[0].2, b[0].2);
        let c = lib("#[test]\n#[should_panic(expected = \"boom\")]\nfn t() {\n    let _ = 1;\n    panic!(\"boom\")\n}\n").unwrap();
        assert_eq!(c.hatches[0].hash, a[0].2);
        assert_eq!(
            one("#[cfg_attr(all(), should_panic(expected = \"boom\"))]").len(),
            1
        );
        assert_eq!(Hatch::parse("should-panic"), Some(Hatch::ShouldPanic));
        assert_eq!(Hatch::parse("test-cfg"), Some(Hatch::TestCfg));
        assert_eq!(Hatch::ALL.len(), 13);
    }
    use crate::rustsrc::Hatch;

    #[test]
    fn switches_inside_product_test_bodies_are_hatches() {
        let kinds = |src: &str| -> Vec<(&'static str, String)> {
            lib(src)
                .unwrap()
                .hatches
                .iter()
                .map(|h| (h.kind.label(), h.item.clone()))
                .collect()
        };
        let hatch = vec![("test-cfg", "t".to_string())];
        for body in [
            "#[cfg(zoo_off)]\n    assert!(false);",
            "#[cfg_attr(zoo, allow(unused))]\n    let a = 1;",
            "if cfg!(zoo_off) {\n        return;\n    }",
            "if option_env!(\"X\").is_some() {\n        return;\n    }",
            "let f = || {\n        #[cfg(a)]\n        let b = 2;\n    };",
        ] {
            assert_eq!(
                kinds(&format!("#[test]\nfn t() {{\n    {body}\n}}\n")),
                hatch,
                "{body}"
            );
        }
        // Test code that is no test fn, too.
        assert_eq!(
            kinds("#[cfg(test)]\nfn helper() {\n    #[cfg(a)]\n    let b = 2;\n}\n"),
            vec![("test-cfg", "helper".to_string())]
        );
        // Not hatches: a cfg on the whole item, plain bodies, shipped code.
        for src in [
            "#[test]\n#[cfg(unix)]\nfn t() {\n    assert!(true);\n}\n",
            "#[cfg(test)]\nmod tests {\n    #[cfg(unix)]\n    #[test]\n    fn t() {}\n}\n",
            "pub fn s() {\n    #[cfg(unix)]\n    let a = 1;\n}\n",
        ] {
            assert_eq!(kinds(src), vec![], "{src}");
        }
        // Shipped `cfg!` in product code is free (the gate's own rule
        // only looks for `test` in it).
        assert_eq!(kinds("pub fn s() -> bool {\n    cfg!(unix)\n}\n"), vec![]);
        // Gate test code is not held to this.
        let gate = scan(&tree(&[
            (
                "crates/demo/Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n",
            ),
            (
                "crates/demo/src/lib.rs",
                "#[test]\n#[should_panic]\nfn t() {\n    #[cfg(a)]\n    let b = 2;\n}\n",
            ),
        ]))
        .unwrap();
        assert!(gate.hatches.is_empty(), "{:?}", gate.hatches);
        assert!(body_cfg(&toks("{ #[cfg(a)] x }"), false));
        assert!(!body_cfg(&toks("#[cfg(a)] fn x() {}"), false));
        assert!(body_cfg(&toks("#[cfg(a)] fn x() {}"), true));
        assert!(!body_cfg(
            &toks("{ #[allow(a)] x; cfg; option_env }"),
            false
        ));
        assert!(body_cfg(&toks("( #![cfg_attr(a, b)] )"), true));
    }

    /// S2 of the PR #16 review: a cfg on a whole helper item of product
    /// test code (a build script's `rustc-cfg` would choose the helper a
    /// test calls), and `env!` beside `option_env!`, are test-cfg hatches.
    #[test]
    fn cfg_on_whole_helper_items_and_env_in_test_code_are_hatches() {
        let hatches = |files: &[(&str, &str)]| -> Vec<(&'static str, String, String)> {
            let mut v: Vec<_> = scan_with(&full(), files)
                .unwrap()
                .hatches
                .iter()
                .map(|h| (h.kind.label(), h.file.clone(), h.item.clone()))
                .collect();
            v.dedup();
            v
        };
        let one = |src: &str, item: &str| {
            assert_eq!(
                hatches(&[(LIB, src)]),
                vec![("test-cfg", LIB.to_string(), item.to_string())],
                "{src}"
            );
        };
        one(
            "pub fn twice(a: u32) -> u32 {\n    a * 2\n}\n#[cfg(test)]\nmod tests {\n    #[cfg(zoo_off)]\n    fn want() -> u32 {\n        5\n    }\n    #[cfg(not(zoo_off))]\n    fn want() -> u32 {\n        4\n    }\n    #[test]\n    fn t() {\n        assert_eq!(super::twice(2), want());\n    }\n}\n",
            "tests::want",
        );
        one(
            "#[cfg(test)]\nmod tests {\n    #[cfg_attr(zoo, allow(dead_code))]\n    const N: u32 = 1;\n}\n",
            "tests::N",
        );
        one(
            "#[cfg(test)]\nmod tests {\n    #[cfg(zoo_off)]\n    mod h {}\n}\n",
            "tests::h",
        );
        one("#[cfg(all(test, zoo_off))]\nfn helper() {}\n", "helper");
        one(
            "#[cfg(test)]\nmod tests {\n    struct S;\n    impl S {\n        #[cfg(zoo_off)]\n        fn f() {}\n    }\n}\n",
            "tests::<impl S>::f",
        );
        one(
            "#[cfg(test)]\nmod tests {\n    trait T {\n        /// Doc.\n        #[cfg_attr(zoo, doc = \"x\")]\n        const C: u32;\n    }\n}\n",
            "tests::T::C",
        );
        one(
            "#[test]\nfn t() {\n    assert_eq!(env!(\"ZOO\"), \"1\");\n}\n",
            "t",
        );
        one(
            "#[cfg(test)]\nfn helper() -> &'static str {\n    env!(\"ZOO\")\n}\n",
            "helper",
        );
        // A whole test file.
        let it = "flynnos/crates/nav/tests/it.rs";
        assert_eq!(
            hatches(&[(it, "#![cfg(zoo_off)]\n#[test]\nfn t() {}\n")]),
            vec![("test-cfg", it.to_string(), "(file)".to_string())]
        );
        // Not hatches: a plain cfg(test), a cfg on a test, shipped code,
        // other attributes, gate test code.
        for src in [
            "#[cfg(test)]\nfn helper() {}\n",
            "#[cfg(test)]\nmod tests {\n    #[cfg(test)]\n    fn helper() {}\n    #[cfg(unix)]\n    #[test]\n    fn t() {}\n}\n",
            "#[cfg(unix)]\npub fn s() {}\n#[cfg_attr(unix, inline)]\npub fn u() {}\npub struct S;\nimpl S {\n    #[cfg(unix)]\n    pub fn f() {}\n}\n",
            "#[cfg(test)]\nmod tests {\n    /// Doc.\n    #[allow(dead_code)]\n    fn helper() {}\n    struct S;\n    impl S {\n        #[inline]\n        fn f() {}\n    }\n}\n",
            "pub fn s() -> &'static str {\n    env!(\"CARGO_PKG_NAME\")\n}\n",
        ] {
            assert_eq!(hatches(&[(LIB, src)]), vec![], "{src}");
        }
        assert!(hatches(&[(it, "#![allow(unused)]\n#[test]\nfn t() {}\n")]).is_empty());
        let gate = scan(&tree(&[
            (
                "crates/demo/Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n",
            ),
            (
                "crates/demo/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    #[cfg(a)]\n    fn helper() {}\n    #[test]\n    fn t() {\n        let _ = env!(\"CARGO_PKG_NAME\");\n    }\n}\n",
            ),
        ]))
        .unwrap();
        assert!(gate.hatches.is_empty(), "{:?}", gate.hatches);
        // The pieces.
        assert!(cfg_switch(&toks("cfg(unix)")));
        assert!(cfg_switch(&toks("cfg(not(test))")));
        assert!(cfg_switch(&toks("cfg_attr(test, inline)")));
        assert!(!cfg_switch(&toks("cfg(test)")));
        assert!(!cfg_switch(&toks("cfg")));
        assert!(!cfg_switch(&toks("cfg = \"x\"")));
        assert!(!cfg_switch(&toks("cfg[x]")));
        assert!(!cfg_switch(&toks("allow(x)")));
        assert!(item_cfg(&toks("#[doc = \"x\"] #[cfg(a)] fn f() {}")));
        assert!(!item_cfg(&toks("#[cfg(test)] #[inline] fn f() {}")));
        assert!(!item_cfg(&toks("fn f() { #[cfg(a)] x }")));
        assert!(!item_cfg(&toks("# x #[cfg(a)] fn f() {}")));
        assert!(body_cfg(&toks("{ env!(\"X\") }"), false));
        assert!(!body_cfg(&toks("{ env }"), false));
    }

    #[test]
    fn a_product_allocator_is_a_linker_hook() {
        let kinds = |src: &str| -> Vec<&'static str> {
            lib(src)
                .unwrap()
                .hatches
                .iter()
                .map(|h| h.kind.label())
                .collect()
        };
        assert_eq!(
            kinds("#[global_allocator]\nstatic A: X = X;\n"),
            vec!["linker-hook"]
        );
        assert_eq!(
            kinds("#[cfg_attr(unix, global_allocator)]\nstatic A: X = X;\n"),
            vec!["linker-hook"]
        );
        assert_eq!(
            kinds("pub fn f() {\n    #[global_allocator]\n    static A: X = X;\n}\n"),
            vec!["linker-hook"]
        );
        assert_eq!(
            kinds("static global_allocator: u8 = 1;\n"),
            Vec::<&str>::new()
        );
        let gate = scan(&tree(&[
            (
                "crates/demo/Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n",
            ),
            (
                "crates/demo/src/lib.rs",
                "#[global_allocator]\nstatic A: X = X;\n",
            ),
        ]))
        .unwrap();
        assert!(gate.hatches.is_empty());
        assert!(names_attr(
            &toks("unsafe(global_allocator)"),
            "global_allocator"
        ));
        assert!(!names_attr(
            &toks("x::global_allocator"),
            "global_allocator"
        ));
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
        assert_eq!(
            lib("#[cfg(test)]\n#[evil]\nfn helper() {}\n").unwrap_err(),
            refused("fn `helper`", "evil")
        );
        let it = "flynnos/crates/nav/tests/it.rs";
        assert_eq!(
            scan_with(&full(), &[(it, "#[evil]\nfn helper() {}\n")]).unwrap_err(),
            refused("fn `helper`", "evil").replace(LIB, it)
        );
        let bench = "flynnos/crates/nav/benches/b.rs";
        assert_eq!(
            scan_with(&full(), &[(bench, "#[evil]\nfn main() {}\n")]).unwrap_err(),
            refused("fn `main`", "evil").replace(LIB, bench)
        );
        // Not test code: an example, a build script.
        for free in [
            "flynnos/crates/nav/examples/e.rs",
            "flynnos/crates/nav/build.rs",
        ] {
            let r = scan_with(&full(), &[(free, "#![evil::all]\n#[evil]\nfn main() {}\n")]);
            assert!(r.is_ok(), "{free}: {r:?}");
        }
    }

    #[test]
    fn a_macro_called_as_an_item_of_test_code_must_be_known() {
        let t = |body: &str| lib(&format!("#[cfg(test)]\nmod tests {{\n{body}\n}}\n"));
        assert_eq!(
            t("evil::emit! { a b }").unwrap_err(),
            other(
                "macro `evil::emit!` is called as an item of test code and is neither a `macro_rules!` of this file nor a `macro` entry of locks/product/test-attributes (it could emit a test or re-bind `test`)"
            )
        );
        assert!(
            t("emit!();")
                .unwrap_err()
                .contains("macro `emit!` is called as an item of test code")
        );
        // A macro_rules! of the same file (anywhere in it) is read as tokens.
        assert!(t("macro_rules! emit {\n    () => {};\n}\nemit!();").is_ok());
        assert!(lib("macro_rules! emit {\n    () => {};\n}\n#[cfg(test)]\nmod tests {\n    emit!();\n}\n").is_ok());
        // ...but not one that only shares its last segment, or another file's.
        assert!(t("macro_rules! emit {\n    () => {};\n}\nother::emit!();").is_err());
        let two = scan_with(
            &full(),
            &[
                (
                    LIB,
                    "#[macro_use]\nmod m;\n#[cfg(test)]\nmod tests {\n    emit!();\n}\n",
                ),
                (
                    "flynnos/crates/nav/src/m.rs",
                    "macro_rules! emit {\n    () => {};\n}\n",
                ),
            ],
        );
        assert!(
            two.unwrap_err()
                .contains("macro `emit!` is called as an item of test code")
        );
        let listed = format!("{}macro evil::emit\n", full());
        let listed_ok = |body: &str| {
            scan_with(
                &listed,
                &[(LIB, &format!("#[cfg(test)]\nmod tests {{\n{body}\n}}\n"))],
            )
        };
        assert!(listed_ok("evil::emit! { a }").is_ok() && listed_ok("emit! { a }").is_ok());
        for std in [
            "include!(\"x.rs\");",
            "thread_local! { static A: u8 = 1; }",
            "compile_error!(\"x\");",
        ] {
            let r = t(std);
            assert!(
                r.is_ok() || !r.as_ref().unwrap_err().contains("called as an item"),
                "{std}: {r:?}"
            );
        }
        assert!(
            t("std::thread_local! { static A: u8 = 1; }").is_err(),
            "only the bare names"
        );
        // In shipped code a macro call is plain code.
        assert!(lib("evil::emit! { a b }\n").is_ok());
    }

    #[test]
    fn the_modules_and_files_around_a_test_are_held_to_the_list() {
        let around = |file: &str, what: &str, attr: &str| {
            at(
                file,
                &format!("{what} around a test function or test code"),
                &format!("`#[{attr}]`, which is not in locks/product/test-attributes"),
            )
        };
        assert_eq!(
            lib("#[evil::wrap(1)]\nmod outer {\n    mod inner {\n        #[test]\n        fn t() {}\n    }\n}\n").unwrap_err(),
            around(LIB, "module `outer`", "evil::wrap")
        );
        assert_eq!(
            lib("#[a]\nmod outer {\n    #[b]\n    mod inner {\n        #[cfg(test)]\n        fn helper() {}\n    }\n}\n").unwrap_err(),
            around(LIB, "module `outer`", "a")
        );
        assert_eq!(
            lib("mod outer {\n    #[b]\n    mod inner {\n        #[cfg(test)]\n        mod tests {}\n    }\n}\n").unwrap_err(),
            around(LIB, "module `outer::inner`", "b")
        );
        // A `mod x;` declaration, and the inner attributes of each file.
        let sub = "flynnos/crates/nav/src/sub.rs";
        let e = scan_with(
            &full(),
            &[(LIB, "#[evil]\nmod sub;\n"), (sub, "#[test]\nfn t() {}\n")],
        );
        assert_eq!(e.unwrap_err(), around(sub, "module `sub`", "evil"));
        let e = scan_with(
            &full(),
            &[
                (LIB, "mod sub;\n"),
                (sub, "#![evil::file]\n#[test]\nfn t() {}\n"),
            ],
        );
        assert_eq!(
            e.unwrap_err(),
            around(sub, &format!("file {sub}"), "evil::file")
        );
        assert_eq!(
            lib("#![feature(custom_inner_attributes)]\n#![evil::all]\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n").unwrap_err(),
            around(LIB, &format!("file {LIB}"), "feature")
        );
        let e = scan_with(
            &full(),
            &[
                (LIB, "#![evil::root]\nmod sub;\n"),
                (sub, "#[test]\nfn t() {}\n"),
            ],
        );
        assert_eq!(
            e.unwrap_err(),
            around(sub, &format!("file {LIB}"), "evil::root")
        );
        let it = "flynnos/crates/nav/tests/it.rs";
        assert_eq!(
            scan_with(&full(), &[(it, "#![evil::all]\n#[test]\nfn t() {}\n")]).unwrap_err(),
            around(it, &format!("file {it}"), "evil::all")
        );
        // Arguments count on the way down too.
        assert_eq!(
            lib("#[cfg_attr(all(), should_panic)]\nmod outer {\n    #[test]\n    fn t() {}\n}\n")
                .unwrap_err(),
            at(
                LIB,
                "module `outer` around a test function or test code",
                "`#[should_panic]` without exactly one non-empty `expected = \"..\"` (a bare or empty one passes on any panic)"
            )
        );
        // No test inside: the module's and the file's attributes are their own business.
        assert!(lib("#![evil::all]\n#[evil::wrap]\nmod outer {\n    pub fn y() {}\n}\n").is_ok());
        assert!(
            lib("#[evil::wrap]\nmod outer {\n    pub fn y() {}\n}\n#[test]\nfn t() {}\n").is_ok()
        );
        // Listed attributes on the way down are fine.
        assert!(lib("#![no_std]\n#![forbid(unsafe_code)]\n#[cfg(unix)]\n#[allow(unused)]\nmod outer {\n    #[test]\n    fn t() {}\n}\n").is_ok());
    }

    #[test]
    fn a_guarded_name_may_not_be_bound_to_something_else() {
        let bind = |stmt: &str, path: &str, name: &str| {
            assert_eq!(
                lib(&format!("{stmt}\n#[test]\nfn t() {{}}\n")).unwrap_err(),
                other(&format!(
                    "`use {path}` binds the name `{name}`, which locks/product/test-attributes or `#[test]` gives a meaning (an attribute written `#[{name}]` would then be another macro); import a listed attribute by its own path and name only"
                )),
                "{stmt}"
            );
        };
        bind("use evil::rewrite as test;", "evil::rewrite", "test");
        bind("use evil::test;", "evil::test", "test");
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
        bind("use evil as std;", "evil", "std");
        bind("use evil::core;", "evil::core", "core");
        bind("use x::y as alloc;", "x::y", "alloc");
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
            "use std;",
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
            "extern crate alloc;",
            "mod tests {}",
            "mod case {}",
            "mod tokio_util {}",
            "macro_rules! tests {\n    () => {};\n}",
        ] {
            let r = lib(&format!("{ok}\n#[test]\nfn t() {{}}\n"));
            assert!(r.is_ok(), "{ok}: {r:?}");
        }
        let ext = |from: &str, to: &str| {
            other(&format!(
                "`extern crate {from} as {to}` binds a crate to a name locks/product/test-attributes or `#[test]` gives a meaning"
            ))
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
            lib("extern crate evil as std;\n").unwrap_err(),
            ext("evil", "std")
        );
        // B2 (b): no module or macro named `test` or like a root.
        let module = |n: &str| {
            other(&format!(
                "module `{n}` is named like `test` or a crate locks/product/test-attributes relies on (`#[{n}::..]` would then be this module's macro)"
            ))
        };
        assert_eq!(
            lib("mod tokio {\n    pub use evil::m as other;\n}\n").unwrap_err(),
            module("tokio")
        );
        for n in ["test", "rstest", "std", "core", "alloc", "test_case"] {
            assert_eq!(lib(&format!("mod {n} {{}}\n")).unwrap_err(), module(n));
            assert_eq!(
                lib(&format!("fn f() {{\n    mod {n};\n}}\n")).unwrap_err(),
                module(n)
            );
        }
        for n in ["test", "tokio", "rstest", "case", "std"] {
            assert_eq!(
                lib(&format!("macro_rules! {n} {{\n    () => {{}};\n}}\n")).unwrap_err(),
                other(&format!(
                    "macro `{n}` is named like `test` or a name locks/product/test-attributes gives a meaning"
                )),
            );
        }
        // Gate code is not held to any of this.
        let gate = scan(&tree(&[
            (
                "crates/demo/Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n",
            ),
            (
                "crates/demo/src/lib.rs",
                "use evil::rewrite as test;\nuse evil::*;\nmod tokio {}\n#[evil]\n#[test]\nfn t() {}\nevil::wrap! {\n    #[test]\n    fn u() {}\n}\n",
            ),
        ]));
        assert_eq!(gate.unwrap().tests.len(), 1);
    }

    #[test]
    fn macro_use_on_a_crate_and_no_main_are_refused() {
        let mu = |name: &str| {
            other(&format!(
                "`#[macro_use] extern crate {name}` brings every macro of that crate into scope under no name the scan can read (one of them could be `test` or a listed attribute); import macros by path"
            ))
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
        for ok in [
            "#[macro_use]\nmod macros {}\n",
            "extern crate evil;\n",
            "#[allow(unused)]\nextern crate evil;\n",
            "#[macro_use]\npub mod m {}\nextern crate evil;\n",
        ] {
            let r = lib(ok);
            assert!(r.is_ok(), "{ok}: {r:?}");
        }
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
        assert!(
            lib("#![no_std]\npub fn no_main() {}\n#[doc = \"no_main\"]\npub fn d() {}\n").is_ok()
        );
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
    fn no_product_module_glob_imports_another_crate() {
        let glob = |path: &str| {
            other(&format!(
                "`use {path}::*` is a glob import from another crate (it could bind `test` or a listed name to another macro, here or behind a `use super::*`); import by name"
            ))
        };
        assert_eq!(
            lib("#[cfg(test)]\nmod tests {\n    use evil::prelude::*;\n    #[test]\n    fn t() {}\n}\n").unwrap_err(),
            glob("evil::prelude")
        );
        // In a parent, where `use super::*` would pass it on; in shipped
        // code without any test; in a fn body; in a use group.
        assert_eq!(
            lib("use dep::prelude::*;\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() {}\n}\n").unwrap_err(),
            glob("dep::prelude")
        );
        assert_eq!(lib("pub use ::dep::*;\n").unwrap_err(), glob("dep"));
        assert_eq!(
            lib("fn f() {\n    use dep::*;\n}\n").unwrap_err(),
            glob("dep")
        );
        assert_eq!(lib("use a::{b, c::*};\n").unwrap_err(), glob("a::c"));
        assert_eq!(lib("use tokio::*;\n").unwrap_err(), glob("tokio"));
        // The crate's own modules and the standard crates are fine.
        let own = "use std::collections::*;\nuse core::fmt::*;\nuse alloc::vec::*;\npub fn n() {}\nmod a {\n    pub fn x() {}\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    use crate::a::*;\n    use self::inner::*;\n    mod inner {}\n    #[test]\n    fn t() {}\n}\n";
        assert!(lib(own).is_ok());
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
        let mut names = vec![];
        local_macros(
            &toks(
                "macro_rules! a { () => {} } fn f() { macro_rules! b { () => {} } } macro_rules!(c); x!{}",
            ),
            &mut names,
        );
        assert_eq!(names, ["a", "b"]);
    }

    #[test]
    fn macros_that_hold_tests_are_checked() {
        assert_eq!(
            lib("macro_rules! each {\n    ($n:ident) => {\n        #[evil::rewrite]\n        #[test]\n        fn $n() {}\n    };\n}\n").unwrap_err(),
            refused("a test inside `macro_rules!`", "evil::rewrite")
        );
        assert!(lib("macro_rules! each {\n    ($n:ident) => {\n        #[test]\n        #[ignore]\n        fn $n() {}\n    };\n}\n").is_ok());
        assert!(
            lib(
                "macro_rules! plain {\n    () => {\n        #[evil]\n        fn x() {}\n    };\n}\n"
            )
            .is_ok()
        );
        let wrapped = "evil::wrap! {\n    #[test]\n    fn t() {}\n}\n";
        assert_eq!(
            lib(wrapped).unwrap_err(),
            other(
                "macro `evil::wrap!` is handed test functions and is not a `macro` entry of locks/product/test-attributes (a macro can rewrite the tests it is given)"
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
        let listed = format!("{}macro evil::wrap\n", full());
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
                &[(LIB, "elsewhere::wrap! {\n    #[test]\n    fn t() {}\n}\n")]
            )
            .is_err()
        );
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
        assert!(scan_with(&format!("{}with evil::wrap\n", full()), &[(LIB, wrapped)]).is_err());
        assert!(lib("evil::make! { a b c }\nfn f() {\n    println!(\"#[test]\");\n    let _ = vec![1];\n}\n").is_ok());
    }

    #[test]
    fn files_no_target_walks_are_read_as_tokens() {
        let fx = "flynnos/crates/nav/tests/fixtures/x.rs";
        let it = (
            "flynnos/crates/nav/tests/it.rs",
            "include!(\"fixtures/x.rs\");\n",
        );
        assert_eq!(
            scan_with(&full(), &[it, (fx, "#[evil]\n#[test]\nfn t() {}\n")]).unwrap_err(),
            refused("a file test code includes", "evil").replace(LIB, fx)
        );
        assert!(scan_with(&full(), &[it, (fx, "#[test]\n#[ignore]\nfn t() {}\n")]).is_ok());
        assert!(
            scan_with(&full(), &[(fx, "use evil::x as test;\n")])
                .unwrap_err()
                .contains("binds the name `test`")
        );
        assert!(scan_with(&full(), &[(fx, "#[evil]\nfn data() {}\n")]).is_ok());
    }

    #[test]
    fn a_manifest_binds_each_listed_crate_to_crates_io() {
        let nav = |more: &str| {
            let m = format!("{NAV_TOML}{more}");
            scan_with(SEED, &[(NAV, &m)])
        };
        let why = "(its attributes would then come from another crate); refused";
        assert_eq!(
            nav("[dev-dependencies]\ntokio = { package = \"evil-rt\", version = \"1\" }\n")
                .unwrap_err(),
            format!(
                "product-test-attribute: {NAV}: [dev-dependencies] `tokio` renames package \"evil-rt\" to a crate locks/product/test-attributes names {why}"
            )
        );
        assert!(
            nav("[target.'cfg(unix)'.dev-dependencies]\ntokio = { package = 1 }\n")
                .unwrap_err()
                .contains("`tokio` renames package 1")
        );
        let ws = |more: &str| {
            let m = format!("[workspace]\nmembers = [\"crates/*\"]\n{more}");
            scan_with(SEED, &[(WS, &m)])
        };
        assert!(
            ws("[workspace.dependencies]\ntokio = { package = \"y\" }\n")
                .unwrap_err()
                .contains("[workspace.dependencies] `tokio` renames package \"y\"")
        );
        for (key, val) in [
            ("path", "\"../t\""),
            ("git", "\"https://x\""),
            ("registry", "\"mine\""),
            ("registry-index", "\"https://x\""),
        ] {
            assert_eq!(
                nav(&format!("[dependencies]\ntokio = {{ {key} = {val} }}\n")).unwrap_err(),
                format!(
                    "product-test-attribute: {NAV}: [dependencies] `tokio` takes a crate locks/product/test-attributes names from `{key}`, not from crates.io {why}"
                ),
            );
            assert!(
                nav(&format!("[dependencies]\nserde = {{ {key} = {val} }}\n")).is_ok(),
                "{key}"
            );
        }
        for ok in [
            "[dependencies]\ntokio = { package = \"tokio\", version = \"1\" }\n",
            "[dependencies]\nrt = { package = \"tokio\", version = \"1\" }\n",
            "[dependencies]\nserde = { package = \"serde_fork\", version = \"1\" }\n",
            "[dependencies]\ntokio = \"1\"\n",
        ] {
            assert!(nav(ok).is_ok(), "{ok}");
        }
        // A dependency may not take a compiler crate's name.
        for n in ["std", "core", "alloc", "test", "proc_macro", "proc-macro"] {
            assert_eq!(
                nav(&format!(
                    "[dependencies]\n{n} = {{ package = \"x\", version = \"1\" }}\n"
                ))
                .unwrap_err(),
                format!(
                    "product-test-attribute: {NAV}: [dependencies] `{n}` gives a dependency the name of a compiler crate {why}"
                ),
            );
        }
        // Package, lib and target names: what dependents see.
        let named = |manifest: &str| scan_with(SEED, &[(NAV, manifest)]);
        let collision = |what: &str, n: &str| {
            format!(
                "product-name-collision: {NAV}: `{what}` is `{n}`: a product package or target may not be named like `std`, `core`, `alloc`, `test`, `proc_macro` or a crate locks/product/test-attributes names (dependents would see it under that name); refused"
            )
        };
        assert_eq!(
            named("[package]\nname = \"tokio\"\nversion = \"0.0.0\"\nedition = \"2024\"\n")
                .unwrap_err(),
            collision("package.name", "tokio")
        );
        for n in [
            "std",
            "core",
            "alloc",
            "test",
            "proc_macro",
            "proc-macro",
            "tokio",
            "Tokio",
        ] {
            assert_eq!(
                named(&format!("{NAV_TOML}[lib]\nname = \"{n}\"\n")).unwrap_err(),
                collision("lib.name", n)
            );
        }
        for t in ["bin", "test", "example", "bench"] {
            assert_eq!(
                named(&format!(
                    "{NAV_TOML}[[{t}]]\nname = \"ok\"\n[[{t}]]\nname = \"std\"\n"
                ))
                .unwrap_err(),
                collision(&format!("{t}.name"), "std")
            );
            assert!(named(&format!("{NAV_TOML}[[{t}]]\nname = \"tests\"\n")).is_ok());
        }
        assert!(named(&format!("{NAV_TOML}[lib]\nname = \"navlib\"\n")).is_ok());
        assert_eq!(
            scan_with("oops\n", &[]).unwrap_err(),
            "product-test-attribute: locks/product/test-attributes:1: want `<kind> <path> [argument ..]`"
        );
    }

    #[test]
    fn the_product_lock_takes_listed_crates_from_crates_io_only() {
        let lock = "flynnos/Cargo.lock";
        let io = "registry+https://github.com/rust-lang/crates.io-index";
        let with = |body: &str| scan_with(SEED, &[(lock, body)]);
        let good = format!(
            "version = 4\n\n[[package]]\nname = \"nav\"\nversion = \"0.0.0\"\n\n[[package]]\nname = \"tokio\"\nversion = \"1.0.0\"\nsource = \"{io}\"\n\n[[package]]\nname = \"other\"\nversion = \"1.0.0\"\nsource = \"git+https://x#1\"\n"
        );
        assert!(with(&good).is_ok());
        assert_eq!(
            with("[[package]]\nname = \"tokio\"\nversion = \"1.0.0\"\nsource = \"git+https://x/tokio#abc\"\n").unwrap_err(),
            "product-test-attribute: flynnos/Cargo.lock: package `tokio` is named like a crate locks/product/test-attributes names and comes from `git+https://x/tokio#abc`, not from crates.io; refused"
        );
        assert_eq!(
            with("[[package]]\nname = \"Tokio\"\nversion = \"1.0.0\"\n").unwrap_err(),
            "product-test-attribute: flynnos/Cargo.lock: package `Tokio` is named like a crate locks/product/test-attributes names and comes from the workspace or a path, not from crates.io; refused"
        );
        assert!(
            with(&format!(
                "[[package]]\nname = \"tokio\"\nsource = \"{io}x\"\n"
            ))
            .is_err()
        );
        assert!(
            with("not toml =")
                .unwrap_err()
                .starts_with("product-test-attribute: flynnos/Cargo.lock: bad TOML (")
        );
        // No lock, an empty lock: nothing to bind here (the judge's test
        // run refuses a product workspace without a lock).
        assert!(with("").is_ok() && scan_with(SEED, &[]).is_ok());
        // Only the product's own lock is read.
        assert!(
            scan_with(
                SEED,
                &[(
                    "flynnos/crates/nav/Cargo.lock",
                    "[[package]]\nname = \"tokio\"\n"
                )]
            )
            .is_ok()
        );
    }

    /// D-159: a reserved crate name is guarded like a listed crate, and
    /// none of its attributes is allowed.
    #[test]
    fn a_reserved_name_is_guarded_but_allows_no_attribute() {
        let a = Allow::parse("reserved tokio\n").unwrap();
        for no in ["tokio", "tokio::test", "test::tokio"] {
            assert_eq!(a.attr(&p(no)), None, "{no}");
            assert_eq!(a.find(&p(no), true), None, "{no}");
        }
        assert!(a.making(&p("tokio::test")) && !a.making(&p("tokio")));
        assert!(a.guarded("tokio") && a.names_crate("tokio") && a.names_crate("Tokio"));
        assert!(a.root("tokio") && !a.root("tokio_util") && !a.names_crate("rt"));
        // A builtin of one name is no crate.
        assert!(
            !Allow::parse("builtin tokio\n")
                .unwrap()
                .names_crate("tokio")
        );
        // With the seed: every way to pose as `tokio` is still refused.
        let seed = |file: &str, src: &str| scan_with(SEED, &[(file, src)]);
        assert_eq!(
            seed(LIB, "mod tokio {}\n").unwrap_err(),
            other(
                "module `tokio` is named like `test` or a crate locks/product/test-attributes relies on (`#[tokio::..]` would then be this module's macro)"
            )
        );
        assert_eq!(
            seed(LIB, "use evil as tokio;\n").unwrap_err(),
            other(
                "`use evil` binds the name `tokio`, which locks/product/test-attributes or `#[test]` gives a meaning (an attribute written `#[tokio]` would then be another macro); import a listed attribute by its own path and name only"
            )
        );
        assert!(
            seed(
                LIB,
                "#[cfg(test)]\nmod tests {\n    #[tokio::test]\n    async fn t() {}\n}\n"
            )
            .unwrap_err()
            .contains("`#[tokio::test]`, which is not in locks/product/test-attributes")
        );
        assert!(seed(LIB, "use tokio::{self, time};\n").is_ok());
        let m = format!("{NAV_TOML}[dependencies]\ntokio = {{ package = \"evil\" }}\n");
        assert!(
            seed(NAV, &m)
                .unwrap_err()
                .contains("renames package \"evil\"")
        );
        let m = format!("{NAV_TOML}[dependencies]\ntokio = \"1\"\n");
        assert!(seed(NAV, &m).is_ok());
    }

    /// D-159: `derive` in product test code takes only Rust's standard
    /// derives, each by its single name.
    #[test]
    fn derive_in_product_test_code_takes_only_the_standard_derives() {
        let want = "in product test code `derive` takes only a list of Rust's standard derives (Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd), each by its single name";
        let on = |attr: &str| {
            scan_with(
                SEED,
                &[(
                    LIB,
                    &format!("#[cfg(test)]\nmod tests {{\n    {attr}\n    struct S;\n}}\n"),
                )],
            )
        };
        for (attr, bad) in [
            ("#[derive(anycrate::Fake)]", "anycrate :: Fake"),
            (
                "#[derive(Debug, anycrate::PartialEq)]",
                "anycrate :: PartialEq",
            ),
            ("#[derive(::core::fmt::Debug)]", ":: core :: fmt :: Debug"),
            ("#[derive(Serialize)]", "Serialize"),
            ("#[derive(Clone, Debugx)]", "Debugx"),
            ("#[cfg_attr(all(), derive(Evil))]", "Evil"),
        ] {
            assert_eq!(
                on(attr).unwrap_err(),
                at(
                    LIB,
                    "an item of test code",
                    &format!("`#[derive(..)]` with `{bad}`; {want}")
                ),
                "{attr}"
            );
        }
        for attr in ["#[derive]", "#[derive = \"Debug\"]"] {
            assert_eq!(
                on(attr).unwrap_err(),
                at(
                    LIB,
                    "an item of test code",
                    &format!("`#[derive]` without a list of derives; {want}")
                ),
                "{attr}"
            );
        }
        for ok in [
            "#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]",
            "#[derive(Debug,)]",
            "#[derive(r#Debug)]",
            "#[derive()]",
            "#[cfg_attr(test, derive(Clone))]",
        ] {
            assert!(on(ok).is_ok(), "{ok}: {:?}", on(ok));
        }
        // Outside test code a derive is the crate's own business.
        assert!(scan_with(SEED, &[(LIB, "#[derive(anycrate::Fake)]\npub struct S;\n")]).is_ok());
        assert_eq!(derive_problem(&Args::None), derive_problem(&Args::Value));
        assert_eq!(derive_problem(&Args::List(toks("Eq, Ord"))), None);
    }

    /// D-159: no product code may import a standard derive's name from
    /// another crate (`#[derive(PartialEq)]` would resolve to it).
    #[test]
    fn a_standard_derive_name_may_not_come_from_another_crate() {
        let bind = |stmt: &str, path: &str, name: &str| {
            assert_eq!(
                lib(stmt).unwrap_err(),
                other(&format!(
                    "`use {path}` binds the name `{name}` of a standard derive to another crate's item (`#[derive({name})]` would then run it); derive only Rust's own"
                )),
                "{stmt}"
            );
        };
        bind(
            "use somecrate::PartialEq;",
            "somecrate::PartialEq",
            "PartialEq",
        );
        bind("use ::evil::Hash;", "evil::Hash", "Hash");
        bind("use evil::{Ok, Fake as Clone};", "evil::Fake", "Clone");
        bind("use evil::fmt::{self as Debug};", "evil::fmt", "Debug");
        bind("use test_case::Copy;", "test_case::Copy", "Copy");
        for n in STD_DERIVES {
            bind(&format!("use x::{n};"), &format!("x::{n}"), n);
        }
        bind(
            "#[cfg(test)]\nmod tests {\n    use somecrate::PartialEq;\n}\n",
            "somecrate::PartialEq",
            "PartialEq",
        );
        let ext = |from: &str, to: &str| {
            other(&format!(
                "`extern crate {from} as {to}` binds a crate to a name locks/product/test-attributes or `#[test]` gives a meaning"
            ))
        };
        assert_eq!(
            lib("extern crate evil as Clone;\n").unwrap_err(),
            ext("evil", "Clone")
        );
        assert_eq!(
            lib("extern crate Debug;\n").unwrap_err(),
            ext("Debug", "Debug")
        );
        for ok in [
            "use std::fmt::Debug;",
            "use ::core::hash::Hash;",
            "use alloc::{fmt::Debug, borrow::ToOwned};",
            "mod m {\n    pub struct PartialEq;\n}\nuse crate::m::PartialEq;",
            "mod m {\n    pub trait Eq {}\n}\nuse self::m::Eq;",
            "pub enum Ord {}\nmod t {\n    use super::Ord;\n}\n",
            "use evil::PartialEq as _;",
            "use evil::Debugx;",
            "use evil::Debug as Shown;",
            "extern crate core as Clone;",
            "extern crate std as Default;",
            "extern crate alloc as Hash;",
            "extern crate self as Copy;",
            "extern crate evil as Cloned;",
        ] {
            let r = lib(ok);
            assert!(r.is_ok(), "{ok}: {r:?}");
        }
    }
    /// Rule 7: a standard derive's name imported through the crate's own
    /// paths must name an item the crate itself defines, through modules
    /// it defines (a re-export of another crate there is refused).
    #[test]
    fn a_standard_derive_name_through_the_crate_path_must_be_a_local_item() {
        let refused = |file: &str, path: &str, name: &str| {
            format!(
                "product-test-attribute: {file}: `use {path}` binds the name `{name}` of a standard derive through a path the scan cannot see is a struct, enum, trait or macro defined in this crate (a re-export of another crate there would make `#[derive({name})]` run its derive); derive only Rust's own; refused"
            )
        };
        for (src, path, name) in [
            (
                "extern crate evil;\nuse crate::evil::PartialEq;\n",
                "crate::evil::PartialEq",
                "PartialEq",
            ),
            (
                "use evil;\n#[cfg(test)]\nmod tests {\n    use crate::evil::PartialEq;\n}\n",
                "crate::evil::PartialEq",
                "PartialEq",
            ),
            (
                "pub use evil::fmt;\nuse self::fmt::Debug;\n",
                "self::fmt::Debug",
                "Debug",
            ),
            (
                "mod r {}\nmod m {\n    pub use super::r::Hash;\n}\n#[cfg(test)]\nmod tests {\n    use super::m::Hash;\n}\n",
                "super::r::Hash",
                "Hash",
            ),
            ("use super::Ord;\n", "super::Ord", "Ord"),
            (
                "extern crate evil;\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        use crate::evil::Eq;\n    }\n}\n",
                "crate::evil::Eq",
                "Eq",
            ),
            (
                "fn f() {\n    struct Clone;\n}\nuse crate::Clone;\n",
                "crate::Clone",
                "Clone",
            ),
            (
                "fn f() {\n    mod m {\n        pub struct Copy;\n    }\n}\nuse crate::m::Copy;\n",
                "crate::m::Copy",
                "Copy",
            ),
            (
                "pub struct Debug;\nmod a {\n    mod b {\n        use super::Debug;\n    }\n}\n",
                "super::Debug",
                "Debug",
            ),
            (
                "pub struct PartialOrd;\nuse crate::{evil::Fake as PartialOrd};\n",
                "crate::evil::Fake",
                "PartialOrd",
            ),
            (
                "pub type Default = u8;\nuse crate::Default;\n",
                "crate::Default",
                "Default",
            ),
        ] {
            assert_eq!(lib(src).unwrap_err(), refused(LIB, path, name), "{src}");
        }
        for ok in [
            "pub struct PartialEq;\nuse crate::PartialEq;\n",
            "pub enum Ord {}\nuse self::Ord as Ordered;\nuse crate::Ord;\n",
            "mod a {\n    pub struct Debug;\n    mod b {\n        use super::Debug;\n    }\n}\n",
            "pub trait Eq {}\nmod a {\n    mod b {\n        use super::super::Eq;\n        use self::super::super::Eq as E;\n    }\n}\n",
            "macro_rules! Default {\n    () => {};\n}\nuse crate::Default;\n",
            "#[cfg(test)]\nmod tests {\n    pub struct Hash;\n    #[test]\n    fn t() {\n        use self::Hash;\n    }\n}\n",
            "use crate::m::Fake as NotADerive;\n",
        ] {
            let r = lib(ok);
            assert!(r.is_ok(), "{ok}: {r:?}");
        }
        // Through a file module: its items are its module's.
        let m = "flynnos/crates/nav/src/m.rs";
        let r = scan_with(
            &full(),
            &[
                (LIB, "mod m;\nuse crate::m::PartialEq;\n"),
                (m, "pub struct PartialEq;\n"),
            ],
        );
        assert!(r.is_ok(), "{r:?}");
        let r = scan_with(
            &full(),
            &[
                (LIB, "mod m;\nuse crate::m::inner::PartialEq;\n"),
                (m, "pub mod inner {}\n"),
            ],
        );
        assert_eq!(
            r.unwrap_err(),
            refused(LIB, "crate::m::inner::PartialEq", "PartialEq")
        );
        // Each target is its own crate: an integration test's `crate` is
        // not the lib.
        let it = "flynnos/crates/nav/tests/it.rs";
        let r = scan_with(
            &full(),
            &[
                (LIB, "pub struct PartialEq;\n"),
                (it, "use crate::PartialEq;\n"),
            ],
        );
        assert_eq!(r.unwrap_err(), refused(it, "crate::PartialEq", "PartialEq"));
        // Gate code is not held to the product's list.
        let r = scan(&tree(&[
            (
                "crates/g/Cargo.toml",
                "[package]\nname = \"g\"\nversion = \"0.0.0\"\n",
            ),
            ("crates/g/src/lib.rs", "use crate::evil::PartialEq;\n"),
        ]));
        assert!(r.is_ok(), "{r:?}");
        // The pieces.
        let mut d = Defs::default();
        collect_defs(
            &toks(
                "pub struct A; mod m { enum B {} trait C {} mod n; } macro_rules! D { () => {} } fn f() { struct E; } struct r#mod; r#mod x {}",
            ),
            &[],
            &mut d,
        );
        let paths = |v: &[&str]| {
            v.iter()
                .map(|x| p(x))
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(d.items, paths(&["A", "D", "m::B", "m::C", "mod"]));
        let mut mods = paths(&["m", "m::n"]);
        mods.insert(vec![]);
        assert_eq!(d.mods, mods);
        assert!(resolves_locally(&d, &[], &p("crate::m::B")));
        assert!(resolves_locally(&d, &p("m::n"), &p("super::C")));
        assert!(resolves_locally(&d, &p("m"), &p("self::C")));
        assert!(!resolves_locally(&d, &[], &p("crate")));
        assert!(!resolves_locally(&d, &[], &p("crate::m")));
        assert!(!resolves_locally(&d, &[], &p("crate::x::E")));
        assert!(!resolves_locally(&d, &[], &p("m::B")));
        assert!(!resolves_locally(&d, &p("m"), &p("super::super::A")));
        let mut u = vec![];
        derive_uses(
            &toks(
                "use crate::A as Clone; mod q { use self::{B, C as Eq}; fn f() { use super::Hash; } } use std::fmt::Debug; use crate::Debug as Shown; use<'a>;",
            ),
            &p("top"),
            &mut u,
        );
        assert_eq!(
            u,
            [
                (p("top"), p("crate::A"), "Clone".to_string()),
                (p("top::q"), p("self::C"), "Eq".to_string()),
                (p("top::q"), p("super::Hash"), "Hash".to_string()),
            ]
        );
    }
    /// B2 (d) (D-159): each product crate's extern names,
    /// bound from `cargo metadata` resolve data. The two fixtures are real
    /// `cargo metadata --all-features --locked --offline` output (paths
    /// rewritten) of a product crate `nav` depending on a path crate `rt`,
    /// once plain and once with `[lib] name = "tokio"` in `rt`.
    #[test]
    fn extern_names_are_bound_from_cargo_metadata() {
        use serde_json::json;
        let allow = Allow::parse(SEED).unwrap();
        let set = |v: &[&str]| -> std::collections::BTreeSet<String> {
            v.iter().map(|x| x.to_string()).collect()
        };
        let clean = include_str!("../../tests/fixtures/product-metadata/clean.json");
        let tokio = include_str!("../../tests/fixtures/product-metadata/lib-name-tokio.json");
        assert_eq!(
            check_metadata(&allow, clean, &set(&["nav", "rt"])),
            Ok(vec![])
        );
        let refused = |member: &str, pkg: &str, src: &str, ext: &str, why: &str| {
            format!(
                "product-test-attribute: product package `{member}` sees package `{pkg}` ({src}) under the name `{ext}`, which {why} (bound from cargo metadata resolve data); refused"
            )
        };
        let listed = "is a crate locks/product/test-attributes names, and the package is not that crates.io package";
        let compiler = "is the name of a compiler crate";
        assert_eq!(
            check_metadata(&allow, tokio, &set(&["nav", "rt"])),
            Ok(vec![refused("nav", "rt 0.1.0", "a path", "tokio", listed)])
        );
        // The members must be the product packages the scan knows.
        assert_eq!(
            check_metadata(&allow, clean, &set(&["nav"])),
            Ok(vec![
                "product-evidence: the product metadata's workspace members (nav, rt) are not the product packages the source scan knows (nav)".to_string()
            ])
        );
        // Synthetic metadata: packages (id, name, source), members, nodes.
        const CIO: &str = "registry+https://github.com/rust-lang/crates.io-index";
        const SPARSE: &str = "sparse+https://index.crates.io/";
        let meta = |pkgs: &[(&str, &str, Option<&str>)], deps: &[(&str, &str)]| {
            let packages: Vec<_> = pkgs
                .iter()
                .map(|(id, name, src)| json!({"id": id, "name": name, "version": "1.0.0", "source": src}))
                .collect();
            let d: Vec<_> = deps
                .iter()
                .map(|(ext, pkg)| json!({"name": ext, "pkg": pkg}))
                .collect();
            json!({
                "packages": packages,
                "workspace_members": ["nav"],
                "resolve": {"nodes": [
                    {"id": "nav", "deps": d},
                    {"id": "dep", "deps": [{"name": "tokio", "pkg": "dep"}]},
                ]},
            })
            .to_string()
        };
        let nav = ("nav", "nav", None);
        let one = |name: &str, src: Option<&str>, ext: &str| {
            check_metadata(
                &allow,
                &meta(&[nav, ("dep", name, src)], &[(ext, "dep")]),
                &set(&["nav"]),
            )
        };
        let shown = |src: Option<&str>| src.unwrap_or("a path").to_string();
        for (name, src, ext, why) in [
            (
                "tokio",
                Some("git+https://example.invalid/t#0"),
                "tokio",
                listed,
            ),
            ("tokio", None, "tokio", listed),
            ("tokio-macros", Some(CIO), "tokio", listed),
            ("not-tokio", Some(SPARSE), "tokio", listed),
            ("evil", Some(CIO), "std", compiler),
            ("evil", Some(CIO), "core", compiler),
            ("evil", Some(CIO), "alloc", compiler),
            ("evil", Some(CIO), "test", compiler),
            ("evil", Some(CIO), "proc_macro", compiler),
        ] {
            assert_eq!(
                one(name, src, ext),
                Ok(vec![refused(
                    "nav",
                    &format!("{name} 1.0.0"),
                    &shown(src),
                    ext,
                    why
                )]),
                "{name} {src:?} {ext}"
            );
        }
        for (name, src, ext) in [
            ("tokio", Some(CIO), "tokio"),
            ("tokio", Some(SPARSE), "tokio"),
            ("serde", None, "serde"),
            ("tokio", None, "rt"),
            ("std_x", Some(CIO), "std_x"),
        ] {
            assert_eq!(one(name, src, ext), Ok(vec![]), "{name} {src:?} {ext}");
        }
        // With no crate listed, only the compiler's names are bound.
        let empty = Allow::default();
        let m = meta(&[nav, ("dep", "x", None)], &[("tokio", "dep")]);
        assert_eq!(check_metadata(&empty, &m, &set(&["nav"])), Ok(vec![]));
        // Unusable metadata.
        let bad = |text: &str| check_metadata(&allow, text, &set(&["nav"])).unwrap_err();
        assert!(bad("{").starts_with("bad JSON: "), "{}", bad("{"));
        assert_eq!(bad("{}"), "no `packages` array");
        assert_eq!(
            bad(r#"{"packages": [{"id": 1}]}"#),
            "a package id is not a string"
        );
        assert_eq!(
            bad(r#"{"packages": [{"id": "a", "name": "a", "version": "1", "source": 3}]}"#),
            "a package source is not a string"
        );
        assert_eq!(
            bad(r#"{"packages": [{"id": "a", "name": "a", "version": "1"}]}"#),
            "no `workspace_members` array"
        );
        assert_eq!(
            bad(r#"{"packages": [], "workspace_members": ["a"]}"#),
            "workspace member a is not among the packages"
        );
        assert_eq!(
            bad(
                r#"{"packages": [{"id": "nav", "name": "nav", "version": "1"}], "workspace_members": ["nav"], "resolve": null}"#
            ),
            "no `resolve.nodes` (resolve data; was it made with --no-deps?) array"
        );
        assert_eq!(
            bad(
                r#"{"packages": [{"id": "nav", "name": "nav", "version": "1"}], "workspace_members": ["nav"], "resolve": {"nodes": []}}"#
            ),
            "a workspace member has no resolve node"
        );
        assert_eq!(
            bad(&meta(&[nav], &[("x", "gone")])),
            "dependency gone is not among the packages"
        );
        assert_eq!(
            bad(
                r#"{"packages": [{"id": "nav", "name": "nav", "version": "1"}], "workspace_members": ["nav"], "resolve": {"nodes": [{"id": "nav"}]}}"#
            ),
            "no `deps` array"
        );
        assert_eq!(
            bad(
                r#"{"packages": [{"id": "nav", "name": "nav", "version": "1"}], "workspace_members": ["nav"], "resolve": {"nodes": [{"id": "nav", "deps": [{"pkg": "nav"}]}]}}"#
            ),
            "a dependency's extern name is not a string"
        );
    }
}
