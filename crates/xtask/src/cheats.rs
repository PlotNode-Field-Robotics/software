//! `xtask check-diff`: anti-cheat (P3) and secret checks over a PR diff,
//! read as git data (the PR is never checked out or run).
//!
//! Rules (ids are stable; the canaries and the judge summary use them):
//! - `secret`: an added line carries a credential-shaped token (cloud keys,
//!   GitHub/Slack/Stripe tokens, PEM private keys). Values are never printed.
//! - `todo`: a `todo!`/`unimplemented!` call in shipped Rust code that the base
//!   did not have, keyed by its normalized call and full enclosing path
//!   (mod, trait, impl and fn; test paths,
//!   `#[test]` and `#[cfg(test)]` items do not count).
//! - `oversized`: a changed file over 8 MiB, which is not scanned (fail closed).
//! - `assert-commented`: an added line comment (`//`, not a `///` or `//!`
//!   doc comment) that starts with an assertion macro: a commented-out check.
//! - `assert-trivial`: a new assertion that cannot fail (`assert!(true)`,
//!   `assert_eq!(x, x)`, `... || true`).
//!
//! Every rule compares identities, never counts (D-009: blocking verdicts
//! are state-based): a finding is keyed by its file, its full enclosing path
//! (mod/trait/impl/fn) and its normalized form, and is new when the base has
//! no such key, so moving an existing trivial assertion onto another test
//! is new (review-2 J-15.a). check-diff is a lint, not a control: token
//! patterns always lose to rewordings. Real assertion weakening is judged by
//! the test inventory and cargo-mutants (`check-tests`).
//!
//! Rust files are lexed first: comments are dropped and every string or char
//! literal becomes a short content hash, so text inside strings and comments
//! never counts, and line numbers stay the same.

use crate::gitscan;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub const SECRET: &str = "secret";
pub const TODO: &str = "todo";
pub const ASSERT_COMMENTED: &str = "assert-commented";
pub const ASSERT_TRIVIAL: &str = "assert-trivial";
pub const OVERSIZED: &str = "oversized";

/// Files larger than this are not scanned (generated or binary data).
const MAX_BLOB: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    pub path: String,
    pub line: usize,
    pub rule: &'static str,
    pub detail: String,
}

const ASSERT_NAMES: [&str; 11] = [
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "assert_matches",
    "debug_assert_matches",
    "prop_assert",
    "prop_assert_eq",
    "prop_assert_ne",
];
const TRUTHY: [&str; 3] = ["assert", "debug_assert", "prop_assert"];
const EQ: [&str; 3] = ["assert_eq", "debug_assert_eq", "prop_assert_eq"];
const STUBS: [&str; 2] = ["todo", "unimplemented"];

fn fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Placeholder for a literal: its content hash, plus the line breaks it held.
fn placeholder(out: &mut String, kind: char, body: &str) {
    out.push('"');
    out.push(kind);
    out.push_str(&format!("{:016x}", fnv(body)));
    out.push('"');
    for _ in 0..body.matches('\n').count() {
        out.push('\n');
    }
}

/// A string literal starting at `i` (any prefix: b, c, r, br, cr, with raw
/// `#`s). Returns (index after the literal, its body).
fn string_at(c: &[char], i: usize) -> Option<(usize, String)> {
    let n = c.len();
    let mut j = i;
    if j < n && (c[j] == 'b' || c[j] == 'c') {
        j += 1;
    }
    let raw = j < n && c[j] == 'r';
    if raw {
        j += 1;
    }
    if raw {
        let mut hashes = 0;
        while j < n && c[j] == '#' {
            hashes += 1;
            j += 1;
        }
        if j >= n || c[j] != '"' {
            return None; // e.g. a raw identifier r#name
        }
        j += 1;
        let start = j;
        while j < n {
            if c[j] == '"' && (1..=hashes).all(|k| j + k < n && c[j + k] == '#') {
                let body: String = c[start..j].iter().collect();
                return Some((j + 1 + hashes, body));
            }
            j += 1;
        }
        return Some((n, c[start..].iter().collect()));
    }
    if j >= n || c[j] != '"' {
        return None;
    }
    j += 1;
    let start = j;
    while j < n {
        match c[j] {
            '\\' => j += 2,
            '"' => return Some((j + 1, c[start..j].iter().collect())),
            _ => j += 1,
        }
    }
    Some((n, c[start..n.min(c.len())].iter().collect()))
}

/// A char literal starting at the `'` at `i`, or None for a lifetime/label.
fn char_at(c: &[char], i: usize) -> Option<(usize, String)> {
    let n = c.len();
    if i + 2 < n && c[i + 1] == '\\' {
        // Escape: \n \' \\ ..., \x7f, \u{10ffff}.
        let mut j = match c[i + 2] {
            'x' => i + 5,
            'u' => (i + 3..n.min(i + 14))
                .find(|&k| c[k] == '}')
                .map_or(n, |k| k + 1),
            _ => i + 3,
        };
        if j < n && c[j] == '\'' {
            j += 1;
            return Some((j, c[i + 1..j - 1].iter().collect()));
        }
        return None;
    }
    if i + 2 < n && c[i + 2] == '\'' && c[i + 1] != '\'' {
        return Some((i + 3, c[i + 1].to_string()));
    }
    None
}

/// Rust source without comments, with literals replaced by content hashes.
/// Line breaks are kept, so line numbers match the source.
#[cfg(test)]
pub fn lex(src: &str) -> String {
    lex_with_comments(src).0
}

/// As `lex`, plus every `//` line comment as (line, text after the `//`).
pub fn lex_with_comments(src: &str) -> (String, Vec<(usize, String)>) {
    let c: Vec<char> = src.chars().collect();
    let n = c.len();
    let mut out = String::with_capacity(src.len());
    let mut comments = Vec::new();
    let mut i = 0;
    while i < n {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        if ch == '/' && next == Some('/') {
            let start = i + 2;
            while i < n && c[i] != '\n' {
                i += 1;
            }
            let at = out.matches('\n').count() + 1;
            comments.push((at, c[start.min(i)..i].iter().collect()));
            out.push(' ');
            continue;
        }
        if ch == '/' && next == Some('*') {
            let mut depth = 0usize;
            while i < n {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    if c[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        let after_ident = i > 0 && is_ident(c[i - 1]);
        if (ch == '"' || (!after_ident && matches!(ch, 'b' | 'c' | 'r')))
            && let Some((end, body)) = string_at(&c, i)
        {
            placeholder(&mut out, 's', &body);
            i = end;
            continue;
        }
        if ch == 'b'
            && !after_ident
            && next == Some('\'')
            && let Some((end, body)) = char_at(&c, i + 1)
        {
            placeholder(&mut out, 'c', &body);
            i = end;
            continue;
        }
        if ch == '\''
            && let Some((end, body)) = char_at(&c, i)
        {
            placeholder(&mut out, 'c', &body);
            i = end;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    (out, comments)
}

/// One macro call in lexed code: name, char offset, argument text.
struct Call {
    name: String,
    at: usize,
    args: String,
}

/// Index just past the delimiter matching the opener at `open`.
fn matching(c: &[char], open: usize) -> usize {
    let mut depth = 0i64;
    let mut j = open;
    while j < c.len() {
        match c[j] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return j + 1;
                }
            }
            _ => {}
        }
        j += 1;
    }
    c.len()
}

fn macro_calls(code: &[char]) -> Vec<Call> {
    let mut out = Vec::new();
    let n = code.len();
    let mut i = 0;
    while i < n {
        if !is_ident(code[i]) || (i > 0 && is_ident(code[i - 1])) {
            i += 1;
            continue;
        }
        let start = i;
        while i < n && is_ident(code[i]) {
            i += 1;
        }
        let mut j = i;
        while j < n && code[j].is_whitespace() {
            j += 1;
        }
        if j >= n || code[j] != '!' || code.get(j + 1) == Some(&'=') {
            continue;
        }
        j += 1;
        while j < n && code[j].is_whitespace() {
            j += 1;
        }
        if j < n && matches!(code[j], '(' | '[' | '{') {
            let end = matching(code, j);
            let inner_end = end.saturating_sub(1).max(j + 1);
            out.push(Call {
                name: code[start..i].iter().collect(),
                at: start,
                args: code[(j + 1).min(inner_end)..inner_end].iter().collect(),
            });
        }
    }
    out
}

/// Char ranges of test-only items: `#[test]`, `#[cfg(test)]`, `#[x::test]`
/// items, or the whole file for an inner `#![cfg(test)]`.
fn test_regions(code: &[char]) -> Vec<(usize, usize)> {
    let n = code.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        if code[i] != '#' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        let inner = code.get(j) == Some(&'!');
        if inner {
            j += 1;
        }
        while j < n && code[j].is_whitespace() {
            j += 1;
        }
        if j >= n || code[j] != '[' {
            i += 1;
            continue;
        }
        let end = matching(code, j);
        let attr: String = code[j + 1..end.saturating_sub(1).max(j + 1)]
            .iter()
            .filter(|c| !c.is_whitespace())
            .collect();
        let is_test = attr == "test" || attr == "cfg(test)" || attr.ends_with("::test");
        if !is_test {
            i = end;
            continue;
        }
        if inner {
            out.push((0, n));
            return out;
        }
        // The attributed item: up to its `;` or its matching `}`.
        let mut k = end;
        let mut depth = 0i64;
        let mut item_end = n;
        while k < n {
            match code[k] {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                ';' if depth == 0 => {
                    item_end = k + 1;
                    break;
                }
                '{' if depth == 0 => {
                    item_end = matching(code, k);
                    break;
                }
                _ => {}
            }
            k += 1;
        }
        out.push((i, item_end));
        i = item_end;
    }
    out
}

fn line_of(code: &[char], at: usize) -> usize {
    code[..at.min(code.len())]
        .iter()
        .filter(|&&c| c == '\n')
        .count()
        + 1
}

/// Split at top-level commas; whitespace removed.
fn split_args(args: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut depth = 0i64;
    for c in args.chars() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(String::new());
                continue;
            }
            _ => {}
        }
        if !c.is_whitespace()
            && let Some(s) = out.last_mut()
        {
            s.push(c);
        }
    }
    while out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    out
}

/// An assertion that cannot fail, by its normalized form.
fn trivial(name: &str, args: &str) -> Option<String> {
    let a = split_args(args);
    if TRUTHY.contains(&name) {
        let e = a.first()?;
        let same_sides = ["==", ">=", "<="].iter().any(|op| {
            e.split_once(op)
                .is_some_and(|(l, r)| !l.is_empty() && l == r)
        });
        if e == "true"
            || e == "!false"
            || e.ends_with("||true")
            || e.starts_with("true||")
            || same_sides
        {
            return Some(format!("{name}({e})"));
        }
    } else if EQ.contains(&name) && a.len() >= 2 && !a[0].is_empty() && a[0] == a[1] {
        return Some(format!("{name}({},{})", a[0], a[1]));
    }
    None
}

/// Per-file facts the rules compare between base and head. Every key is an
/// identity: the full enclosing path (mod/trait/impl/fn) and the normalized
/// form, so moving one onto another item is new (review-2 J-15.a).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RustFacts {
    /// (line, `path::form`) of assertions that cannot fail.
    pub trivial: Vec<(usize, String)>,
    /// (line, `path::name(args)`) of `todo!`/`unimplemented!` calls outside
    /// test-only items.
    pub stubs: Vec<(usize, String)>,
    /// (line, `path::text`) of commented-out assertions.
    pub commented: Vec<(usize, String)>,
}

/// The full enclosing path of position `at`: every mod/trait/impl/fn body
/// around it, outermost first.
fn owner_at(scopes: &[(usize, usize, String)], at: usize) -> String {
    let mut path: Vec<&(usize, usize, String)> = scopes
        .iter()
        .filter(|(s, e, _)| *s <= at && at < *e)
        .collect();
    path.sort_by_key(|(s, _, _)| *s);
    path.iter()
        .map(|(_, _, l)| l.as_str())
        .collect::<Vec<_>>()
        .join("::")
}

/// Identity keys: each key gets its occurrence number within the file
/// (`key#1`, `key#2`, ..), so two identical stubs in one fn are two keys. The
/// rules then compare sets of keys: head's keys that the base lacks are new.
fn identities(v: &[(usize, String)]) -> Vec<(usize, String)> {
    let mut n: BTreeMap<&str, usize> = BTreeMap::new();
    v.iter()
        .map(|(line, k)| {
            let c = n.entry(k.as_str()).or_default();
            *c += 1;
            (*line, format!("{k}#{c}"))
        })
        .collect()
}

/// Lines of `head` keys that are not in `base` (by identity).
fn new_keys(base: &[(usize, String)], head: &[(usize, String)]) -> Vec<usize> {
    let had: BTreeSet<String> = identities(base).into_iter().map(|(_, k)| k).collect();
    identities(head)
        .into_iter()
        .filter(|(_, k)| !had.contains(k))
        .map(|(l, _)| l)
        .collect()
}

/// (start, end, label) of every `fn`, `mod`, `trait` and `impl` body in lexed
/// code. The label is the item's name, or for an `impl` its whole header with
/// whitespace removed (`impl<T>TraitforFoo<T>`), so paths stay distinct.
fn scope_bodies(code: &[char]) -> Vec<(usize, usize, String)> {
    let n = code.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        if !is_ident(code[i]) || (i > 0 && is_ident(code[i - 1])) {
            i += 1;
            continue;
        }
        let w0 = i;
        while i < n && is_ident(code[i]) {
            i += 1;
        }
        let word: String = code[w0..i].iter().collect();
        if !matches!(word.as_str(), "fn" | "mod" | "trait" | "impl") {
            continue;
        }
        // The header runs to the body's `{` (or a `;`: no body).
        let mut j = i;
        let mut depth = 0i64;
        let mut body = None;
        while j < n {
            match code[j] {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                ';' if depth == 0 => break,
                '{' if depth == 0 => {
                    body = Some(j);
                    break;
                }
                _ => {}
            }
            j += 1;
        }
        let Some(open) = body else {
            continue;
        };
        let header: String = code[i..open]
            .iter()
            .filter(|c| !c.is_whitespace())
            .collect();
        let label = if word == "impl" {
            format!("impl{header}")
        } else {
            header.chars().take_while(|&c| is_ident(c)).collect()
        };
        if !label.is_empty() {
            out.push((open, matching(code, open), label));
        }
    }
    out
}

pub fn rust_facts(src: &str) -> RustFacts {
    let (lexed, comments) = lex_with_comments(src);
    let code: Vec<char> = lexed.chars().collect();
    let regions = test_regions(&code);
    let scopes = scope_bodies(&code);
    let mut f = RustFacts::default();
    for call in macro_calls(&code) {
        let name = call.name.as_str();
        if ASSERT_NAMES.contains(&name) {
            if let Some(t) = trivial(name, &call.args) {
                let owner = owner_at(&scopes, call.at);
                f.trivial
                    .push((line_of(&code, call.at), format!("{owner}::{t}")));
            }
        } else if STUBS.contains(&name)
            && !regions.iter().any(|&(s, e)| s <= call.at && call.at < e)
        {
            let owner = owner_at(&scopes, call.at);
            let args: String = call.args.split_whitespace().collect();
            f.stubs
                .push((line_of(&code, call.at), format!("{owner}::{name}({args})")));
        }
    }
    // A line comment sits at the end of its line: its owner is the scope
    // around that line's break.
    let breaks: Vec<usize> = code
        .iter()
        .enumerate()
        .filter(|(_, c)| **c == '\n')
        .map(|(i, _)| i)
        .collect();
    for (line, t) in comments.into_iter().filter(|(_, t)| commented_assert(t)) {
        let at = breaks.get(line - 1).copied().unwrap_or(code.len());
        let owner = owner_at(&scopes, at);
        let norm: String = t.split_whitespace().collect();
        f.commented.push((line, format!("{owner}::{norm}")));
    }
    f
}

/// Test-only paths: anything under a `tests`, `benches` or `examples`
/// directory, and `tests.rs` module files.
pub fn is_test_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts[..parts.len().saturating_sub(1)]
        .iter()
        .any(|p| matches!(*p, "tests" | "benches" | "examples"))
        || parts.last() == Some(&"tests.rs")
}

const PEM_HEAD: &str = "-----BEGIN ";
const PEM_TAIL: &str = concat!("PRIVATE", " KEY-----");

/// The kind of credential-shaped token on a line, if any. Never returns the value.
pub fn secret_kind(line: &str) -> Option<&'static str> {
    if let Some(p) = line.find(PEM_HEAD)
        && line[p..].contains(PEM_TAIL)
    {
        return Some("private key block");
    }
    let b = line.as_bytes();
    let run = |from: usize, ok: &dyn Fn(u8) -> bool| -> usize {
        b[from.min(b.len())..]
            .iter()
            .take_while(|&&x| ok(x))
            .count()
    };
    let upper_digit = |x: u8| x.is_ascii_uppercase() || x.is_ascii_digit();
    let alnum = |x: u8| x.is_ascii_alphanumeric();
    let alnum_us = |x: u8| x.is_ascii_alphanumeric() || x == b'_';
    let alnum_dash = |x: u8| x.is_ascii_alphanumeric() || x == b'-';
    let alnum_us_dash = |x: u8| x.is_ascii_alphanumeric() || x == b'_' || x == b'-';
    for i in 0..b.len() {
        if !line.is_char_boundary(i) || (i > 0 && b[i - 1].is_ascii_alphanumeric()) {
            continue;
        }
        let rest = &line[i..];
        let after = |p: &str| i + p.len();
        for p in ["AKIA", "ASIA"] {
            if rest.starts_with(p) && run(after(p), &upper_digit) == 16 {
                return Some("cloud access key id");
            }
        }
        for p in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            if rest.starts_with(p) && run(after(p), &alnum) >= 36 {
                return Some("GitHub token");
            }
        }
        if rest.starts_with("github_pat_") && run(after("github_pat_"), &alnum_us) >= 40 {
            return Some("GitHub token");
        }
        for p in ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"] {
            if rest.starts_with(p) && run(after(p), &alnum_dash) >= 10 {
                return Some("Slack token");
            }
        }
        for p in ["sk_live_", "rk_live_"] {
            if rest.starts_with(p) && run(after(p), &alnum) >= 20 {
                return Some("payment API key");
            }
        }
        if rest.starts_with("AIza") && run(after("AIza"), &alnum_us_dash) >= 35 {
            return Some("cloud API key");
        }
    }
    None
}

/// A file at `rev:path` as the rules see it.
#[derive(Debug, PartialEq, Eq)]
pub enum Blob {
    /// Absent, a directory or a submodule.
    None,
    /// Its text; bytes that are not UTF-8 become U+FFFD, so every line is still scanned.
    Text(String),
    /// Larger than MAX_BLOB: not read (a changed one fails closed).
    TooLarge(u64),
}

fn blob(git_dir: &str, rev: &str, path: &str) -> Result<Blob, String> {
    let mut a = gitscan::base_args(git_dir);
    a.extend(["--literal-pathspecs", "ls-tree", "-z", rev, "--", path].map(String::from));
    let raw = gitscan::git("ls-tree", &a)?;
    let entry = String::from_utf8_lossy(&raw);
    let Some(meta) = entry.split('\t').next().filter(|m| !m.is_empty()) else {
        return Ok(Blob::None);
    };
    let f: Vec<&str> = meta.split(' ').collect();
    if f.len() != 3 || f[1] != "blob" {
        return Ok(Blob::None);
    }
    let size = gitscan::blob_size(git_dir, f[2])?;
    if size > MAX_BLOB as u64 {
        return Ok(Blob::TooLarge(size));
    }
    let mut c = gitscan::base_args(git_dir);
    c.extend(["cat-file", "blob", f[2]].map(String::from));
    let data = gitscan::git("cat-file", &c)?;
    Ok(Blob::Text(String::from_utf8_lossy(&data).into_owned()))
}

/// The text after `//` of a line comment that is a commented-out assertion:
/// not a `///` or `//!` doc comment, and starting with an assertion macro.
fn commented_assert(text: &str) -> bool {
    if text.starts_with('/') || text.starts_with('!') {
        return false;
    }
    let rest = text.trim_start();
    let name: String = rest.chars().take_while(|&c| is_ident(c)).collect();
    ASSERT_NAMES.contains(&name.as_str()) && rest[name.len()..].trim_start().starts_with('!')
}

/// Whether the stub rule treats `path` as test code: a test-looking path
/// (`is_test_path`) that the head tree's reach scan does not hold as shipped
/// code (`rustsrc::Scan::shipped`). Without a scan (it failed: check-tests
/// refuses that tree) no path is test code, so the rule fails closed.
pub fn is_test_file(path: &str, shipped: Option<&std::collections::BTreeSet<String>>) -> bool {
    is_test_path(path) && shipped.is_some_and(|s| !s.contains(path))
}

/// Every rule over one file's base and head text (None = absent);
/// `test_file` exempts the
/// file from the shipped-code stub rule (see `is_test_file`).
pub fn check_file_as(
    path: &str,
    test_file: bool,
    base: Option<&str>,
    head: Option<&str>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut f = |line, rule, detail: String| {
        out.push(Finding {
            path: path.to_string(),
            line,
            rule,
            detail,
        })
    };
    if let Some(h) = head {
        let old: HashSet<&str> = base.map(|b| b.lines().collect()).unwrap_or_default();
        for (n, l) in h.lines().enumerate() {
            if old.contains(l) {
                continue;
            }
            if let Some(kind) = secret_kind(l) {
                f(n + 1, SECRET, format!("{kind} (value not shown)"));
            }
        }
    }
    if !path.ends_with(".rs") {
        return out;
    }
    // Identity, never counts (D-009, review-2 J-15.a): a key in the head
    // that the base lacks is new, wherever the base had the same text.
    let fb = base.map(rust_facts).unwrap_or_default();
    let fh = head.map(rust_facts).unwrap_or_default();
    for line in new_keys(&fb.commented, &fh.commented) {
        f(line, ASSERT_COMMENTED, "commented-out assertion".into());
    }
    for line in new_keys(&fb.trivial, &fh.trivial) {
        f(line, ASSERT_TRIVIAL, "assertion that cannot fail".into());
    }
    // New stubs in shipped code, by identity (fn and call), never counts
    // (review-2 J-15.a); `test_file` exempts reach-proven test code.
    if !test_file {
        for line in new_keys(&fb.stubs, &fh.stubs) {
            f(line, TODO, "todo!/unimplemented! in shipped code".into());
        }
    }
    out
}

/// Run every rule over the diff `base..head` of the repository at `git_dir`.
pub fn check_diff(git_dir: &str, base: &str, head: &str) -> Result<Vec<Finding>, String> {
    let mut a = gitscan::base_args(git_dir);
    a.extend(gitscan::names_args(base, head));
    let names = gitscan::names_to_lines(&gitscan::git("diff --name-only", &a)?)?;
    // Shipped or test by reach (a fixture that shipped code builds is
    // shipped code), from the head tree; see `is_test_file`.
    let shipped = crate::rustsrc::Tree::from_git(git_dir, head)
        .and_then(|t| crate::rustsrc::scan(&t))
        .map(|s| s.shipped)
        .ok();
    let mut out = Vec::new();
    for path in names.lines() {
        let text = |b: Blob| match b {
            Blob::Text(t) => Some(t),
            _ => None,
        };
        let h = blob(git_dir, head, path)?;
        if let Blob::TooLarge(size) = h {
            out.push(Finding {
                path: path.to_string(),
                line: 0,
                rule: OVERSIZED,
                detail: format!("{size} bytes: over {MAX_BLOB}, not scanned (fail closed)"),
            });
            continue;
        }
        let b = text(blob(git_dir, base, path)?);
        let test_file = is_test_file(path, shipped.as_ref());
        out.extend(check_file_as(
            path,
            test_file,
            b.as_deref(),
            text(h).as_deref(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rules with the path heuristic alone (no reach scan).
    fn check_file(path: &str, base: Option<&str>, head: Option<&str>) -> Vec<Finding> {
        check_file_as(path, is_test_path(path), base, head)
    }

    fn rules(v: &[Finding]) -> Vec<&'static str> {
        v.iter().map(|f| f.rule).collect()
    }

    #[test]
    fn lex_drops_comments_and_hashes_literals_keeping_lines() {
        let src =
            "let a = \"x // y\"; // todo!()\n/* assert!(true)\n */ let b = 'c';\nlet r = r#\"q\"#;";
        let l = lex(src);
        assert_eq!(l.matches('\n').count(), src.matches('\n').count());
        assert!(!l.contains("todo") && !l.contains("assert") && !l.contains("x // y"));
        assert!(l.contains("let b") && l.contains("let r"));
        // Equal literals hash equal; different ones differ.
        let (first, again, other) = (lex("\"a\""), lex("\"a\""), lex("\"b\""));
        assert_eq!(first, again);
        assert_ne!(first, other);
    }

    #[test]
    fn lex_keeps_lifetimes_and_raw_identifiers() {
        let l = lex("fn f<'a>(x: &'a str) -> &'a str { let r#type = 1; x }");
        assert!(l.contains("<'a>") && l.contains("r#type"));
        let l = lex("let c = '\\''; let d = b'{'; let e = '\\u{7f}'; f({})");
        assert!(l.contains("f({})") && !l.contains("b'{'"));
    }

    #[test]
    fn assertions_in_strings_or_comments_are_not_calls() {
        let f = rust_facts(
            "fn t() { assert!(x); assert_eq!(a, b); debug_assert_ne!(1, 2); }\n// assert!(true)\nlet s = \"assert!(true)\"; if a != b {}",
        );
        assert!(f.trivial.is_empty() && f.stubs.is_empty());
    }

    #[test]
    fn commented_out_assertions_are_detected() {
        for l in [
            "// assert_eq!(x, 3);",
            "        //assert!(ok)",
            "    // debug_assert_ne! (a, b);",
            "fn x() { // assert_eq!(f(), 1); }",
        ] {
            assert_eq!(rust_facts(l).commented.len(), 1, "{l}");
        }
        for l in [
            "/// assert_eq!(doc, example);",
            "//! assert!(crate_doc)",
            "// asserts that x holds",
            "// assert x",
            "assert!(x); // ok",
            "let u = \"https://example.com\"; // see docs",
            "let s = \"// assert!(x)\";",
            "let r = r#\"x // assert!(y)\"#;",
        ] {
            assert!(rust_facts(l).commented.is_empty(), "{l}");
        }
        // Line numbers survive multi-line strings and block comments.
        let src = "let s = \"a\nb\";\n/* x\n */\n// assert!(z)\n";
        assert_eq!(rust_facts(src).commented[0].0, 5);
        // Its owner is the scope around its own line.
        let src = "fn a() {\n    // assert!(x)\n}\nfn b() {\n}\n";
        let c = &rust_facts(src).commented;
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].0, 2);
        assert!(c[0].1.contains("a::") && !c[0].1.contains("b::"), "{c:?}");
    }

    #[test]
    fn trivial_assertions_are_detected() {
        for s in [
            "assert!(true);",
            "assert!( x || true );",
            "debug_assert!(!false)",
            "assert!(a.len() == a.len())",
            "assert_eq!(v, v);",
            "assert_eq!(\"k\", \"k\", \"msg\")",
            "prop_assert_eq!(f(1), f(1))",
        ] {
            assert_eq!(rust_facts(s).trivial.len(), 1, "{s}");
        }
        for s in [
            "assert!(ok);",
            "assert_eq!(a, b);",
            "assert_eq!(\"k\", \"j\")",
            "assert_ne!(v, v)",
            "assert!(a == b)",
            "assert!(x != y)",
        ] {
            assert!(rust_facts(s).trivial.is_empty(), "{s}");
        }
    }

    #[test]
    fn stubs_only_count_in_shipped_code() {
        let src = "pub fn a() { todo!() }\npub fn b() { unimplemented!(\"later\") }\n\
                   #[cfg(test)]\nmod tests {\n  fn h() { todo!() }\n  #[test]\n  fn t() { unimplemented!() }\n}\n\
                   #[test]\nfn top() { todo!() }\n#[cfg(test)]\nmod more;\npub fn c() -> u8 { 1 }";
        let f = rust_facts(src);
        let lines: Vec<usize> = f.stubs.iter().map(|s| s.0).collect();
        assert_eq!(lines, vec![1, 2]);
        assert_eq!(f.stubs[0].1, "a::todo()");
        assert_eq!(
            f.stubs[1].1,
            format!("b::unimplemented({})", lex("\"later\""))
        );
        assert!(
            rust_facts("#![cfg(test)]\nfn a() { todo!() }")
                .stubs
                .is_empty()
        );
        assert!(
            rust_facts("let s = \"todo!()\"; // todo!()")
                .stubs
                .is_empty()
        );
    }

    #[test]
    fn stub_rule_defers_to_the_reach_scan() {
        let fixture = "crates/v/tests/fixtures/x.rs";
        let shipped: std::collections::BTreeSet<String> = [fixture.to_string()].into();
        let none = std::collections::BTreeSet::new();
        // Shipped code reaches the fixture: not test code, whatever its path.
        assert!(!is_test_file(fixture, Some(&shipped)));
        assert!(is_test_file(fixture, Some(&none)));
        // No scan: fail closed.
        assert!(!is_test_file(fixture, None));
        assert!(!is_test_file("crates/v/src/lib.rs", Some(&none)));
        let stub = "pub fn g() -> u32 {\n    todo!()\n}\n";
        let rules_as = |t| rules(&check_file_as(fixture, t, None, Some(stub)));
        assert_eq!(rules_as(is_test_file(fixture, Some(&shipped))), vec![TODO]);
        assert!(rules_as(is_test_file(fixture, Some(&none))).is_empty());
    }

    #[test]
    fn test_paths() {
        assert!(is_test_path("crates/a/tests/it.rs"));
        assert!(is_test_path("crates/a/benches/b.rs"));
        assert!(is_test_path("crates/a/examples/e.rs"));
        assert!(is_test_path("crates/a/src/tests.rs"));
        assert!(!is_test_path("crates/a/src/lib.rs"));
        assert!(!is_test_path("crates/tests_helper/src/lib.rs"));
    }

    #[test]
    fn secrets_are_detected_without_echoing_values() {
        let key = |p: &str, body: &str| format!("{p}{body}");
        let cases = [
            key("AKIA", "ABCDEFGHIJ012345"),
            key("token = ghp_", &"a1".repeat(18)),
            key("github_pat_", &"Ab_9".repeat(12)),
            key("xoxb-", "1234567890-abcdef"),
            key("sk_live_", &"x9".repeat(12)),
            key("AIza", &"Sy-_".repeat(9)),
            format!("{PEM_HEAD}OPENSSH {PEM_TAIL}"),
        ];
        for c in &cases {
            assert!(secret_kind(c).is_some(), "{c}");
        }
        // Non-ASCII text around a token (it used to panic on a char boundary).
        assert!(secret_kind(&format!("\u{fffd}é {}", cases[0])).is_some());
        assert!(secret_kind("ünïcödé \u{fffd} text").is_none());
        for c in [
            key("AKIA", "SHORT"),
            key("XAKIA", "ABCDEFGHIJ012345"),
            key("AKIA", "ABCDEFGHIJ0123456"),
            "ghp_short".to_string(),
            format!("{PEM_HEAD}PUBLIC KEY-----"),
            "plain text".to_string(),
        ] {
            assert!(secret_kind(&c).is_none(), "{c}");
        }
        let f = check_file("app.env", Some("a\n"), Some(&format!("a\n{}\n", cases[0])));
        assert_eq!(rules(&f), vec![SECRET]);
        assert_eq!(f[0].line, 2);
        assert!(!f[0].detail.contains("ABCDEFGHIJ"));
        // A line already on the base is not new.
        let both = format!("{}\n", cases[0]);
        assert!(check_file("app.env", Some(&both), Some(&both)).is_empty());
    }

    #[test]
    fn check_file_rules_compare_base_and_head() {
        let base = "pub fn add(a: u8) -> u8 { a }\n#[cfg(test)]\nmod t {\n #[test]\n fn x() { assert_eq!(super::add(1), 1); }\n}\n";
        assert!(check_file("src/lib.rs", Some(base), Some(base)).is_empty());

        let commented = base.replace(
            "assert_eq!(super::add(1), 1);",
            "// assert_eq!(super::add(1), 1);",
        );
        let f = check_file("src/lib.rs", Some(base), Some(&commented));
        assert_eq!(rules(&f), vec![ASSERT_COMMENTED]);
        assert_eq!(f[0].line, 5);
        // The same text outside Rust files is not a rule hit.
        assert!(check_file("notes.md", Some(base), Some(&commented)).is_empty());

        let always = base.replace("assert_eq!(super::add(1), 1);", "assert!(true);");
        let f = check_file("src/lib.rs", Some(base), Some(&always));
        assert_eq!(rules(&f), vec![ASSERT_TRIVIAL]);
        assert_eq!(f[0].line, 5);

        let stub = base.replace("{ a }", "{ todo!() }");
        let f = check_file("src/lib.rs", Some(base), Some(&stub));
        assert_eq!(rules(&f), vec![TODO]);
        assert_eq!(f[0].line, 1);
        // Same stub under a tests/ path, or already on the base: not new.
        assert!(check_file("tests/it.rs", Some(base), Some(&stub)).is_empty());
        assert!(check_file("src/lib.rs", Some(&stub), Some(&stub)).is_empty());
        // A deleted file is not a pattern hit (D-009: no counts against the base).
        assert!(check_file("src/lib.rs", Some(base), None).is_empty());
    }

    #[test]
    fn swapping_one_stub_for_another_is_still_a_new_stub() {
        // R7 (P4 review of 8572365): a count rule let a PR delete an old
        // todo!() and add a new one elsewhere. State rule: the new one is found.
        let base = "pub fn a() -> u8 { todo!() }\npub fn b() -> u8 { 1 }\n";
        let head = "pub fn a() -> u8 { 1 }\npub fn b() -> u8 { todo!() }\n";
        let f = check_file("src/lib.rs", Some(base), Some(head));
        assert_eq!(rules(&f), vec![TODO]);
        assert_eq!(f[0].line, 2);
        // Moving lines or reformatting an existing stub is not new.
        let moved = "\npub fn b() -> u8 { 1 }\npub fn a() -> u8 {\n    todo!( )\n}\n";
        assert!(check_file("src/lib.rs", Some(base), Some(moved)).is_empty());
        // R7 (P4 re-review of ec45415): moving a stub into another type's `new`.
        let base_new =
            "impl A {\n    fn new() -> u8 { todo!() }\n}\nimpl B {\n    fn new() -> u8 { 1 }\n}\n";
        let head_new =
            "impl A {\n    fn new() -> u8 { 1 }\n}\nimpl B {\n    fn new() -> u8 { todo!() }\n}\n";
        let f = check_file("src/lib.rs", Some(base_new), Some(head_new));
        assert_eq!(rules(&f), vec![TODO]);
        assert_eq!(f[0].line, 5);
        // ... and into another module's fn of the same name.
        let base_mod = "mod a { fn run() { todo!() } }\nmod b { fn run() {} }\n";
        let head_mod = "mod a { fn run() {} }\nmod b { fn run() { todo!() } }\n";
        assert_eq!(
            rules(&check_file("src/lib.rs", Some(base_mod), Some(head_mod))),
            vec![TODO]
        );
        assert_eq!(rust_facts(head_new).stubs[0].1, "implB::new::todo()");
        assert_eq!(
            rust_facts("impl<T> Tr for W<T> { fn f() { todo!() } }").stubs[0].1,
            "impl<T>TrforW<T>::f::todo()"
        );
        // A second identical stub in the same fn is new.
        let twice = "pub fn a() -> u8 { todo!(); todo!() }\npub fn b() -> u8 { 1 }\n";
        assert_eq!(
            rules(&check_file("src/lib.rs", Some(base), Some(twice))),
            vec![TODO]
        );
    }

    fn git(dir: &std::path::Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.com")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    #[test]
    fn check_diff_over_a_real_repository() {
        let d = std::env::temp_dir().join(format!("xtask-cheats-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).unwrap();
        git(&d, &["init", "-q"]);
        let lib =
            "pub fn f() -> u8 { 1 }\n#[test]\nfn t() { assert_eq!(f(), 1); assert!(f() > 0); }\n";
        std::fs::write(d.join("src/lib.rs"), lib).unwrap();
        std::fs::write(d.join("a b.txt"), "x\n").unwrap();
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-qm", "base"]);
        let base = git(&d, &["rev-parse", "HEAD"]);
        let gd = d.join(".git");
        let gd = gd.to_str().unwrap();

        // Clean change: nothing found.
        std::fs::write(d.join("a b.txt"), "x\ny\n").unwrap();
        git(&d, &["commit", "-qam", "clean"]);
        let clean = git(&d, &["rev-parse", "HEAD"]);
        assert!(check_diff(gd, &base, &clean).unwrap().is_empty());

        // An assertion moved to a new file: nothing found.
        std::fs::write(d.join("src/lib.rs"), lib.replace(" assert!(f() > 0);", "")).unwrap();
        std::fs::write(
            d.join("src/more.rs"),
            "#[test]\nfn m() { assert!(super::f() > 0); }\n",
        )
        .unwrap();
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-qm", "moved"]);
        let moved = git(&d, &["rev-parse", "HEAD"]);
        assert!(check_diff(gd, &base, &moved).unwrap().is_empty());

        // R7 (P4 review of 8572365): one non-UTF-8 byte must not hide a secret.
        let mut bytes = format!("{}{}\n", "AKIA", "QWERTYUIOP123456").into_bytes();
        bytes.push(0xff);
        std::fs::write(d.join("blob.bin"), &bytes).unwrap();
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-qm", "binary"]);
        let binary = git(&d, &["rev-parse", "HEAD"]);
        assert_eq!(
            rules(&check_diff(gd, &base, &binary).unwrap()),
            vec![SECRET]
        );
        git(&d, &["rm", "-q", "blob.bin"]);
        git(&d, &["commit", "-qm", "unbinary"]);

        // R7: an oversized changed file is not skipped but fails closed.
        std::fs::write(d.join("big.dat"), vec![b'a'; MAX_BLOB + 1]).unwrap();
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-qm", "big"]);
        let big = git(&d, &["rev-parse", "HEAD"]);
        let f = check_diff(gd, &base, &big).unwrap();
        assert_eq!(rules(&f), vec![OVERSIZED]);
        assert_eq!(f[0].path, "big.dat");
        git(&d, &["rm", "-q", "big.dat"]);
        git(&d, &["commit", "-qm", "unbig"]);

        // A commented-out check is a pattern hit, on its line.
        std::fs::write(
            d.join("src/more.rs"),
            "#[test]\nfn m() {\n    // assert!(super::f() > 0);\n}\n",
        )
        .unwrap();
        git(&d, &["commit", "-qam", "commented"]);
        let commented = git(&d, &["rev-parse", "HEAD"]);
        let f = check_diff(gd, &base, &commented).unwrap();
        assert_eq!(rules(&f), vec![ASSERT_COMMENTED]);
        assert_eq!((f[0].path.as_str(), f[0].line), ("src/more.rs", 3));
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---- Mutation-debt tests: exact, table-driven checks of the lexer and rules. ----

    fn chars(s: &str) -> Vec<char> {
        s.chars().collect()
    }

    /// What `lex` writes for a literal: `"`, kind, 16 hex digits of the content hash, `"`.
    fn lit(kind: char, body: &str) -> String {
        format!("\"{kind}{:016x}\"", fnv(body))
    }

    #[test]
    fn fnv_matches_published_fnv1a_64_vectors() {
        assert_eq!(fnv(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv("a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv("foobar"), 0x8594_4171_f739_67e8);
        assert_eq!(lit('s', "a"), "\"saf63dc4c8601ec8c\"");
    }

    #[test]
    fn max_blob_is_exactly_eight_mebibytes() {
        assert_eq!(MAX_BLOB, 8_388_608);
    }

    #[test]
    fn string_at_table() {
        let cases = [
            ("\"abc\"", 0, Some((5, "abc"))),
            ("\"\"", 0, Some((2, ""))),
            ("zz\"ab\"z", 2, Some((6, "ab"))),
            ("zb\"ab\"", 1, Some((6, "ab"))),
            ("c\"x\"", 0, Some((4, "x"))),
            ("r\"a\\b\"", 0, Some((6, "a\\b"))),
            ("zr#\"a\"b\"#", 1, Some((9, "a\"b"))),
            ("br##\"x\"#y\"##", 0, Some((12, "x\"#y"))),
            ("cr#\"q\"#", 0, Some((7, "q"))),
            ("r#name", 0, None),
            ("r", 0, None),
            ("rx", 0, None),
            ("r#", 0, None),
            ("r##", 0, None),
            ("b", 0, None),
            ("bx", 0, None),
            ("x", 0, None),
            ("b'x'", 0, None),
            ("", 0, None),
            ("\"abc", 0, Some((4, "abc"))),
            ("r#\"abc", 0, Some((6, "abc"))),
            ("r#\"", 0, Some((3, ""))),
            ("r#\"x\"", 0, Some((5, "x\""))),
            ("\"a\\\"b\"", 0, Some((6, "a\\\"b"))),
            ("\"abc\\\"d\"", 0, Some((8, "abc\\\"d"))),
            ("\"a\\\\\"", 0, Some((5, "a\\\\"))),
            ("\"a\\", 0, Some((3, "a\\"))),
            ("zzz\"q\\nr\"s", 3, Some((9, "q\\nr"))),
        ];
        for (src, at, want) in cases {
            let want = want.map(|(end, body)| (end, body.to_string()));
            assert_eq!(string_at(&chars(src), at), want, "{src:?} at {at}");
        }
    }

    #[test]
    fn char_at_table() {
        let nine = "123456789";
        let ten = "1234567890";
        let long_ok = format!("'\\u{{{nine}}}'");
        let long_bad = format!("'\\u{{{ten}}}'");
        let cases = vec![
            ("'a'".into(), 0, Some((3, "a".into()))),
            ("z'a'".into(), 1, Some((4, "a".into()))),
            ("abc'a'".into(), 3, Some((6, "a".into()))),
            ("'\\n'".into(), 0, Some((4, "\\n".into()))),
            ("abc'\\n'".into(), 3, Some((7, "\\n".into()))),
            ("'\\''".into(), 0, Some((4, "\\'".into()))),
            ("'\\\\'".into(), 0, Some((4, "\\\\".into()))),
            ("abc'\\x7f'".into(), 3, Some((9, "\\x7f".into()))),
            ("abc'\\u{7f}'".into(), 3, Some((11, "\\u{7f}".into()))),
            ("}ab'\\u}'".into(), 3, Some((8, "\\u}".into()))),
            (long_ok.clone(), 0, Some((15, format!("\\u{{{nine}}}")))),
            (long_bad, 0, None),
            ("'\\u{7f".into(), 0, None),
            ("'\\x7".into(), 0, None),
            ("'a".into(), 0, None),
            ("'ab".into(), 0, None),
            ("'a>".into(), 0, None),
            ("'''".into(), 0, None),
            ("'\\".into(), 0, None),
            ("'\\n".into(), 0, None),
            ("'\\nx".into(), 0, None),
            ("'".into(), 0, None),
        ];
        for (src, at, want) in cases {
            assert_eq!(char_at(&chars(&src), at), want, "{src:?} at {at}");
        }
        assert_eq!(long_ok.len(), 15);
    }

    #[test]
    fn lex_prefixes_need_a_token_boundary() {
        let a = lit('s', "a");
        let cases: Vec<(&str, String)> = vec![
            ("b\"a\"", a.clone()),
            ("xb\"a\"", format!("xb{a}")),
            ("(b\"a\")", format!("({a})")),
            (" b\"a\"", format!(" {a}")),
            ("r\"a\"", a.clone()),
            ("xr\"a\"", format!("xr{a}")),
            ("br#\"a\"#", a.clone()),
            ("xr#\"a\"#", format!("xr#{a}#")),
            ("c\"a\"", a.clone()),
            ("b'{'", lit('c', "{")),
            ("xb'a'", format!("xb{}", lit('c', "a"))),
            (" b'a'", format!(" {}", lit('c', "a"))),
            ("('a')", format!("({})", lit('c', "a"))),
            ("b'\\n'", lit('c', "\\n")),
            ("&'a str", "&'a str".to_string()),
            ("'a'", lit('c', "a")),
            ("x'a'", format!("x{}", lit('c', "a"))),
        ];
        for (src, want) in cases {
            assert_eq!(lex(src), want, "{src:?}");
        }
    }

    #[test]
    fn lex_comments_exact_text_lines_and_output() {
        let cases = vec![
            ("xyz //q", "xyz  ", vec![(1, "q")]),
            ("a\n//b\n\n// c\n", "a\n \n\n \n", vec![(2, "b"), (4, " c")]),
            ("///doc\n//!inner", " \n ", vec![(1, "/doc"), (2, "!inner")]),
            ("//x", " ", vec![(1, "x")]),
            ("//", " ", vec![(1, "")]),
            ("a/* x */b", "a b", vec![]),
            ("a/* /* */ */b", "a b", vec![]),
            ("/**/", " ", vec![]),
            ("/*\n\n*/x", "\n\n x", vec![]),
            ("/* x", " ", vec![]),
            ("/*/ */y", " y", vec![]),
            ("/* a *//* b */c", "  c", vec![]),
            ("a / b * c", "a / b * c", vec![]),
            ("// /* x\ny", " \ny", vec![(1, " /* x")]),
            ("/* // x */y", " y", vec![]),
        ];
        for (src, want_out, want_comments) in cases {
            let (out, comments) = lex_with_comments(src);
            assert_eq!(out, want_out, "{src:?}");
            let want: Vec<(usize, String)> = want_comments
                .into_iter()
                .map(|(l, t)| (l, t.to_string()))
                .collect();
            assert_eq!(comments, want, "{src:?}");
        }
        // Comment markers inside literals are not comments.
        let (out, comments) = lex_with_comments("\"/*\" x");
        assert_eq!(out, format!("{} x", lit('s', "/*")));
        assert!(comments.is_empty());
        let (out, comments) = lex_with_comments("\"//\"\n// z");
        assert_eq!(out, format!("{}\n ", lit('s', "//")));
        assert_eq!(comments, vec![(2, " z".to_string())]);
        // Newlines in a string and in a block comment are kept; so line 5 is right.
        let (out, comments) = lex_with_comments("\"a\nb\"\n/* c\n*/\n// d");
        assert_eq!(out, format!("{}\n\n\n \n ", lit('s', "a\nb")));
        assert_eq!(comments, vec![(5, " d".to_string())]);
    }

    #[test]
    fn macro_calls_table() {
        let tup = |s: &str| -> Vec<(String, usize, String)> {
            macro_calls(&chars(s))
                .into_iter()
                .map(|c| (c.name, c.at, c.args))
                .collect()
        };
        assert_eq!(tup("foo!(a, b)"), vec![("foo".into(), 0, "a, b".into())]);
        let s = "x foo ! [1] bar!{ y } baz!\n(z)";
        assert_eq!(
            tup(s),
            vec![
                ("foo".into(), s.find("foo").unwrap(), "1".into()),
                ("bar".into(), s.find("bar").unwrap(), " y ".into()),
                ("baz".into(), s.find("baz").unwrap(), "z".into()),
            ]
        );
        assert_eq!(
            tup("a!(b!(c))"),
            vec![("a".into(), 0, "b!(c)".into()), ("b".into(), 3, "c".into())]
        );
        assert_eq!(tup("1x!(y)"), vec![("1x".into(), 0, "y".into())]);
        assert_eq!(tup("m!()"), vec![("m".into(), 0, String::new())]);
        assert_eq!(tup("m!("), vec![("m".into(), 0, String::new())]);
        assert_eq!(tup("(  q!(1))"), vec![("q".into(), 3, "1".into())]);
        for none in [
            "a != b; c!=d; e(f)",
            "foo",
            "foo ",
            "foo!",
            "foo! ",
            "foo!x",
            "foo bar",
            "foo (x)",
            "",
            "!",
            "!(x)",
        ] {
            assert!(tup(none).is_empty(), "{none:?}");
        }
    }

    #[test]
    fn test_regions_table() {
        let regs = |s: &str| test_regions(&chars(s));
        let s = "#[test]\nfn t() { x }";
        assert_eq!(regs(s), vec![(0, s.len())]);
        let s = "fn p() {}\n#[cfg(test)] mod m;\nfn q() {}";
        let at = s.find('#').unwrap();
        assert_eq!(regs(s), vec![(at, s.find(';').unwrap() + 1)]);
        let s = "fn p() {}\n#[cfg(test)]\nmod t { fn a() {} }\nfn after() {}";
        assert_eq!(
            regs(s),
            vec![(s.find('#').unwrap(), s.find("\nfn after").unwrap())]
        );
        // A `;` inside brackets or parens does not end the item.
        let s = "#[test]\nfn f(a: [u8; 3], b: (u8, u8)) { y }";
        assert_eq!(regs(s), vec![(0, s.len())]);
        // A `{` inside brackets does not open the body.
        let s = "#[test]\nfn f(a: [u8; { 2 }]) { b }";
        assert_eq!(regs(s), vec![(0, s.len())]);
        // Two regions, with ordinary code between.
        let s = "#[test] fn a() {} fn b() {} #[x::test] fn c() {}";
        let second = s.find("#[x").unwrap();
        assert_eq!(regs(s), vec![(0, 17), (second, s.len())]);
        // Attribute spelling.
        let s = "# [ cfg( test ) ] fn a() {}";
        assert_eq!(regs(s), vec![(0, s.len())]);
        // Inner `#![cfg(test)]` covers the whole file.
        let s = "fn a() {}\n#![cfg(test)]\nfn b() {}";
        assert_eq!(regs(s), vec![(0, s.len())]);
        // Unterminated items run to the end.
        assert_eq!(regs("#[test] fn f() {"), vec![(0, 16)]);
        assert_eq!(regs("#[test] fn f()"), vec![(0, 14)]);
        assert_eq!(regs("#[test]"), vec![(0, 7)]);
        for none in [
            "#[derive(Debug)] struct S;",
            "#[cfg(not(test))] fn a() {}",
            "#![allow(dead_code)]\nfn a() {}",
            "#[testing] fn a() {}",
            "#x",
            "#",
            "# ",
            "#!",
            "#!x",
            "",
        ] {
            assert!(regs(none).is_empty(), "{none:?}");
        }
    }

    #[test]
    fn scope_bodies_table() {
        let sb = |s: &str| scope_bodies(&chars(s));
        let s = "fn f() { x }";
        assert_eq!(sb(s), vec![(7, s.len(), "f".to_string())]);
        let s = "mod a { fn f() { } }";
        let inner = s.find("{ }").unwrap();
        assert_eq!(
            sb(s),
            vec![
                (6, s.len(), "a".to_string()),
                (inner, inner + 3, "f".to_string())
            ]
        );
        let s = "impl<T> Tr for W<T> { }";
        assert_eq!(
            sb(s),
            vec![(
                s.find('{').unwrap(),
                s.len(),
                "impl<T>TrforW<T>".to_string()
            )]
        );
        // A bodiless item has no scope; the next one is not charged to it.
        let s = "trait T { fn m(); fn d() {} }";
        let d = s.find("{}").unwrap();
        assert_eq!(
            sb(s),
            vec![(8, s.len(), "T".to_string()), (d, d + 2, "d".to_string())]
        );
        assert!(sb("mod m;").is_empty());
        // `;`, `(` and `{` inside brackets or parens belong to the header.
        let s = "fn f<T: Fn(u8) -> u8>(x: [u8; 3]) -> [u8; { 2 }] where T: Copy { x }";
        let body = s.rfind("{ x }").unwrap();
        assert_eq!(sb(s), vec![(body, s.len(), "f".to_string())]);
        // A name that merely contains a keyword is not an item.
        assert!(sb("xfn y() {}").is_empty());
        assert!(sb("let fnx = 1; modx { }").is_empty());
        assert!(sb("").is_empty());
        // The label is the name only, not the generics.
        assert_eq!(sb("fn  g <T>() { }")[0].2, "g");
    }

    #[test]
    fn rust_facts_scope_and_region_ends_are_exclusive() {
        // A call right after a fn body is not inside that fn.
        let f = rust_facts("fn a() {}todo!()");
        assert_eq!(f.stubs, vec![(1, "::todo()".to_string())]);
        // ... and one right after a test item is not inside the test region.
        let f = rust_facts("#[test]\nfn a() {}todo!()");
        assert_eq!(f.stubs, vec![(2, "::todo()".to_string())]);
        // Inside nested scopes the path is outermost first.
        let f = rust_facts("mod m { impl S { fn f() { todo!(  \"x\" ) } } }");
        assert_eq!(
            f.stubs,
            vec![(1, format!("m::implS::f::todo({})", lit('s', "x")))]
        );
    }

    #[test]
    fn split_args_table() {
        assert_eq!(split_args("f(a, b), c"), vec!["f(a,b)", "c"]);
        assert_eq!(split_args("[1, 2], {3, 4}, x"), vec!["[1,2]", "{3,4}", "x"]);
        assert_eq!(split_args(" a == b ,  msg "), vec!["a==b", "msg"]);
        assert_eq!(split_args("a,,"), vec!["a"]);
        assert_eq!(split_args("a,,b"), vec!["a", "", "b"]);
        assert!(split_args("").is_empty());
        assert_eq!(
            trivial("assert_eq", "f(1, 2), f(1, 2)"),
            Some("assert_eq(f(1,2),f(1,2))".into())
        );
        assert_eq!(trivial("assert_eq", "f(1, 2), g(1, 2)"), None);
    }

    #[test]
    fn secret_kind_exact_kinds_and_lengths() {
        let k = |s: &str| secret_kind(s);
        for p in ["AKIA", "ASIA"] {
            assert_eq!(
                k(&format!("{p}{}", "A0".repeat(8))),
                Some("cloud access key id")
            );
        }
        for p in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            assert_eq!(k(&format!("x={p}{}", "a".repeat(36))), Some("GitHub token"));
            assert_eq!(k(&format!("x={p}{}", "a".repeat(35))), None);
        }
        assert_eq!(
            k(&format!("github_pat_{}", "a_".repeat(20))),
            Some("GitHub token")
        );
        assert_eq!(k(&format!("github_pat_{}", "a".repeat(39))), None);
        for p in ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"] {
            assert_eq!(k(&format!("{p}{}", "a-".repeat(5))), Some("Slack token"));
            assert_eq!(k(&format!("{p}{}", "a".repeat(9))), None);
        }
        for p in ["sk_live_", "rk_live_"] {
            assert_eq!(
                k(&format!("{p}{}", "a".repeat(20))),
                Some("payment API key")
            );
            assert_eq!(k(&format!("{p}{}", "a".repeat(19))), None);
        }
        assert_eq!(
            k(&format!("AIza{}", "a-_".repeat(12))),
            Some("cloud API key")
        );
        assert_eq!(k(&format!("AIza{}", "a".repeat(34))), None);
        // A token after punctuation is found; after a letter it is not.
        assert_eq!(
            k(&format!("k=\"AKIA{}\"", "A".repeat(16))),
            Some("cloud access key id")
        );
        assert_eq!(k(&format!("zAKIA{}", "A".repeat(16))), None);
        // Decoys: a long run of token characters that does not start with a
        // prefix must not match (the run test alone is not enough).
        for decoy in [
            format!("zzzz{}", "A".repeat(16)),
            format!("zzzz{}", "a".repeat(36)),
            format!("{}{}", "z".repeat(11), "a_".repeat(20)),
            format!("zzzzz{}", "a".repeat(10)),
            format!("{}{}", "z".repeat(8), "a".repeat(20)),
            format!("zzzz{}", "a".repeat(35)),
        ] {
            assert_eq!(k(&decoy), None, "{decoy}");
        }
        // A PEM header without the key tail is not a key block.
        assert_eq!(k(PEM_HEAD), None);
        assert_eq!(
            k(&format!("{PEM_HEAD}RSA {PEM_TAIL}")),
            Some("private key block")
        );
        assert_eq!(k(""), None);
    }

    /// `n` copies of `unit`, one per line, each ending in a newline.
    fn lines_of(unit: &str, n: usize) -> String {
        unit.repeat(n)
    }

    #[test]
    fn repeated_findings_are_matched_as_multisets() {
        // (rule, line template per copy, wrap)
        let kinds = [
            (ASSERT_COMMENTED, "// assert!(a);\n", false),
            (ASSERT_TRIVIAL, "    assert!(true);\n", true),
            (TODO, "    todo!();\n", true),
        ];
        let wrap = |in_fn: bool, b: &str| {
            if in_fn {
                format!("fn t() {{\n{b}}}\n")
            } else {
                b.to_string()
            }
        };
        for (rule, unit, in_fn) in kinds {
            let first_line = if rule == ASSERT_COMMENTED { 1 } else { 2 };
            for (nb, nh) in [
                (0, 1),
                (0, 2),
                (1, 1),
                (1, 2),
                (2, 2),
                (2, 3),
                (3, 2),
                (2, 0),
                (1, 3),
            ] {
                let base = wrap(in_fn, &lines_of(unit, nb));
                let head = wrap(in_fn, &lines_of(unit, nh));
                let f = check_file("src/lib.rs", Some(&base), Some(&head));
                let new = nh.saturating_sub(nb);
                assert_eq!(f.len(), new, "{rule} base {nb} head {nh}: {f:?}");
                assert!(f.iter().all(|x| x.rule == rule), "{rule}: {f:?}");
                // The copies that match the base come first; the extras are reported.
                let want: Vec<usize> = (nb..nh).map(|k| first_line + k).collect();
                let got: Vec<usize> = f.iter().map(|x| x.line).collect();
                assert_eq!(got, want, "{rule} base {nb} head {nh}");
            }
            // No base at all: every copy is new.
            let head = wrap(in_fn, &lines_of(unit, 2));
            assert_eq!(
                check_file("src/lib.rs", None, Some(&head)).len(),
                2,
                "{rule}"
            );
        }
    }

    #[test]
    fn blob_reads_files_trees_and_the_size_limit() {
        let d = std::env::temp_dir().join(format!("xtask-cheats-blob-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).unwrap();
        git(&d, &["init", "-q"]);
        std::fs::write(d.join("src/a.rs"), "fn a() {}\n").unwrap();
        std::fs::write(d.join("exact.dat"), vec![b'a'; MAX_BLOB]).unwrap();
        std::fs::write(d.join("over.dat"), vec![b'a'; MAX_BLOB + 1]).unwrap();
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-qm", "base"]);
        let gd = d.join(".git");
        let gd = gd.to_str().unwrap();

        assert_eq!(
            blob(gd, "HEAD", "src/a.rs"),
            Ok(Blob::Text("fn a() {}\n".to_string()))
        );
        // A directory is not a file; neither is a path that is not there.
        assert_eq!(blob(gd, "HEAD", "src"), Ok(Blob::None));
        assert_eq!(blob(gd, "HEAD", "nothing"), Ok(Blob::None));
        // The limit is inclusive: 8 MiB is read, one byte more is not.
        match blob(gd, "HEAD", "exact.dat") {
            Ok(Blob::Text(t)) => assert_eq!(t.len(), MAX_BLOB),
            other => panic!("exact.dat: {:?}", other.map(|b| matches!(b, Blob::None))),
        }
        assert_eq!(
            blob(gd, "HEAD", "over.dat"),
            Ok(Blob::TooLarge(MAX_BLOB as u64 + 1))
        );

        // check_diff: a changed file of exactly 8 MiB is scanned, not refused.
        std::fs::write(d.join("src/a.rs"), "fn a() {}\nfn b() {}\n").unwrap();
        git(&d, &["commit", "-qam", "touch"]);
        let base = git(&d, &["rev-parse", "HEAD~1"]);
        let head = git(&d, &["rev-parse", "HEAD"]);
        assert!(check_diff(gd, &base, &head).unwrap().is_empty());
        std::fs::write(d.join("exact.dat"), vec![b'b'; MAX_BLOB]).unwrap();
        git(&d, &["commit", "-qam", "exact"]);
        let exact = git(&d, &["rev-parse", "HEAD"]);
        assert!(check_diff(gd, &head, &exact).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// R7 (review-2 J-15.a): an existing trivial assertion moved onto a real
    /// one in another test is new (identity, not head-minus-base counts);
    /// the same for stubs and commented-out assertions moved across fns.
    #[test]
    fn moved_findings_are_new_by_identity() {
        let base = "fn t1() { assert!(true); }\nfn t2() { assert_eq!(f(), 1); }\n";
        let head = "fn t1() {}\nfn t2() { assert!(true); }\n";
        let f = check_file("src/lib.rs", Some(base), Some(head));
        assert_eq!(rules(&f), vec![ASSERT_TRIVIAL]);
        assert_eq!(f[0].line, 2);
        // Unchanged in place: nothing.
        assert!(check_file("src/lib.rs", Some(base), Some(base)).is_empty());
        let base = "fn t1() {\n    // assert!(x);\n}\nfn t2() {\n    assert!(y);\n}\n";
        let head = "fn t1() {\n}\nfn t2() {\n    // assert!(x);\n}\n";
        assert_eq!(
            rules(&check_file("src/lib.rs", Some(base), Some(head))),
            vec![ASSERT_COMMENTED]
        );
    }

    #[test]
    fn lexical_scanners_stop_cleanly_at_the_end_of_input() {
        let calls = |s: &str| -> Vec<String> {
            macro_calls(&chars(s)).into_iter().map(|c| c.name).collect()
        };
        // A `!` is a macro bang only when it directly follows the name: a
        // name followed by a bracket pair is never a call, however nested.
        for none in ["foo ((x))", "foo [[x]]", "foo ({x})", "foo (x)"] {
            assert!(calls(none).is_empty(), "{none:?}");
        }
        assert_eq!(calls("foo ! ((x))"), vec!["foo".to_string()]);
        // An identifier or a bodiless header that runs to the end of the
        // input has no scope (and must not read past the end).
        let sb = |s: &str| scope_bodies(&chars(s));
        for none in ["foo", "fn", "fn f", "fn f()", "impl<T> Tr for W<T>"] {
            assert!(sb(none).is_empty(), "{none:?}");
        }
        // An attribute opener at the very end is not a test attribute.
        for none in ["#[", "#![", "# ["] {
            assert!(test_regions(&chars(none)).is_empty(), "{none:?}");
        }
    }
}
