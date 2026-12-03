//! Gate-protected paths (`locks/protected-paths.txt`). One pattern per line:
//! `dir/` = everything under that directory and the bare path `dir` itself
//! (a file or symlink in its place); a pattern with `*` is a glob
//! where `*` matches any characters *including* `/` (so `*/build.rs` matches
//! a build script at any depth); otherwise an exact path. `#` comments and
//! blank lines are ignored. Shared by `flynn` and the judge (`xtask`).

pub const PATH: &str = "locks/protected-paths.txt";

/// The FlynnOS product workspace (D-147): its own Cargo workspace under this
/// top-level directory. Gate rules that treat product code differently name
/// it through this constant only.
pub const PRODUCT_ROOT: &str = "flynnos";

/// Whether `path` is inside the product workspace: the exact first path
/// component, never a look-alike (`flynnos-x/`, `flynnosx/`) and never a
/// deeper directory of the same name (`crates/flynnos/`).
pub fn in_product(path: &str) -> bool {
    path.strip_prefix(PRODUCT_ROOT)
        .is_some_and(|rest| rest.starts_with('/'))
}

pub fn parse(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Glob match where `*` matches any run of characters (including `/`).
pub fn glob_match(pat: &str, path: &str) -> bool {
    let (p, s) = (pat.as_bytes(), path.as_bytes());
    let (mut pi, mut si) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while si < s.len() {
        if pi < p.len() && p[pi] != b'*' && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn pattern_matches(pat: &str, path: &str) -> bool {
    if pat.contains('*') {
        // `x/*` also covers the entry `x` itself (`*/.cargo/*` covers a
        // nested `crates/a/.cargo` file or symlink).
        glob_match(pat, path) || pat.strip_suffix("/*").is_some_and(|d| glob_match(d, path))
    } else if pat.ends_with('/') {
        // The directory, or anything at its bare path (a file or symlink
        // standing in for the directory, e.g. a `.cargo` symlink).
        path.starts_with(pat) || path == &pat[..pat.len() - 1]
    } else {
        path == pat
    }
}

/// How a path relates to the protected list.
///
/// Matching is case-insensitive: macOS and Windows file systems fold case,
/// so `LOCKS/x` or `cargo.toml` would land on a protected file there.
/// Unicode is not normalised at stage 0. Instead every non-ASCII path is
/// refused outright (it could NFC/case-fold onto a protected path, e.g. via
/// U+212A KELVIN SIGN), which is stricter than NFC + casefold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Not protected.
    Free,
    /// Matches a protected pattern exactly: needs a guard card.
    Protected,
    /// Matches only after case folding: refused (no card can approve it).
    CaseVariant,
    /// Contains non-ASCII bytes: refused (no card can approve it).
    NonAscii,
}

pub fn classify(path: &str, protected: &[String]) -> Class {
    if !path.is_ascii() {
        return Class::NonAscii;
    }
    if protected.iter().any(|p| pattern_matches(p, path)) {
        return Class::Protected;
    }
    let folded = path.to_ascii_lowercase();
    if protected
        .iter()
        .any(|p| pattern_matches(&p.to_ascii_lowercase(), &folded))
    {
        return Class::CaseVariant;
    }
    Class::Free
}

/// Exact protected paths, and anything refused (case variants, non-ASCII).
pub fn is_protected(path: &str, protected: &[String]) -> bool {
    classify(path, protected) != Class::Free
}

/// Paths no card can approve, with the reason.
pub fn refused(changed: &[&str], protected: &[String]) -> Vec<String> {
    changed
        .iter()
        .filter_map(|p| match classify(p, protected) {
            Class::CaseVariant => Some(format!(
                "{}: differs from a protected path only by letter case (refused)",
                crate::util::escape_max(p, 200)
            )),
            Class::NonAscii => Some(format!(
                "{}: non-ASCII path (refused at stage 0)",
                crate::util::escape_max(p, 200)
            )),
            _ => None,
        })
        .collect()
}

pub fn hits(changed: &[&str], protected: &[String]) -> Vec<String> {
    changed
        .iter()
        .copied()
        .filter(|path| is_protected(path, protected))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {

    #[test]
    fn in_product_is_the_exact_first_component() {
        assert!(in_product("flynnos/Cargo.toml"));
        assert!(in_product("flynnos/crates/a/build.rs"));
        for no in [
            "flynnos",
            "flynnos-evil/build.rs",
            "flynnosx/a",
            "crates/flynnos/build.rs",
            "crates/xtask/tests/fixtures/x/flynnos/a",
            "Flynnos/Cargo.toml",
            "",
        ] {
            assert!(!in_product(no), "{no}");
        }
    }
    use super::*;

    #[test]
    fn repo_list_protects_flynn_and_trust_roots() {
        let prot = parse(include_str!("../../../locks/protected-paths.txt"));
        for p in [
            "crates/flynn/src/lib.rs",
            "crates/flynn/testkit/src/lib.rs",
            "crates/sshsig/src/lib.rs",
            "locks/allowed_signers",
            "locks/miracle.toml",
            "locks/miracle.toml.sig",
            "locks/ruleset-baseline.json",
        ] {
            assert!(is_protected(p, &prot), "{p} should be protected");
        }
        assert!(!is_protected("crates/flynnx/src/lib.rs", &prot));
        // A directory entry also covers its bare path (file or symlink in its place).
        for p in [
            ".cargo",
            ".config",
            ".github",
            "crates/xtask",
            "crates/x/.cargo",
            "locks",
            "zoo",
            ".gitmodules",
            "deny.toml",
            "supply-chain/config.toml",
            "supply-chain",
        ] {
            assert!(is_protected(p, &prot), "{p} should be protected");
        }
        assert!(!is_protected(".cargox", &prot));
    }

    #[test]
    fn casefold_and_non_ascii_are_refused() {
        let prot = parse("locks/\nCargo.toml\n*/build.rs\n");
        assert_eq!(classify("locks/a", &prot), Class::Protected);
        assert_eq!(classify("LOCKS/a", &prot), Class::CaseVariant);
        assert_eq!(classify("cargo.TOML", &prot), Class::CaseVariant);
        assert_eq!(classify("x/Build.rs", &prot), Class::CaseVariant);
        assert_eq!(classify("loc\u{212a}s/a", &prot), Class::NonAscii);
        assert_eq!(classify("docs/caf\u{e9}.md", &prot), Class::NonAscii);
        assert_eq!(classify("src/lib.rs", &prot), Class::Free);
        assert!(is_protected("LOCKS/a", &prot));
        assert_eq!(refused(&["locks/a", "Locks/b", "src/x"], &prot).len(), 1);
    }

    #[test]
    fn pattern_forms() {
        assert!(pattern_matches("a/", "a/b/c"));
        assert!(!pattern_matches("a/", "ab/c"));
        assert!(pattern_matches("*/build.rs", "x/y/build.rs"));
        assert!(!pattern_matches("*/build.rs", "build.rs"));
        assert!(pattern_matches("Cargo.lock", "Cargo.lock"));
        assert!(!pattern_matches("Cargo.lock", "x/Cargo.lock"));
    }

    #[test]
    fn glob_backtracking_and_edges() {
        let cases: &[(&str, &str, bool)] = &[
            ("*ab", "aab", true),
            ("*ab", "aaab", true),
            ("*ab", "aabb", false),
            ("a*b*c", "axxbyyc", true),
            ("a*b*c", "abc", true),
            ("a*b*c", "axxbyy", false),
            ("a*b", "ab", true),
            ("a*b", "a", false),
            ("a*b", "abx", false),
            ("ab", "ab", true),
            ("ab", "abc", false),
            ("abc", "ab", false),
            ("*", "", true),
            ("*", "x/y", true),
            ("**", "x", true),
            ("", "", true),
            ("", "a", false),
            ("a", "", false),
            ("*a", "", false),
            ("a*", "a", true),
            ("a**", "a", true),
            ("*/build.rs", "a/b/build.rs", true),
            ("*/build.rs", "a/b/build.rsx", false),
            ("*/build.rs", "/build.rs", true),
            ("x*y*z", "xyyz", true),
            ("x*y*z", "xzzy", false),
        ];
        for (pat, path, want) in cases {
            assert_eq!(
                glob_match(pat, path),
                *want,
                "glob_match({pat:?}, {path:?})"
            );
        }
    }

    #[test]
    fn parse_skips_comments_blanks_and_trims() {
        let v = parse("# c\n\n  locks/  \n  # indented comment\n\t\nCargo.toml\n");
        assert_eq!(v, vec!["locks/".to_string(), "Cargo.toml".to_string()]);
        // a comment marker only counts at the start of the trimmed line
        assert_eq!(parse("a/#b\n"), vec!["a/#b".to_string()]);
        assert!(parse("").is_empty());
        assert!(parse("   \n#only\n").is_empty());
    }

    #[test]
    fn hits_returns_exactly_the_protected_changed_paths() {
        let prot = parse("locks/\nCargo.toml\n");
        let changed = [
            "src/a.rs",
            "locks/x",
            "Cargo.toml",
            "docs/b.md",
            "CARGO.toml",
        ];
        assert_eq!(
            hits(&changed, &prot),
            vec![
                "locks/x".to_string(),
                "Cargo.toml".to_string(),
                "CARGO.toml".to_string()
            ]
        );
        assert!(hits(&["src/a.rs"], &prot).is_empty());
        assert!(hits(&[], &prot).is_empty());
    }

    #[test]
    fn refused_messages_name_the_reason() {
        let prot = parse("locks/\n");
        let r = refused(&["LOCKS/a", "locks/ok"], &prot);
        assert_eq!(r.len(), 1);
        assert!(r[0].starts_with("LOCKS/a: differs from a protected path only by letter case"));
        let r = refused(&["docs/caf\u{e9}.md"], &prot);
        assert_eq!(r.len(), 1);
        assert!(r[0].contains("non-ASCII path"));
        assert!(r[0].starts_with("docs/caf"));
        // plain protected and free paths are not "refused"
        assert!(refused(&["locks/a", "src/b"], &prot).is_empty());
    }
}
