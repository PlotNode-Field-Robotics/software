//! Gate-protected paths (`locks/protected-paths.txt`). One pattern per line:
//! `dir/` = everything under that directory and the bare path `dir` itself
//! (a file or symlink in its place); a pattern with `*` is a glob
//! where `*` matches any characters *including* `/` (so `crates/*/build.rs`
//! matches a build script at any depth under `crates/`); otherwise an exact
//! path. `#` comments and blank lines are ignored. Shared by `flynn` and the
//! judge (`xtask`).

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

/// Rule id (D-147): a path whose first component differs from
/// [`PRODUCT_ROOT`] only by letter case. No card can approve it.
pub const PRODUCT_ROOT_CASE: &str = "product-root-case";

/// Whether the first component of `path` is [`PRODUCT_ROOT`] in another
/// letter case (`Flynnos/x`, `FLYNNOS`). On a case-folding file system
/// (macOS, Windows) such a path lands in the product workspace, where code
/// needs no card. The exact spelling is not a variant, and neither is a
/// look-alike (`Flynnos-x/`) or a deeper directory (`crates/Flynnos/`).
pub fn product_root_case_variant(path: &str) -> bool {
    let first = path.split_once('/').map_or(path, |(first, _)| first);
    first != PRODUCT_ROOT && first.eq_ignore_ascii_case(PRODUCT_ROOT)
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
            mark = si;
            pi += 1;
            // Where matching resumes after this star.
            star = Some(pi);
        } else if let Some(st) = star {
            pi = st;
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
    /// The first component is the product root in another letter case
    /// (D-147, rule [`PRODUCT_ROOT_CASE`]): refused, whatever the list says
    /// about the rest of the path (no card can approve it).
    ProductRootCase,
}

pub fn classify(path: &str, protected: &[String]) -> Class {
    if !path.is_ascii() {
        return Class::NonAscii;
    }
    // Before the list: `Flynnos/.cargo/config.toml` is refused, not carded.
    if product_root_case_variant(path) {
        return Class::ProductRootCase;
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

/// Exact protected paths, and anything refused (case variants, non-ASCII,
/// case variants of the product root).
pub fn is_protected(path: &str, protected: &[String]) -> bool {
    classify(path, protected) != Class::Free
}

/// Paths no card can approve: the class and the reason. A
/// [`Class::ProductRootCase`] reason starts with its rule id
/// ([`PRODUCT_ROOT_CASE`]); the older two have none of their own.
pub fn refusals(changed: &[&str], protected: &[String]) -> Vec<(Class, String)> {
    changed
        .iter()
        .filter_map(|p| {
            let class = classify(p, protected);
            let shown = crate::util::escape_max(p, 200);
            let reason = match class {
                Class::CaseVariant => {
                    format!("{shown}: differs from a protected path only by letter case (refused)")
                }
                Class::NonAscii => format!("{shown}: non-ASCII path (refused at stage 0)"),
                Class::ProductRootCase => format!(
                    "{PRODUCT_ROOT_CASE}: {shown}: its first component differs from the product root `{PRODUCT_ROOT}` only by letter case (refused)"
                ),
                Class::Free | Class::Protected => return None,
            };
            Some((class, reason))
        })
        .collect()
}

/// Paths no card can approve, with the reason.
pub fn refused(changed: &[&str], protected: &[String]) -> Vec<String> {
    refusals(changed, protected)
        .into_iter()
        .map(|(_, reason)| reason)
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
        crate::bounded::run(|| {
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
        });
    }

    /// D-147, S2: only another letter case of the exact first component.
    #[test]
    fn product_root_case_variant_is_the_first_component_in_another_case() {
        for yes in [
            "Flynnos/Cargo.toml",
            "FLYNNOS/crates/a/src/lib.rs",
            "flynnoS/x",
            "FlynnOS",
            "fLYNNOS/",
        ] {
            assert!(product_root_case_variant(yes), "{yes}");
        }
        for no in [
            "flynnos/Cargo.toml",
            "flynnos",
            "Flynnos-evil/build.rs",
            "Flynnosx/a",
            "Flynno/s",
            "crates/Flynnos/build.rs",
            "crates/xtask/tests/fixtures/x/Flynnos/a",
            "/Flynnos/a",
            "docs/a.md",
            "",
        ] {
            assert!(!product_root_case_variant(no), "{no}");
        }
        // The constant is what is compared, in both directions.
        assert!(product_root_case_variant(
            &PRODUCT_ROOT.to_ascii_uppercase()
        ));
        assert!(!product_root_case_variant(PRODUCT_ROOT));
    }

    /// D-147: the refusal comes before the list (no card can approve a path
    /// that lands in the product root), and never reaches a look-alike.
    #[test]
    fn product_root_case_is_refused_before_the_list() {
        crate::bounded::run(|| {
            let prot = parse("locks/\n*/.cargo/*\nCargo.toml\n");
            for p in [
                "Flynnos/Cargo.toml",
                "FLYNNOS/crates/a/src/lib.rs",
                "Flynnos/.cargo/config.toml",
                "Flynnos",
            ] {
                assert_eq!(classify(p, &prot), Class::ProductRootCase, "{p}");
                assert!(is_protected(p, &prot), "{p}");
            }
            // The exact root and everything that only looks like it keep their
            // class from the list.
            assert_eq!(classify("flynnos/Cargo.toml", &prot), Class::Free);
            assert_eq!(classify("flynnos", &prot), Class::Free);
            assert_eq!(
                classify("flynnos/.cargo/config.toml", &prot),
                Class::Protected
            );
            assert_eq!(classify("Flynnos-evil/Cargo.toml", &prot), Class::Free);
            assert_eq!(classify("Flynnosx/a", &prot), Class::Free);
            assert_eq!(classify("crates/Flynnos/a.rs", &prot), Class::Free);
            assert_eq!(
                classify("crates/Flynnos/.cargo/config.toml", &prot),
                Class::Protected
            );
            assert_eq!(
                classify("crates/Flynnos/.Cargo/config.toml", &prot),
                Class::CaseVariant
            );
            // Non-ASCII is decided first, as before.
            assert_eq!(classify("Flynnos/caf\u{e9}.md", &prot), Class::NonAscii);

            let changed = [
                "Flynnos/Cargo.toml",
                "flynnos/Cargo.toml",
                "LOCKS/a",
                "docs/caf\u{e9}.md",
                "locks/b",
                "src/c.rs",
            ];
            assert_eq!(
                refusals(&changed, &prot),
                vec![
                    (
                        Class::ProductRootCase,
                        "product-root-case: Flynnos/Cargo.toml: its first component differs from the product root `flynnos` only by letter case (refused)"
                            .to_string()
                    ),
                    (
                        Class::CaseVariant,
                        "LOCKS/a: differs from a protected path only by letter case (refused)"
                            .to_string()
                    ),
                    (
                        Class::NonAscii,
                        "docs/caf\u{e9}.md: non-ASCII path (refused at stage 0)".to_string()
                    ),
                ]
            );
            assert_eq!(
                refused(&changed, &prot),
                refusals(&changed, &prot)
                    .into_iter()
                    .map(|(_, r)| r)
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                hits(&changed, &prot),
                [
                    "Flynnos/Cargo.toml",
                    "LOCKS/a",
                    "docs/caf\u{e9}.md",
                    "locks/b"
                ]
            );
            assert!(refusals(&["flynnos/Cargo.toml", "locks/b", "src/c.rs"], &prot).is_empty());
            assert_eq!(PRODUCT_ROOT_CASE, "product-root-case");
        });
    }

    /// D-147, section 4: the repository's list, pinned against
    /// [`PRODUCT_ROOT`]. Product code and its Cargo files are free; what
    /// steers the product build from outside Cargo's own files is carded;
    /// the conventional build script name is carded in the gate's package
    /// roots only.
    #[test]
    fn repo_list_and_the_product_root() {
        crate::bounded::run(|| {
            let prot = parse(include_str!("../../../locks/protected-paths.txt"));
            let root = PRODUCT_ROOT;
            // No line names the product root: its cover comes from the globs.
            for line in &prot {
                assert!(
                    !line.to_ascii_lowercase().contains(root),
                    "{line} names the product root"
                );
            }
            assert!(!prot.iter().any(|l| l == "*/build.rs"));
            for free in [
                "Cargo.toml",
                "Cargo.lock",
                "supply-chain/exemptions.toml",
                "crates/a/Cargo.toml",
                "crates/a/src/lib.rs",
                "crates/a/build.rs",
                "crates/a/tests/t.rs",
                "build.rs",
                "rustfmt.toml",
                "locks/x",
                ".github/workflows/a.yml",
            ] {
                let p = format!("{root}/{free}");
                assert_eq!(classify(&p, &prot), Class::Free, "{p}");
            }
            for carded in [
                ".cargo/config.toml",
                ".cargo",
                "crates/a/.cargo/config.toml",
                ".gitattributes",
                "crates/a/.gitattributes",
                ".config/nextest.toml",
                ".config",
                "crates/a/.config/nextest.toml",
                "rust-toolchain.toml",
                "rust-toolchain",
                "crates/a/rust-toolchain.toml",
                "crates/a/rust-toolchain",
            ] {
                let p = format!("{root}/{carded}");
                assert_eq!(classify(&p, &prot), Class::Protected, "{p}");
            }
            // The exemption for `build.rs` is the product root only.
            for p in [
                "build.rs".to_string(),
                "crates/exp-zoo/build.rs".to_string(),
                "crates/exp-zoo/sub/build.rs".to_string(),
                format!("crates/{root}/build.rs"),
                format!("crates/xtask/tests/fixtures/x/{root}/build.rs"),
                "experiments/e9/build.rs".to_string(),
                "rust-toolchain.toml".to_string(),
                "rust-toolchain".to_string(),
                "docs/rust-toolchain.toml".to_string(),
            ] {
                assert_eq!(classify(&p, &prot), Class::Protected, "{p}");
            }
            // Review N1: a nested `.config` (nextest reads it from the
            // workspace root it is given) is carded at any depth, and only a
            // directory of exactly that name.
            for p in ["crates/exp-zoo/.config/nextest.toml", "docs/.config"] {
                assert_eq!(classify(p, &prot), Class::Protected, "{p}");
            }
            for p in [
                format!("{root}/.configx/nextest.toml"),
                format!("{root}/x.config/nextest.toml"),
                format!("{root}/config/nextest.toml"),
            ] {
                assert_eq!(classify(&p, &prot), Class::Free, "{p}");
            }
            assert_eq!(
                classify(&format!("{root}/.Config/nextest.toml"), &prot),
                Class::CaseVariant
            );
            assert_eq!(
                classify("Crates/exp-zoo/Build.rs", &prot),
                Class::CaseVariant
            );
            assert_eq!(
                classify(&format!("{root}/crates/a/Rust-Toolchain.toml"), &prot),
                Class::CaseVariant
            );
            // Look-alikes of the root are not the root: their build.rs is no
            // longer on the list (`buildscript::hits` cards a real one), and
            // their case variants are not the product-root refusal.
            for p in [
                format!("{root}-evil/build.rs"),
                format!("{root}x/build.rs"),
                "docs/build.rs".to_string(),
            ] {
                assert_eq!(classify(&p, &prot), Class::Free, "{p}");
            }
            assert_eq!(
                classify(&format!("{root}x/rust-toolchain.toml"), &prot),
                Class::Protected
            );
            assert_eq!(
                classify(&format!("{}/Cargo.toml", root.to_ascii_uppercase()), &prot),
                Class::ProductRootCase
            );
        });
    }

    #[test]
    fn casefold_and_non_ascii_are_refused() {
        crate::bounded::run(|| {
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
        });
    }

    #[test]
    fn pattern_forms() {
        crate::bounded::run(|| {
            assert!(pattern_matches("a/", "a/b/c"));
            assert!(!pattern_matches("a/", "ab/c"));
            assert!(pattern_matches("*/build.rs", "x/y/build.rs"));
            assert!(!pattern_matches("*/build.rs", "build.rs"));
            assert!(pattern_matches("Cargo.lock", "Cargo.lock"));
            assert!(!pattern_matches("Cargo.lock", "x/Cargo.lock"));
        });
    }

    #[test]
    fn glob_backtracking_and_edges() {
        crate::bounded::run(|| {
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
        });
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
        crate::bounded::run(|| {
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
        });
    }

    #[test]
    fn refused_messages_name_the_reason() {
        crate::bounded::run(|| {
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
        });
    }
}
