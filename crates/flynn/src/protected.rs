//! Gate-protected paths (`locks/protected-paths.txt`). One pattern per line:
//! `dir/` = everything under that directory; a pattern with `*` is a glob
//! where `*` matches any characters *including* `/` (so `*/build.rs` matches
//! a build script at any depth); otherwise an exact path. `#` comments and
//! blank lines are ignored. Shared by `flynn` and the judge (`xtask`).

pub const PATH: &str = "locks/protected-paths.txt";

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
        glob_match(pat, path)
    } else if pat.ends_with('/') {
        path.starts_with(pat)
    } else {
        path == pat
    }
}

pub fn is_protected(path: &str, protected: &[String]) -> bool {
    protected.iter().any(|p| pattern_matches(p, path))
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
}
