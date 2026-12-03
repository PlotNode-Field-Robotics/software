//! D-056: test random seeds are tied to commit history.
//!
//! Re-pushing the same content must not re-roll a lucky pass, so the seed for
//! a judged run is a pure function of two git facts:
//!
//! - the **merge base** of the PR head with main (history), and
//! - the **tree id** of the PR head (content).
//!
//! It is deliberately NOT the head commit sha (a re-commit, amend or empty
//! commit changes that) and never a clock, run id or attempt number.
//! `seed = sha256("grid-test-seed-v1" 0x00 merge_base 0x00 tree)`, 64 hex.
//!
//! Tests that need randomness (proptest, quickcheck, fuzz or canary
//! generators) read the seed from [`ENV`] (`GRID_TEST_SEED`, 64 hex; the
//! first 16 hex digits as a big-endian u64 for generators that take one).
//! For local runs any seed may be injected (`--inject` / the env var itself).
//! The judge passes `--judge`: it derives the seed itself, refuses an
//! injected value, and checks the seed recorded with the evidence it
//! verifies. The evidence run records it in its own file
//! (`make-evidence --seed-out`, artifact `test-seed.txt`), not in the
//! bundle: main's verifier refuses unknown bundle fields, so a new field
//! could never pass main's judge (bootstrap). A later card can move it into
//! the bundle schema.

use flynn::git::Git;

/// The environment variable tests read their seed from.
pub const ENV: &str = "GRID_TEST_SEED";
const DOMAIN: &[u8] = b"grid-test-seed-v1";

/// The inputs and the result of one derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    pub merge_base: String,
    pub tree: String,
    pub seed: String,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A seed is exactly 64 lowercase hex digits.
pub fn valid_seed(s: &str) -> bool {
    is_hex(s, 64)
}

/// The derivation: a pure function of the merge base and the tree id.
pub fn derive(merge_base: &str, tree: &str) -> Result<String, String> {
    if !is_hex(merge_base, 40) || !is_hex(tree, 40) {
        return Err("merge base and tree must be full lowercase 40-hex ids".into());
    }
    let mut data = Vec::new();
    data.extend_from_slice(DOMAIN);
    data.push(0);
    data.extend_from_slice(merge_base.as_bytes());
    data.push(0);
    data.extend_from_slice(tree.as_bytes());
    Ok(flynn::util::sha256_hex(&data))
}

/// The first 16 hex digits as a big-endian u64.
pub fn as_u64(seed: &str) -> Result<u64, String> {
    if !valid_seed(seed) {
        return Err(format!(
            "not a 64-hex seed: {:?}",
            crate::util::truncate(seed, 80)
        ));
    }
    u64::from_str_radix(&seed[..16], 16).map_err(|e| e.to_string())
}

/// Derive from git: merge base of `base` and `head`, and `head`'s tree id.
pub fn from_git(git: &Git, base: &str, head: &str) -> Result<Derived, String> {
    let merge_base = git.merge_base(base, head)?;
    let tree = git.tree_id(head)?;
    let seed = derive(&merge_base, &tree)?;
    Ok(Derived {
        merge_base,
        tree,
        seed,
    })
}

/// Which seed a run uses. The judge always uses the derived value and
/// refuses any injection; a local run may inject its own (validated).
pub fn resolve(derived: &str, injected: Option<&str>, judge: bool) -> Result<String, String> {
    match (injected, judge) {
        (Some(_), true) => Err(format!(
            "the judge derives the seed from the PR's merge base and tree; an injected seed ({ENV} / --inject) is refused"
        )),
        (Some(s), false) if valid_seed(s) => Ok(s.to_string()),
        (Some(s), false) => Err(format!(
            "injected seed must be 64 lowercase hex digits, got {:?}",
            crate::util::truncate(s, 80)
        )),
        (None, _) => Ok(derived.to_string()),
    }
}

/// Rule id of a bundle whose seed is missing or not the judge's (D-056).
pub const TEST_SEED_RULE: &str = "test-seed";

/// Longest seed file read (64 hex, a newline, some slack).
const MAX_SEED_FILE: u64 = 256;

/// The evidence's seed file (untrusted artifact): a regular file, no link,
/// small, exactly one 64-hex line. A missing file is no record (`None`
/// is not returned: the caller only passes a file it expects).
pub fn read_seed_file(p: &std::path::Path) -> Result<String, String> {
    let bad = |why: &str| format!("{TEST_SEED_RULE}: seed file {}: {why}", p.display());
    let m = std::fs::symlink_metadata(p).map_err(|e| bad(&e.to_string()))?;
    if !m.file_type().is_file() || m.len() > MAX_SEED_FILE {
        return Err(bad("not a small regular file"));
    }
    let t = std::fs::read_to_string(p).map_err(|e| bad(&e.to_string()))?;
    let s = t.strip_suffix('\n').unwrap_or(&t);
    if !valid_seed(s) {
        return Err(bad("not one line of 64 lowercase hex digits"));
    }
    Ok(s.to_string())
}

/// The judge's check of every recorded seed: the seed file and the bundle
/// field, each when present, must be the derived seed; at least one must be
/// present.
pub fn check_recorded_all(
    file: Option<&str>,
    bundle: Option<&str>,
    expected: &str,
) -> Result<(), String> {
    if file.is_none() && bundle.is_none() {
        return check_recorded(None, expected);
    }
    for r in [file, bundle].into_iter().flatten() {
        check_recorded(Some(r), expected)?;
    }
    Ok(())
}

/// The judge's check of an evidence bundle's recorded seed.
pub fn check_recorded(recorded: Option<&str>, expected: &str) -> Result<(), String> {
    match recorded {
        None => Err(format!(
            "{TEST_SEED_RULE}: evidence bundle does not record its test seed"
        )),
        Some(r) if r == expected => Ok(()),
        Some(r) => Err(format!(
            "{TEST_SEED_RULE}: evidence bundle test seed {:?} != the judge's derived seed {expected} (a re-rolled seed, D-056)",
            crate::util::truncate(r, 80)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flynn_testkit::{git, tempdir};

    const MB: &str = "1111111111111111111111111111111111111111";
    const TREE: &str = "abcdefabcdefabcdefabcdefabcdefabcdefabcd";

    #[test]
    fn derivation_is_a_pure_function_of_merge_base_and_tree() {
        let a = derive(MB, TREE).unwrap();
        assert!(valid_seed(&a));
        assert_eq!(a, derive(MB, TREE).unwrap());
        // Golden value: a change to the framing or the domain tag is a break.
        assert_eq!(
            a,
            flynn::util::sha256_hex(format!("grid-test-seed-v1\0{MB}\0{TREE}").as_bytes())
        );
        let other_mb = "c0ffeec0ffeec0ffeec0ffeec0ffeec0ffeec0ff";
        assert_ne!(a, derive(other_mb, TREE).unwrap());
        assert_ne!(a, derive(MB, other_mb).unwrap());
        // The two inputs are not interchangeable.
        assert_ne!(derive(MB, other_mb).unwrap(), derive(other_mb, MB).unwrap());
        assert!(derive("abc", TREE).is_err());
        assert!(derive(MB, &TREE.to_uppercase()).is_err());
    }

    #[test]
    fn u64_view_and_validation() {
        let s = derive(MB, TREE).unwrap();
        assert_eq!(
            as_u64(&s).unwrap(),
            u64::from_str_radix(&s[..16], 16).unwrap()
        );
        assert!(as_u64("zz").is_err());
        assert!(!valid_seed(&"A".repeat(64)));
        assert!(!valid_seed(&"a".repeat(63)));
        assert!(valid_seed(&"a".repeat(64)));
    }

    #[test]
    fn judge_refuses_injection_and_local_runs_may_inject() {
        let d = derive(MB, TREE).unwrap();
        let inj = "a".repeat(64);
        assert_eq!(resolve(&d, None, true).unwrap(), d);
        assert_eq!(resolve(&d, None, false).unwrap(), d);
        assert_eq!(resolve(&d, Some(&inj), false).unwrap(), inj);
        assert!(
            resolve(&d, Some(&inj), true)
                .unwrap_err()
                .contains("refused")
        );
        // Even an injected value equal to the derived one is refused by the judge.
        assert!(resolve(&d, Some(&d), true).is_err());
        assert!(
            resolve(&d, Some("short"), false)
                .unwrap_err()
                .contains("64 lowercase hex")
        );
    }

    #[test]
    fn recorded_seed_must_match() {
        let d = derive(MB, TREE).unwrap();
        assert!(check_recorded(Some(&d), &d).is_ok());
        assert!(
            check_recorded(None, &d)
                .unwrap_err()
                .contains("does not record")
        );
        let e = check_recorded(Some(&"0".repeat(64)), &d).unwrap_err();
        assert!(e.contains("derived seed"), "{e}");
        // Both refusals carry the stable rule id RINZLER entries match.
        assert!(e.starts_with("test-seed: "), "{e}");
        assert!(
            check_recorded(None, &d)
                .unwrap_err()
                .starts_with("test-seed: ")
        );
    }

    fn commit(dir: &std::path::Path, msg: &str, extra: &[&str]) -> String {
        let mut a = vec!["commit", "-q", "-m", msg];
        a.extend_from_slice(extra);
        git(dir, &a);
        git(dir, &["rev-parse", "HEAD"])
    }

    /// The point of D-056: a re-commit of the same content keeps the seed,
    /// new content or new history changes it, and the head sha does not matter.
    #[test]
    fn recommit_same_content_keeps_the_seed() {
        let d = tempdir("seed");
        git(&d, &["init", "-q", "-b", "main"]);
        std::fs::write(d.join("a.txt"), "base\n").unwrap();
        git(&d, &["add", "-A"]);
        let main = commit(&d, "base", &[]);
        git(&d, &["checkout", "-q", "-b", "pr"]);
        std::fs::write(d.join("b.txt"), "pr\n").unwrap();
        git(&d, &["add", "-A"]);
        let h1 = commit(&d, "pr one", &[]);
        let g = Git::work_tree(d.to_str().unwrap());
        let s1 = from_git(&g, &main, &h1).unwrap();
        assert_eq!(s1.merge_base, main);
        assert_eq!(s1.tree, git(&d, &["rev-parse", "HEAD^{tree}"]));
        // Amend (new commit sha, same tree): same seed.
        let h2 = commit(&d, "pr one, reworded", &["--amend"]);
        assert_ne!(h1, h2);
        assert_eq!(from_git(&g, &main, &h2).unwrap().seed, s1.seed);
        // An empty extra commit (new sha, same tree): same seed.
        let h3 = commit(&d, "again", &["--allow-empty"]);
        assert_ne!(h2, h3);
        assert_eq!(from_git(&g, &main, &h3).unwrap().seed, s1.seed);
        // Squash into one commit with the same content: same seed.
        git(&d, &["reset", "-q", "--soft", &main]);
        let h4 = commit(&d, "squashed", &[]);
        assert_eq!(from_git(&g, &main, &h4).unwrap().seed, s1.seed);
        // Different content: a different seed.
        std::fs::write(d.join("b.txt"), "pr two\n").unwrap();
        git(&d, &["add", "-A"]);
        let h5 = commit(&d, "edit", &[]);
        assert_ne!(from_git(&g, &main, &h5).unwrap().seed, s1.seed);
        // Same content on a different history (main moved and was merged in
        // before a re-roll attempt): the merge base differs, so the seed does.
        git(&d, &["checkout", "-q", "main"]);
        std::fs::write(d.join("c.txt"), "main moved\n").unwrap();
        git(&d, &["add", "-A"]);
        let main2 = commit(&d, "main moves", &[]);
        git(&d, &["checkout", "-q", "-b", "pr2"]);
        std::fs::write(d.join("b.txt"), "pr\n").unwrap();
        git(&d, &["add", "-A"]);
        let h6 = commit(&d, "same pr file on newer main", &[]);
        let s6 = from_git(&g, &main2, &h6).unwrap();
        assert_eq!(s6.merge_base, main2);
        assert_ne!(s6.seed, s1.seed);
    }

    #[test]
    fn from_git_rejects_unknown_revisions() {
        let d = tempdir("seed-bad");
        git(&d, &["init", "-q"]);
        std::fs::write(d.join("a"), "x").unwrap();
        git(&d, &["add", "-A"]);
        let c = commit(&d, "c", &[]);
        let g = Git::work_tree(d.to_str().unwrap());
        assert!(from_git(&g, "nope", &c).is_err());
        assert!(from_git(&g, &c, "-x").is_err());
    }

    #[test]
    fn a_seed_file_of_up_to_256_bytes_is_read_then_checked() {
        let d = tempdir("seed-size");
        let f = d.join("seed");
        std::fs::write(&f, format!("{}\n", "a".repeat(64))).unwrap();
        assert_eq!(read_seed_file(&f).unwrap(), "a".repeat(64));
        for (len, why) in [
            (255, "64 lowercase hex"),
            (256, "64 lowercase hex"),
            (257, "small regular file"),
            (300, "small regular file"),
        ] {
            std::fs::write(&f, "a".repeat(len)).unwrap();
            let e = read_seed_file(&f).unwrap_err();
            assert!(e.contains(why), "{len}: {e}");
        }
    }
}
