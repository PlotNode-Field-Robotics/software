//! The product mutation night (D-147 design, section 7; D-150: watch-only).
//!
//! `.github/workflows/mutants-product.yml` mutates the product workspace
//! (`flynn::protected::PRODUCT_ROOT`) on main, apart from the gate's night
//! (`mutants-nightly.yml`), with its own shards and its own marker
//! ([`MARKER`]). Nothing reads that marker: no judge, guard or merge job,
//! so a red product night blocks no PR (D-150).
//!
//! - `xtask mutants-product-plan`: `full` when main's tree holds the product
//!   workspace, `none` when it does not (the night then does nothing).
//! - `xtask mutants-run --product --full k/N` (`mutrun::product_run`): the
//!   sealed mutants path over the product manifest, from the repository
//!   root (design S4).
//! - `xtask mutants-product-verdict` ([`judge`], [`report`]): cargo-mutants
//!   names product files relative to the product workspace, so every
//!   mutant's path is prefixed with the product root before it is keyed
//!   (design S3). Missed and timed-out mutants not in [`MISSED_LOCK`] and
//!   unviable ones not in [`UNVIABLE_LOCK`] are reported in the job summary,
//!   as lock lines. Accepting one means adding its line to the lock (a
//!   protected change: a card); fixing it with a test needs none.

use crate::mutants::{self, Counts, MissedKey, MissedLock};
use crate::rustsrc::{Tree, Unit};
use crate::util::truncate;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// The cargo-mutants run name of the product night (evidence files
/// `mutants-product*.json`).
pub const RUN: &str = "product";
/// Product mutants already missed on main (the gate lock's format).
pub const MISSED_LOCK: &str = "locks/product/mutants-missed.lock";
/// Product mutants cargo-mutants cannot build on main.
pub const UNVIABLE_LOCK: &str = "locks/product/mutants-unviable.lock";
/// The product night's marker artifact. D-150: no reader.
pub const MARKER: &str = "mutants-product-marker";

/// The plan for main's tree, and why: `full` (mutate the whole product
/// workspace) when the product root holds both its manifest and its lock
/// file (the shards fetch `--locked`), `none` otherwise.
pub fn plan(tree: &Tree) -> (&'static str, String) {
    let root = flynn::protected::PRODUCT_ROOT;
    let has = |f: &str| tree.oids.contains_key(&format!("{root}/{f}"));
    match (has("Cargo.toml"), has("Cargo.lock")) {
        (true, true) => (
            "full",
            format!("{root}/Cargo.toml and {root}/Cargo.lock are in the tree"),
        ),
        (false, _) if !tree.oids.keys().any(|p| flynn::protected::in_product(p)) => {
            ("none", format!("no {root}/ in the tree"))
        }
        (false, _) => ("none", format!("{root}/ has no Cargo.toml")),
        (true, false) => ("none", format!("{root}/ has no Cargo.lock")),
    }
}

/// [`plan`]'s mode alone.
pub fn plan_mode(tree: &Tree) -> &'static str {
    plan(tree).0
}

/// The gate lock files' own header lines, replaced by the product's.
const PRODUCT_MISSED_HEADER: &str = include_str!("../../../locks/product/mutants-missed.lock");
const PRODUCT_UNVIABLE_HEADER: &str = include_str!("../../../locks/product/mutants-unviable.lock");

/// A product lock's text: the product header (the `#` lines of the lock
/// file as committed) and the key lines of `gate_formatted` (a lock text
/// from `mutants::format_*_lock`).
fn product_lock(header: &str, gate_formatted: &str) -> String {
    let mut s: String = header
        .lines()
        .filter(|l| l.starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    for l in gate_formatted.lines().filter(|l| !l.starts_with('#')) {
        s.push_str(l);
        s.push('\n');
    }
    s
}

/// `xtask mutants-lock --product`: both product locks from a product run's
/// shard evidence (`DIR/shard-<k>/mutants-product*`) over the tree at `rev`,
/// keys prefixed (S3). Every shard must be complete with a passing
/// baseline. Every unviable mutant is listed, as the gate's lock does.
pub fn locks(
    git_dir: &str,
    rev: &str,
    dir: &Path,
    shards: usize,
) -> Result<crate::bans::BaselineLocks, String> {
    if shards == 0 {
        return Err("--shards must be at least 1".into());
    }
    let tree = Tree::from_git(git_dir, rev)?;
    let (mut keys, mut unviable, mut errs, mut tested) = (vec![], vec![], vec![], 0);
    for (k, ev) in mutants::read_shards(dir, RUN, shards)?.iter().enumerate() {
        let v = mutants::judge_run(&format!("{RUN} shard {k}/{shards}"), ev.as_ref());
        errs.extend(v.errors);
        tested += v.tested.len() + v.unviable.len();
        keys.extend(
            v.missed
                .iter()
                .map(|(m, _)| mutants::missed_key(&prefixed(m), &tree)),
        );
        unviable.extend(
            v.unviable
                .iter()
                .map(|m| mutants::missed_key(&prefixed(m), &tree)),
        );
    }
    if !errs.is_empty() {
        return Err(errs.join("; "));
    }
    Ok(crate::bans::BaselineLocks {
        missed: product_lock(PRODUCT_MISSED_HEADER, &mutants::format_missed_lock(&keys)),
        unviable: product_lock(
            PRODUCT_UNVIABLE_HEADER,
            &mutants::format_unviable_lock(&unviable),
        ),
        n_missed: keys.len(),
        n_unviable: unviable.len(),
        tested,
    })
}

/// Design S3: a product mutant as cargo-mutants reports it (paths relative
/// to the product workspace), with its `file` and `name` prefixed by the
/// product root, so it is keyed by its path in the repository.
pub fn prefixed(m: &Value) -> Value {
    let mut m = m.clone();
    if let Some(o) = m.as_object_mut() {
        for k in ["file", "name"] {
            if let Some(Value::String(s)) = o.get(k) {
                let p = format!("{}/{s}", flynn::protected::PRODUCT_ROOT);
                o.insert(k.to_string(), Value::String(p));
            }
        }
    }
    m
}

/// A lock key matches only with a known token position (as in the gate's
/// verdict: `?` never matches).
fn locked(lock: &MissedLock, k: &MissedKey) -> bool {
    k.pos != "?" && lock.contains(k)
}

/// The product night's findings.
#[derive(Debug, Default)]
pub struct Verdict {
    /// Missing, unfinished or failing evidence (the baseline included).
    pub errors: Vec<String>,
    /// Missed or timed-out mutants not in [`MISSED_LOCK`] (key, outcome).
    pub missed: Vec<(MissedKey, String)>,
    /// Unviable mutants not in [`UNVIABLE_LOCK`].
    pub unviable: Vec<MissedKey>,
    /// Missed mutants the lock already lists.
    pub known: usize,
    pub counts: Counts,
    /// Whether the tree holds a product workspace.
    pub product: bool,
}

impl Verdict {
    /// Everything that makes the night red.
    pub fn findings(&self) -> usize {
        self.errors.len() + self.missed.len() + self.unviable.len()
    }
}

fn lock(head: &Tree, path: &str, errors: &mut Vec<String>) -> MissedLock {
    match head.get(path).map(|t| mutants::parse_key_lock(path, t)) {
        Some(Ok(l)) => l,
        Some(Err(e)) => {
            errors.push(format!("mutants-product: {e}"));
            MissedLock::new()
        }
        None => MissedLock::new(),
    }
}

/// Judge the product run's evidence (`DIR/shard-<k>/` for k in 0..shards)
/// over the tree `head` (main's commit, read from git); `units` are the
/// head tree's units (`rustsrc::scan`), product units included.
pub fn judge(dir: &Path, shards: usize, head: &Tree, units: &[Unit]) -> Result<Verdict, String> {
    if shards == 0 {
        return Err("--shards must be at least 1".into());
    }
    let mut v = Verdict {
        product: plan_mode(head) == "full",
        ..Verdict::default()
    };
    let evs = mutants::read_shards(dir, RUN, shards)?;
    if !v.product {
        if evs.iter().any(Option::is_some) {
            v.errors.push(
                "mutants-product: evidence for a tree without a product workspace".to_string(),
            );
        }
        return Ok(v);
    }
    let missed_lock = lock(head, MISSED_LOCK, &mut v.errors);
    let unviable_lock = lock(head, UNVIABLE_LOCK, &mut v.errors);
    // As the gate's verdict: a mutant listed by two shards is judged once,
    // one set per kind.
    let (mut seen, mut seen_unviable) = (BTreeSet::new(), BTreeSet::new());
    let (mut caught, mut unviable) = (vec![], vec![]);
    for (k, ev) in evs.iter().enumerate() {
        let r = mutants::judge_run(&format!("{RUN} shard {k}/{shards}"), ev.as_ref());
        v.errors.extend(r.errors);
        v.counts.tested += r.tested.len();
        v.counts.caught += r.caught.len();
        caught.extend(r.caught.iter().map(prefixed));
        let named = |m: &Value| m.get("name").and_then(Value::as_str).map(str::to_string);
        for (m, summary) in r.missed {
            let m = prefixed(&m);
            if named(&m).is_some_and(|n| !seen.insert(n)) {
                continue;
            }
            let key = mutants::missed_key(&m, head);
            if locked(&missed_lock, &key) {
                v.known += 1;
            } else {
                v.missed.push((key, summary));
            }
        }
        for m in r.unviable {
            let m = prefixed(&m);
            if named(&m).is_some_and(|n| !seen_unviable.insert(n)) {
                continue;
            }
            if !locked(&unviable_lock, &mutants::missed_key(&m, head)) {
                unviable.push(m);
            }
        }
    }
    // The gate's rule (review-2 P4, `mutants::unpinned_unviable`): an
    // unviable mutant the lock lacks counts only if no mutant of its unit
    // was caught.
    for m in mutants::unpinned_unviable(units, &caught, &unviable) {
        v.unviable.push(mutants::missed_key(m, head));
    }
    Ok(v)
}

/// Text for the job summary and its fenced blocks: one line, no control
/// characters and no backticks (each becomes `?`).
fn clean(t: &str) -> String {
    truncate(t, 300).replace('`', "?")
}

/// One lock line, made safe for the summary (a tab stays a separator).
pub fn lock_line(k: &MissedKey) -> String {
    [&k.file, &k.function, &k.mutation, &k.hash, &k.pos]
        .map(|s| clean(s))
        .join("\t")
}

/// The verdict as the job summary shows it (Markdown). Every line it holds
/// starts with text of its own, so none can be a workflow command.
pub fn report(v: &Verdict, rev: &str) -> String {
    let mut s = format!(
        "mutants-product: watch-only (D-150): this verdict blocks no PR; no judge, guard or merge job reads {MARKER}.\nmutants-product: commit {}\n",
        truncate(rev, 40)
    );
    if !v.product {
        s.push_str("mutants-product: no product workspace in this tree; nothing to mutate.\n");
    } else {
        s.push_str(&format!(
            "mutants-product: {} mutant(s) tested, {} caught; {} missed already in {MISSED_LOCK}; {} new missed, {} new unviable, {} evidence error(s)\n",
            v.counts.tested,
            v.counts.caught,
            v.known,
            v.missed.len(),
            v.unviable.len(),
            v.errors.len(),
        ));
    }
    for e in v.errors.iter().take(30) {
        s.push_str(&format!("- error: {}\n", clean(e)));
    }
    let block = |s: &mut String, title: String, lines: Vec<String>| {
        if lines.is_empty() {
            return;
        }
        s.push_str(&format!("\n{title}\n\n```text\n"));
        for l in lines.iter().take(200) {
            s.push_str(l);
            s.push('\n');
        }
        s.push_str("```\n");
    };
    block(
        &mut s,
        format!(
            "Missed (no test fails), not in {MISSED_LOCK}. Fix with a test (no card), or accept by adding the line (a card):"
        ),
        v.missed
            .iter()
            .map(|(k, outcome)| format!("{}\t# {}", lock_line(k), clean(outcome)))
            .collect(),
    );
    block(
        &mut s,
        format!("Unviable (cargo-mutants cannot build them), not in {UNVIABLE_LOCK}:"),
        v.unviable.iter().map(lock_line).collect(),
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rustsrc::tests::tree;
    use serde_json::json;

    const LIB: &str = "/// Twice `n`.\npub fn doubled(n: u32) -> u32 {\n    n * 2\n}\n";
    const FILE: &str = "flynnos/crates/weak/src/lib.rs";

    /// One mutant as cargo-mutants reports it for the product workspace.
    fn mutant(desc: &str, col: u64) -> Value {
        json!({
            "name": format!("crates/weak/src/lib.rs:3:{col}: {desc}"),
            "package": "product-weak",
            "file": "crates/weak/src/lib.rs",
            "function": {"function_name": "doubled", "return_type": "-> u32",
                "span": {"start": {"line": 1, "column": 1}, "end": {"line": 4, "column": 2}}},
            "span": {"start": {"line": 3, "column": col}, "end": {"line": 3, "column": col + 1}},
        })
    }

    fn outcome(m: &Value, summary: &str) -> Value {
        json!({"scenario": {"Mutant": m}, "summary": summary})
    }

    /// Write shard `k`'s evidence: the listed mutants and their outcomes.
    fn shard(dir: &Path, k: usize, outs: &[(Value, &str)], baseline: &str) {
        let d = dir.join(format!("shard-{k}"));
        std::fs::create_dir_all(&d).unwrap();
        let mut o = vec![json!({"scenario": "Baseline", "summary": baseline})];
        o.extend(outs.iter().map(|(m, s)| outcome(m, s)));
        let list: Vec<&Value> = outs.iter().map(|(m, _)| m).collect();
        std::fs::write(d.join("mutants-product.exit"), "2\n").unwrap();
        std::fs::write(
            d.join("mutants-product-list.json"),
            serde_json::to_string(&list).unwrap(),
        )
        .unwrap();
        std::fs::write(
            d.join("mutants-product.json"),
            json!({"outcomes": o, "end_time": "t"}).to_string(),
        )
        .unwrap();
    }

    fn head(extra: &[(&str, &str)]) -> Tree {
        let mut f = vec![
            (FILE, LIB),
            ("flynnos/Cargo.toml", ""),
            ("flynnos/Cargo.lock", ""),
            ("crates/x/src/lib.rs", ""),
        ];
        f.extend_from_slice(extra);
        tree(&f)
    }

    /// Full only with the product manifest and lock file (name kept from
    /// before the review: locks/tests.lock never loses a line).
    #[test]
    fn the_plan_is_full_only_with_a_product_path() {
        assert_eq!(plan_mode(&head(&[])), "full");
        assert_eq!(
            plan(&head(&[])).1,
            "flynnos/Cargo.toml and flynnos/Cargo.lock are in the tree"
        );
        let only = |files: &[&str]| {
            let f: Vec<(&str, &str)> = files.iter().map(|f| (*f, "")).collect();
            plan(&tree(&f))
        };
        assert_eq!(
            only(&["flynnos/README.md"]),
            ("none", "flynnos/ has no Cargo.toml".to_string())
        );
        assert_eq!(
            only(&["flynnos/Cargo.lock"]),
            ("none", "flynnos/ has no Cargo.toml".to_string())
        );
        assert_eq!(
            only(&["flynnos/Cargo.toml"]),
            ("none", "flynnos/ has no Cargo.lock".to_string())
        );
        assert_eq!(
            only(&["crates/x/Cargo.toml", "crates/x/Cargo.lock"]),
            ("none", "no flynnos/ in the tree".to_string())
        );
        assert_eq!(plan_mode(&tree(&[("crates/x/src/lib.rs", "")])), "none");
        // Look-alikes are not the product root.
        assert_eq!(
            plan_mode(&tree(&[(
                "crates/xtask/tests/fixtures/p/flynnos/Cargo.toml.in",
                ""
            )])),
            "none"
        );
    }

    #[test]
    fn product_paths_are_prefixed_with_the_root_before_keying() {
        let m = prefixed(&mutant("replace * with + in doubled", 7));
        assert_eq!(m["file"], FILE);
        assert_eq!(
            m["name"],
            "flynnos/crates/weak/src/lib.rs:3:7: replace * with + in doubled"
        );
        assert_eq!(m["package"], "product-weak");
        let k = mutants::missed_key(&m, &head(&[]));
        assert_eq!(k.file, FILE);
        assert_eq!(k.function, "doubled");
        assert_eq!(k.mutation, "replace * with + in doubled");
        assert_ne!(
            k.pos, "?",
            "the function's text is found under the prefixed path"
        );
        // Unprefixed, the file is not in the tree: the key holds the hash
        // of no text, so it never matches the product lock's line.
        let raw = mutants::missed_key(&mutant("replace * with + in doubled", 7), &head(&[]));
        assert_eq!(raw.hash, crate::rustsrc::hash_str(""));
        assert_ne!(k.hash, raw.hash);
        // Not an object, or no strings: unchanged.
        assert_eq!(prefixed(&json!(3)), json!(3));
        assert_eq!(prefixed(&json!({"file": 1})), json!({"file": 1}));
    }

    #[test]
    fn a_weak_test_leaves_a_missed_mutant_keyed_under_the_product_root() {
        let t = flynn_testkit::tempdir("mutprod-1");
        let weak = mutant("replace * with + in doubled", 7);
        let outs = [
            (mutant("replace doubled -> u32 with 0", 5), "CaughtMutant"),
            (weak.clone(), "MissedMutant"),
            (mutant("replace * with / in doubled", 7), "Unviable"),
        ];
        shard(&t, 0, &outs, "Success");
        shard(&t, 1, &[], "Success");
        let v = judge(&t, 2, &head(&[]), &[]).unwrap();
        assert!(v.product);
        assert_eq!(v.errors, Vec::<String>::new());
        assert_eq!(
            v.counts,
            Counts {
                tested: 2,
                caught: 1
            }
        );
        assert_eq!(v.known, 0);
        assert_eq!(v.missed.len(), 1);
        assert_eq!(v.missed[0].0.file, FILE);
        assert_eq!(v.missed[0].1, "MissedMutant");
        assert_eq!(v.unviable.len(), 1);
        assert_eq!(v.unviable[0].mutation, "replace * with / in doubled");
        assert_eq!(v.findings(), 2);

        // Listed in the product locks: known, not new.
        let k = mutants::missed_key(&prefixed(&weak), &head(&[]));
        let u = v.unviable[0].clone();
        let missed = mutants::format_missed_lock(&[k]);
        let unviable = mutants::format_unviable_lock(&[u]);
        let h = head(&[(MISSED_LOCK, &missed), (UNVIABLE_LOCK, &unviable)]);
        let v = judge(&t, 2, &h, &[]).unwrap();
        assert_eq!((v.known, v.missed.len(), v.unviable.len()), (1, 0, 0));
        assert_eq!(v.findings(), 0);
        // The gate's locks do not count for product mutants.
        let h = head(&[
            ("locks/mutants-missed.lock", &missed),
            ("locks/mutants-unviable.lock", &unviable),
        ]);
        let v = judge(&t, 2, &h, &[]).unwrap();
        assert_eq!((v.known, v.missed.len(), v.unviable.len()), (0, 1, 1));
    }

    fn unit(start: usize, end: usize) -> Unit {
        Unit {
            file: FILE.into(),
            kind: "fn",
            label: "doubled".into(),
            start,
            end,
            start_col: 1,
            end_col: 2,
            hash: "0".into(),
            exempt: false,
        }
    }

    /// The gate's rule (review-2 P4): an unviable mutant counts only if no
    /// mutant of its unit was caught; units are keyed by the prefixed path.
    #[test]
    fn an_unviable_mutant_in_a_unit_with_a_caught_one_does_not_count() {
        let t = flynn_testkit::tempdir("mutprod-pinned");
        let outs = [
            (mutant("replace doubled -> u32 with 0", 5), "CaughtMutant"),
            (
                mutant("replace doubled -> u32 with Default::default()", 5),
                "Unviable",
            ),
        ];
        shard(&t, 0, &outs, "Success");
        let h = head(&[]);
        // The unit holds both: pinned by the caught one.
        let v = judge(&t, 1, &h, &[unit(2, 4)]).unwrap();
        assert_eq!((v.unviable.len(), v.findings()), (0, 0));
        // No unit holds them (or another file's unit): it counts.
        assert_eq!(judge(&t, 1, &h, &[]).unwrap().unviable.len(), 1);
        let mut other = unit(2, 4);
        other.file = "crates/weak/src/lib.rs".into();
        assert_eq!(judge(&t, 1, &h, &[other]).unwrap().unviable.len(), 1);
        // A unit without a caught mutant does not pin it.
        shard(&t, 0, &outs[1..], "Success");
        let v = judge(&t, 1, &h, &[unit(2, 4)]).unwrap();
        assert_eq!(v.unviable.len(), 1);
        assert_eq!(
            v.unviable[0].mutation,
            "replace doubled -> u32 with Default::default()"
        );
    }

    #[test]
    fn a_product_lock_keeps_the_product_header_and_the_key_lines() {
        assert!(PRODUCT_MISSED_HEADER.starts_with("# Product mutants already missed on main"));
        assert!(
            PRODUCT_UNVIABLE_HEADER.starts_with("# Product mutants cargo-mutants cannot build")
        );
        // Empty: exactly the committed files.
        assert_eq!(
            product_lock(PRODUCT_MISSED_HEADER, &mutants::format_missed_lock(&[])),
            PRODUCT_MISSED_HEADER
        );
        assert_eq!(
            product_lock(PRODUCT_UNVIABLE_HEADER, &mutants::format_unviable_lock(&[])),
            PRODUCT_UNVIABLE_HEADER
        );
        let k = mutants::missed_key(
            &prefixed(&mutant("replace * with + in doubled", 7)),
            &head(&[]),
        );
        let text = product_lock(
            PRODUCT_MISSED_HEADER,
            &mutants::format_missed_lock(std::slice::from_ref(&k)),
        );
        assert_eq!(text, format!("{PRODUCT_MISSED_HEADER}{}\n", lock_line(&k)));
        let parsed = mutants::parse_key_lock(MISSED_LOCK, &text).unwrap();
        assert!(parsed.contains(&k));
        // Header lines of the input and blank lines are dropped.
        assert_eq!(product_lock("# h\nx\n", "# g\na\tb\n"), "# h\na\tb\n");
    }

    #[test]
    fn missing_or_failing_evidence_and_a_bad_lock_are_findings() {
        let t = flynn_testkit::tempdir("mutprod-2");
        shard(&t, 0, &[], "Failure");
        let v = judge(&t, 2, &head(&[(MISSED_LOCK, "x\n")]), &[]).unwrap();
        assert_eq!(v.errors.len(), 3, "{:?}", v.errors);
        assert!(v.errors[0].starts_with("mutants-product: locks/product/mutants-missed.lock:1"));
        assert!(v.errors[1].contains("baseline Failure"));
        assert!(v.errors[2].contains("`product shard 1/2` left no evidence"));
        assert_eq!(v.findings(), 3);
        assert!(judge(&t, 0, &head(&[]), &[]).is_err());
    }

    #[test]
    fn a_mutant_in_two_shards_is_judged_once_and_a_bare_key_never_matches() {
        let t = flynn_testkit::tempdir("mutprod-3");
        let weak = mutant("replace * with + in doubled", 7);
        shard(&t, 0, &[(weak.clone(), "MissedMutant")], "Success");
        shard(&t, 1, &[(weak.clone(), "Timeout")], "Success");
        let v = judge(&t, 2, &head(&[]), &[]).unwrap();
        assert_eq!(v.missed.len(), 1);
        let mut k = mutants::missed_key(&prefixed(&weak), &head(&[]));
        let mut lock = MissedLock::new();
        lock.insert(k.clone());
        assert!(locked(&lock, &k));
        k.pos = "?".into();
        lock.insert(k.clone());
        assert!(!locked(&lock, &k));
        let unv = mutant("replace * with / in doubled", 7);
        shard(&t, 0, &[(unv.clone(), "Unviable")], "Success");
        shard(&t, 1, &[(unv, "Unviable")], "Success");
        assert_eq!(judge(&t, 2, &head(&[]), &[]).unwrap().unviable.len(), 1);
    }

    #[test]
    fn no_product_workspace_means_nothing_to_judge() {
        let t = flynn_testkit::tempdir("mutprod-4");
        let gate = tree(&[("crates/x/src/lib.rs", "")]);
        let v = judge(&t, 3, &gate, &[]).unwrap();
        assert!(!v.product);
        assert_eq!(v.findings(), 0);
        assert!(report(&v, "abc").contains("no product workspace in this tree"));
        shard(&t, 2, &[], "Success");
        let v = judge(&t, 3, &gate, &[]).unwrap();
        assert_eq!(
            v.errors,
            ["mutants-product: evidence for a tree without a product workspace"]
        );
    }

    #[test]
    fn the_report_lists_lock_lines_safely() {
        let k = MissedKey {
            file: FILE.into(),
            function: "doubled".into(),
            mutation: "replace `x`\nwith y".into(),
            hash: "0123456789abcdef".into(),
            pos: "t9".into(),
        };
        assert_eq!(
            lock_line(&k),
            format!("{FILE}\tdoubled\treplace ?x??with y\t0123456789abcdef\tt9")
        );
        let v = Verdict {
            errors: vec!["bad\n::error::x".into()],
            missed: vec![(k.clone(), "MissedMutant".into())],
            unviable: vec![k],
            known: 4,
            counts: Counts {
                tested: 7,
                caught: 5,
            },
            product: true,
        };
        let r = report(&v, "c0ffee");
        assert!(r.starts_with("mutants-product: watch-only (D-150): this verdict blocks no PR; no judge, guard or merge job reads mutants-product-marker.\nmutants-product: commit c0ffee\n"));
        assert!(r.contains("7 mutant(s) tested, 5 caught; 4 missed already in locks/product/mutants-missed.lock; 1 new missed, 1 new unviable, 1 evidence error(s)\n"));
        assert!(r.contains("- error: bad?::error::x\n"));
        assert!(r.contains(&format!(
            "```text\n{FILE}\tdoubled\treplace ?x??with y\t0123456789abcdef\tt9\t# MissedMutant\n```\n"
        )));
        assert!(r.contains("not in locks/product/mutants-unviable.lock:\n\n```text\n"));
        for l in r.lines() {
            assert!(!l.starts_with("::"), "{l}");
        }
        let empty = report(
            &Verdict {
                product: true,
                ..Verdict::default()
            },
            "c0ffee",
        );
        assert!(!empty.contains("```"));
    }

    /// D-150: watch-only. The guard (`mutants-fresh`, `rinzler-fresh`) reads
    /// the gate's nightly marker from the gate's nightly workflow only; the
    /// product night's marker is neither.
    #[test]
    fn nothing_that_can_block_a_pr_reads_the_product_marker() {
        assert_ne!(MARKER, flynn::rinzler::MUTANTS_ARTIFACT);
        assert_eq!(flynn::rinzler::MUTANTS_ARTIFACT, "mutants-nightly-marker");
        assert_eq!(
            flynn::rinzler::MUTANTS_WORKFLOW,
            ".github/workflows/mutants-nightly.yml"
        );
    }
}
