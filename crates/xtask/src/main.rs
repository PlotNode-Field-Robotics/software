//! `xtask`: helpers for the TOWER build gate. Pure logic lives in the modules
//! (with unit tests); this file only parses arguments and does file I/O.
//!
//! Exit codes: 0 = ok, 1 = check failed (fail closed), 2 = usage error.

mod approval;
mod bans;
mod canaries;
mod cheats;
mod escapes;
mod evidence;
mod github;
mod gitscan;
mod guard;
mod inventory;
mod lint;
mod lora;
mod mutants;
mod mutcover;
mod mutprod;
mod mutrun;
mod progcheck;
mod ram;
mod ram_seal;
mod ramcard;
mod rustsrc;
mod sealed;
mod seed;
mod tcb;
mod tracer;
mod util;
mod vet_store;

// Mutation-gap tests (stage 1 burn-down): one file per module under test.
#[cfg(test)]
mod mut_tests;

use evidence::{JudgePrivacy, Privacy, PrivacyRun};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use util::{Sha, json_stream_flatten, truncate};

const USAGE: &str = "usage: xtask <command> [options]
  prepare-scan --git-dir DIR --base-ref REF --head SHA --out-dir DIR
  lint-workflows [--dir .github/workflows] [--actions-lock locks/actions.lock] [--toolbox-lock locks/toolbox.lock]
  derive-seed --git-dir DIR --base REV --head REV [--inject HEX64 | --judge] [--out FILE]
                (D-056: test seed from the merge base and the head tree id; the judge refuses injection)
  make-evidence --head-sha SHA --list LIST.json --junit JUNIT.xml --out BUNDLE.json [--seed HEX64 --seed-out FILE]
                (--privacy-scan F --privacy-scan-exit N --privacy-meta F --privacy-meta-exit N | --privacy-unavailable)
                (D-056: the seed goes to its own file, never into the bundle: schema v1 stays as main reads it)
  verify-evidence BUNDLE.json --sha SHA [--seed HEX64 [--seed-file FILE]] --privacy-scan F --privacy-scan-exit N --privacy-meta F --privacy-meta-exit N
  resolve-pr --pulls PULLS.json --sha SHA [--head-repo OWNER/NAME] [--base main]
  check-pr --pr PR.json --number N --sha SHA [--base main]
  check-protected --changed FILES.txt --protected locks/protected-paths.txt
  guard-check --git-dir DIR --base SHA --head SHA --changed FILES.txt --protected FILE
              --pr N --comments F --repo-comments F --repo-comments-since UNIX --bot-id N
              --allowed-signers FILE --flynn-key-fp SHA256:... --now UNIX --out GUARD.json
              (FLYNN KEY: protected paths need a valid guard card for exactly this head)
  verify-miracle --locks DIR --flynn-key-fp SHA256:... --git-dir DIR --commit SHA
                (MIRACLE signature, pinned key, allowed_signers hash, guard state)
  zoo-diff --git-dir DIR --rev MAIN_SHA [--pr-rev SHA] [--night | --rinzler-api DIR --now UNIX]
                (B hook: zoo layout, no dropped entries, new entries match rule ids. With
                 --night (D-171, the judge's mode) that is all: the behavioural zoo-diff
                 runs at night over what merged. Without it, a PR that changes judge paths
                 needs a fresh green RINZLER run of main's workflow over its head (artifact
                 rinzler-pr-marker, API data in DIR), else rule zoo-diff-not-run. Without
                 --pr-rev, the judge-guard fetch ref refs/remotes/guard-target is the PR;
                 without --night or --rinzler-api, judge-path PRs are blocked)
  rinzler-fresh --rinzler-api DIR --git-dir DIR --rev MAIN_SHA --now UNIX [--guard GUARD.json --head SHA] [--warn-only]
                (D-035 B, night shift: the newest completed RINZLER run on main, from API
                 data in DIR, is not red, and one completed within 7 days; rule
                 rinzler-stale. D-087: with
                 guard-check's --out for this job, a valid FLYNN card for exactly --head
                 lets a red or stale nightly pass, with a warning)
  export-tree --git-dir DIR --rev SHA --paths \"P1 P2\" --out DIR
                (files under the paths at that commit, read from the object store as data)
  check-env-approval --env ENV.json --approvals APPROVALS.json --name guard-approve
              --approver-id N --bot-id N --run-attempt N
                (the run attempt was approved in that environment by the pinned approver, the
                 environment's only required reviewer, who is not the MCP bot)
  check-ci-ok --check-runs RUNS.json --sha SHA --app-id N
  pushed-at --runs RUNS.json --sha SHA
  check-merge-request --comments COMMENTS.json --bot LOGIN --bot-id N --sha SHA --pushed-at UNIX_SECONDS
                (prints the id of the accepted comment)
  check-merge-envelope --comments F --repo-comments F --bot LOGIN --bot-id N --allowed-signers FILE
              --flynn-key-fp SHA256:... --protected FILE --repo OWNER/NAME --pr N --sha SHA
              --author SHA256:... --pushed-at UNIX --now UNIX
                (D-048 merge request as a grid-approval/1 envelope signed by a pinned reviewer
                 key; prints the id of the accepted comment)
  check-tests --list LIST.json --junit JUNIT.xml --git-dir DIR --base SHA --head SHA
              [--mutants DIR [--mutants-shards N] | --no-mutants] [--packages P1,P2]
              [--product-list LIST.json --product-junit JUNIT.xml] [--product-inspect INSPECT.json]
              [--product-metadata METADATA.json]
                (results, plus the source state: test inventory, escape hatches, mutants;
                 D-115: the PR judge passes --no-mutants, the nightly on main mutates.
                 D-147: --product-*: the product workspace's own report; each workspace's
                 results count for its own packages only, and a tree with a product
                 workspace needs its lock file and its report. D-156: --product-inspect:
                 the inspection of the built product test programs; refused or
                 uninspected programs are refused, rule product-binary. D-157: a product
                 test passes only with libtest's own success line in its output,
                 rule product-libtest-line. --product-metadata: the product's cargo
                 metadata with resolve data; the names each product crate sees its
                 dependencies under are bound to crates.io packages, rule
                 product-test-attribute; missing for a product tree: product-evidence)
  inventory --git-dir DIR --rev SHA --tests-out F --escapes-out F
                (write locks/tests.lock and locks/escape-hatches.lock for that commit)
  mutants-plan --git-dir DIR --base SHA --head SHA --out-dir DIR
                (packages.txt and diff-files.txt: what the sandbox must mutate)
  mutants-fresh --mutants-api DIR --git-dir DIR --rev MAIN_SHA --now UNIX [--guard GUARD.json --head SHA]
                (D-115, night shift: the newest completed mutation run on main, from API data
                 in DIR, is not red on 3 distinct nights since the last green, and one
                 completed within 7 days, by RINZLER's provenance checks; rule mutants-stale.
                 With guard-check's --out, a valid FLYNN card for exactly --head lets a red or
                 stale night pass, with a warning (D-087 pattern))
  mutants-anchor --mutants-api DIR --git-dir DIR --rev SHA --now UNIX --floor-lock F [--full]
                (D-115: prints mode=full|diff|none, anchor=SHA and floor=SHA: the newest green
                 night the nightly mutates from, by the same checks; none found, or --full = a
                 full run with rule 1 since the floor (locks/mutants-floor.lock); unreadable
                 API data fails)
  mutants-nightly --git-dir DIR --rev SHA (--anchor SHA | --full --floor SHA) --mutants DIR
              --shards N [--stats-out F]
                (D-115: the nightly's verdict: the judge's mutants rules over the code changed
                 since the anchor, or the full run with rule 1 since the floor, against
                 locks/mutants-*.lock)
  mutants-marker --sha SHA --run-id N --run-attempt N --event E --ref GITHUB_REF --now UNIX
              --anchor SHA|\"\" --shards N --ok true|false [--stats F] --out F
                (D-115: the nightly's last-run.json, artifact mutants-nightly-marker)
  mutants-lock --git-dir DIR --rev SHA --mutants DIR --shards N --out F --unviable-out F [--product]
                (locks/mutants-missed.lock and locks/mutants-unviable.lock from a
                 full run: DIR/shard-<k>/mutants-full*. --product (D-150):
                 locks/product/mutants-*.lock from the product night's shards,
                 DIR/shard-<k>/mutants-product*, keys prefixed with the product root)
  check-diff --git-dir DIR --base SHA --head SHA [--json-out F]
                (P3 anti-cheat and secrets over the diff: secret, todo, assert-commented, assert-trivial)
  canaries --xtask BIN --privacy-gate BIN --privacy-dir DIR --work DIR
                (gate self-check: planted known-bad items must be caught, clean controls must pass)
  tcb [--repo .] [--check | --explain | --zoo [--table]]
                (D-078: locks/tcb.lock, every file that can turn a red verdict green. No flag:
                 rewrite the lock from the tree. --check: the lock is complete, current, protected
                 and every file has a zoo entry of its own or the table-driven entry covers it.
                 --zoo: write the missing per-file zoo entries; --zoo --table: write the
                 table-driven entry instead, if missing. --explain: print why each file is in)
  check-ignored [--repo .]   (R7: no tracked file may be gitignored)
  ram-check --dir ram --today YYYY-MM-DD (--base-dir DIR | --genesis) [--reverify-all]
                (D-164, docs/ram.md: the RAM records in --dir: format, hash chain, ram/HEAD,
                 text-hash and rev rule, lifecycle, cards, P1/P2; append-only against DIR/ram,
                 DIR being the base tree (no DIR/ram = an empty base); --genesis: no base.
                 --reverify-all: verify the card of every carded record, base ones too.
                 Lists every deferred item. Watch-only: not part of ci-ok)
            [--approvals DIR --allowed-signers FILE --flynn-key-fp SHA256:... --now UNIX]
                (S5: verify each card's grid-approval/1 envelope, stored in DIR as
                 <digest>.approval, against main's allowed_signers; all four or none;
                 without a pinned grid-approval key no card is trusted. DIR is
                 append-only against the base tree's approvals/. The base must be
                 main's export: its records are not time-checked again)
  ram-seal --dir ram --draft FILE --today YYYY-MM-DD [--dry-run true]
                (D-164, docs/ram.md section 8: write the draft's records into --dir after the
                 ones there, with seq, hashes and chain filled in; runs the whole ram-check
                 first and writes nothing if it finds anything; never overwrites a file)
  ids-lock --git-dir DIR --rev SHA --out F
                (D-164 #1, S2: write locks/ids.lock for that commit: one line per
                 `/// satisfies: <REQ ID> rev <N>` doc comment on a test of either workspace,
                 `ID@rev <binary id> <test name>`, sorted; same source, same bytes. A malformed
                 tag is refused)
  ids-check --git-dir DIR --rev SHA --work DIR --list LIST.json --junit JUNIT.xml
              [--product-list LIST.json --product-junit JUNIT.xml] [--product-inspect INSPECT.json]
                (the tags at that commit against its ram/ and locks/ids.lock (both read from
                 the commit into --work, a new or empty directory) and this run's evidence:
                 rules tracer-ram-unclean (ram-check has findings), tracer-malformed,
                 tracer-ambiguous, tracer-conditional, tracer-phantom, tracer-stale-rev,
                 tracer-req-not-live, tracer-test-not-run, tracer-lock-stale. A tag links only when its test ran and passed. Watch-only:
                 not part of ci-ok)
  lora-verify --cert FILE --pubkey-pin FILE --ram-dir ram (--prev-cert FILE | --prev-cert none --genesis)
                (D-164 #5, D-167 #1: the LORA certificate lora-cert/1: signed by the key pinned in
                 locks/lora.pub, root recomputed, every RAM IDEA's U- ids in the root, every leaf
                 covered or disposed, the root only grows against the previous certificate (signed, from the
                 BASE tree, never the PR checkout).
                 Exit 0 clean, 1 findings, 2 usage, 3 only undisposed utterances. Watch-only: not part of ci-ok)
  derezz-plan --graphql REFS.json --now YYYY-MM-DDTHH:MM:SSZ --max-age-days N --delete-out F --stale-out F
  sealed-run --nextest BIN --image IMG@sha256:.. --room NAME --src DIR --target DIR [--target-src DIR]
             --meta DIR --work DIR --out DIR [--pass-env NAME,NAME] [--product --baseline PROGRAM]
                (sealed test room, D-053: the reader on the host lists and runs every test
                 through room-exec; writes list.json and junit.xml to --out. D-147: one run
                 per workspace; --product = the metadata in --meta must be the product
                 workspace's, without it the gate's. D-156: the product run first reads
                 every test program and compares it with --baseline (inspect.json in
                 --out); a refused program never runs)
  inspect-programs --baseline PROGRAM [--tree DIR] PROGRAM...
                (D-156: read test programs, never run them, and compare their entry
                 point, constructors, libraries and interpreter with the baseline
                 program's plus DIR's locks/product/startup-allow (D-158); prints each
                 program's facts and refusals)
  product-results --list LIST.json --junit JUNIT.xml
                (D-157: each product test's status as check-tests counts it: a pass needs
                 libtest's own success line in its output; rule product-libtest-line)
  room-exec ROOM PROGRAM [ARGS...]
                (nextest's target runner for sealed-run: one test process in the room)
  mutants-run --cargo-mutants BIN --image IMG@sha256:.. --src DIR --scratch DIR --state DIR
              --registry DIR --git DIR --name NAME --toolchain T --work DIR --out DIR
              (--plan DIR | --full K/N [--product]) [--jobs N] [--memory 6g] [--pass-env NAME,NAME]
                (sealed mutants path, D-053: main's cargo-mutants on the host, every cargo
                 call in a fresh container through mutants-cargo; evidence to --out.
                 --product (D-150): the product workspace's manifest instead of the gate's
                 workspace, run name `product`)
  mutants-product-plan --git-dir DIR --rev SHA
                (D-150: prints mode=full when the tree at SHA holds the product workspace's
                 Cargo.toml and Cargo.lock, mode=none when it does not, and why)
  mutants-product-verdict --git-dir DIR --rev SHA --mode full|none --mutants DIR --shards N
              --stats-out F [--summary F]
                (D-150, watch-only: the product night's findings, keys prefixed with the
                 product root (S3), against locks/product/mutants-*.lock; written to stdout
                 and --summary, counts to --stats-out (errors = every finding). Exits 0
                 whatever it found; only bad input fails)
  mutants-cargo ARGS...   (cargo-mutants' $CARGO for mutants-run; also run as a `cargo` symlink)
  vet-store --base DIR --src DIR --product-root NAME --out DIR --summary FILE
                (D-147: the cargo-vet store for the product workspace: main's policy in --base
                 plus the exemptions the PR's tree in --src lists, each shown in the summary;
                 rule product-vet-shape for anything else in that file)";

/// Where `.github/actions/judge-guard` fetches the judged head.
const ZOO_PR_REF: &str = "refs/remotes/guard-target";
/// Rule id: the newest RINZLER run on main is missing, stale or red (D-035 B).
const RINZLER_STALE: &str = "rinzler-stale";
/// Rule id: the newest nightly mutants run on main is missing, stale or red (D-115).
const MUTANTS_STALE: &str = "mutants-stale";

struct Args {
    positional: Vec<String>,
    opts: BTreeMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    fn parse(raw: &[String], flag_names: &[&str]) -> Result<Args, String> {
        let mut a = Args {
            positional: vec![],
            opts: BTreeMap::new(),
            flags: vec![],
        };
        let mut it = raw.iter();
        while let Some(x) = it.next() {
            if let Some(k) = x.strip_prefix("--") {
                if flag_names.contains(&k) {
                    a.flags.push(k.to_string());
                } else {
                    let v = it.next().ok_or(format!("--{k} needs a value"))?;
                    if a.opts.insert(k.to_string(), v.clone()).is_some() {
                        return Err(format!("--{k} given twice"));
                    }
                }
            } else {
                a.positional.push(x.clone());
            }
        }
        Ok(a)
    }

    fn only(&self, allowed: &[&str], positional: usize) -> Result<(), String> {
        if let Some(k) = self.opts.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(format!("unknown option --{k}"));
        }
        if self.positional.len() != positional {
            return Err(format!("expected {positional} positional argument(s)"));
        }
        Ok(())
    }

    fn get(&self, k: &str) -> Result<&str, String> {
        self.opts
            .get(k)
            .map(String::as_str)
            .ok_or(format!("missing --{k}"))
    }

    fn get_or<'a>(&'a self, k: &str, d: &'a str) -> &'a str {
        self.opts.get(k).map(String::as_str).unwrap_or(d)
    }

    fn sha(&self, k: &str) -> Result<Sha, String> {
        Sha::parse(self.get(k)?)
    }

    fn num<T: std::str::FromStr>(&self, k: &str) -> Result<T, String> {
        self.get(k)?
            .parse()
            .map_err(|_| format!("--{k}: not a number"))
    }
}

enum Fail {
    Usage(String),
    Check(Vec<String>),
    /// Watch-only findings: printed as warnings, exit code 3.
    Watch(Vec<String>),
}

impl From<String> for Fail {
    fn from(e: String) -> Fail {
        Fail::Check(vec![e])
    }
}

impl From<&str> for Fail {
    fn from(e: &str) -> Fail {
        Fail::Check(vec![e.to_string()])
    }
}

fn read(path: &str) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if meta.len() > 64 * 1024 * 1024 {
        return Err(format!("{path}: file too large"));
    }
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn read_json(path: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(&read(path)?).map_err(|e| format!("{path}: bad JSON: {e}"))
}

fn write(path: &str, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

/// Read one privacy-gate run. `strict`: the report must be valid JSON.
fn privacy_run(a: &Args, which: &str, strict: bool) -> Result<PrivacyRun, String> {
    let exit_code: i32 = a.num(&format!("privacy-{which}-exit"))?;
    let path = a.get(&format!("privacy-{which}"))?;
    let report = match read(path)
        .and_then(|t| serde_json::from_str(&t).map_err(|e| format!("{path}: bad JSON: {e}")))
    {
        Ok(v) => v,
        Err(e) if strict => return Err(e),
        Err(_) => serde_json::Value::Null,
    };
    Ok(PrivacyRun { exit_code, report })
}

fn run(cmd: &str, raw: &[String]) -> Result<(), Fail> {
    let flags: &[&str] = match cmd {
        "make-evidence" => &["privacy-unavailable"],
        "derive-seed" => &["judge"],
        "tcb" => &["check", "explain", "zoo", "table"],
        "check-tests" => &["no-mutants"],
        "sealed-run" | "mutants-run" | "mutants-lock" => &["product"],
        "zoo-diff" => &["night"],
        "rinzler-fresh" => &["warn-only"],
        "mutants-anchor" | "mutants-nightly" => &["full"],
        "ram-check" => &["genesis", "reverify-all"],
        "lora-verify" => &["genesis"],
        _ => &[],
    };
    let a = Args::parse(raw, flags).map_err(Fail::Usage)?;
    let usage = |r: Result<(), String>| r.map_err(Fail::Usage);
    match cmd {
        "lint-workflows" => {
            usage(a.only(&["dir", "actions-lock", "toolbox-lock"], 0))?;
            let dir = a.get_or("dir", ".github/workflows");
            let lock = match a.opts.get("actions-lock") {
                Some(p) => Some(lint::parse_actions_lock(&read(p)?)?),
                None => None,
            };
            let toolbox = match a.opts.get("toolbox-lock") {
                Some(p) => Some(lint::parse_toolbox_lock(&read(p)?)?),
                None => None,
            };
            let mut files: Vec<_> = std::fs::read_dir(dir)
                .map_err(|e| format!("{dir}: {e}"))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| matches!(p.extension().and_then(|x| x.to_str()), Some("yml" | "yaml")))
                .collect();
            files.sort();
            if files.is_empty() {
                return Err(format!("{dir}: no workflow files").into());
            }
            let mut errs = Vec::new();
            for f in &files {
                let name = f
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("?")
                    .to_string();
                let text = read(&f.to_string_lossy())?;
                errs.extend(lint::lint_workflow_with(
                    &name,
                    &text,
                    lock.as_ref(),
                    toolbox.as_deref(),
                ));
                errs.extend(lint::check_guard_fixture(&name, &text));
                errs.extend(lint::check_mutants_shards(&name, &text));
                errs.extend(lint::check_nightly_shards(&name, &text));
            }
            // Composite actions next to the workflows (`.github/actions/*/action.yml`).
            let actions_dir = Path::new(dir).parent().map(|p| p.join("actions"));
            let mut n_actions = 0;
            if let Some(ad) = actions_dir.filter(|d| d.is_dir()) {
                let mut dirs: Vec<_> = std::fs::read_dir(&ad)
                    .map_err(|e| format!("{}: {e}", ad.display()))?
                    .filter_map(Result::ok)
                    .map(|e| e.path())
                    .collect();
                dirs.sort();
                for d in dirs {
                    let f = d.join("action.yml");
                    let name = format!(
                        "actions/{}/action.yml",
                        d.file_name().and_then(|n| n.to_str()).unwrap_or("?")
                    );
                    if !f.is_file() {
                        errs.push(format!(
                            "{name}: missing (only action.yml composite actions are allowed)"
                        ));
                        continue;
                    }
                    n_actions += 1;
                    errs.extend(lint::lint_action(
                        &name,
                        &read(&f.to_string_lossy())?,
                        lock.as_ref(),
                    ));
                }
            }
            // The judge's test jobs and the self-test share one step source.
            let judge = Path::new(dir).join("judge.yml");
            if judge.is_file() {
                let selftest = Path::new(dir).join("judge-selftest.yml");
                if !selftest.is_file() {
                    errs.push(
                        "judge-selftest.yml is missing (judge.yml must have a branch self-test)"
                            .into(),
                    );
                } else {
                    let (jt, st) = (
                        read(&judge.to_string_lossy())?,
                        read(&selftest.to_string_lossy())?,
                    );
                    errs.extend(lint::check_selftest_parity(&jt, &st));
                    // D-115: needs, the tests-check action and the nightly fit the shape.
                    let opt = |p: std::path::PathBuf| std::fs::read_to_string(p).ok();
                    let action = Path::new(dir)
                        .parent()
                        .map(|p| p.join(lint::TESTS_CHECK_ACTION_FILE))
                        .and_then(opt);
                    let nightly = opt(Path::new(dir).join(lint::NIGHTLY_WORKFLOW));
                    errs.extend(lint::check_mutants_shape(
                        &jt,
                        &st,
                        nightly.as_deref(),
                        action.as_deref(),
                    ));
                }
            }
            if !errs.is_empty() {
                return Err(Fail::Check(errs));
            }
            println!(
                "lint-workflows: {} workflow(s), {n_actions} composite action(s) ok",
                files.len()
            );
        }
        "prepare-scan" => {
            usage(a.only(&["git-dir", "base-ref", "head", "out-dir"], 0))?;
            let head = a.sha("head")?;
            let base = gitscan::prepare(
                a.get("git-dir")?,
                a.get("base-ref")?,
                head.as_str(),
                a.get("out-dir")?,
            )?;
            println!("prepare-scan: base {base}, head {head}");
        }
        "make-evidence" => {
            let known = [
                "head-sha",
                "list",
                "junit",
                "out",
                "privacy-scan",
                "privacy-scan-exit",
                "privacy-meta",
                "privacy-meta-exit",
                "seed",
                "seed-out",
            ];
            usage(a.only(&known, 0))?;
            let head = a.sha("head-sha")?;
            let list = evidence::parse_nextest_list(&read(a.get("list")?)?)?;
            let junit_path = a.get("junit")?;
            // No JUnit file means nothing ran (e.g. the build failed): every test is not-run.
            let junit = if Path::new(junit_path).exists() {
                evidence::parse_junit(&read(junit_path)?)?
            } else {
                BTreeMap::new()
            };
            let tests = evidence::combine(&list, &junit)?;
            let privacy = if a.flags.iter().any(|f| f == "privacy-unavailable") {
                Privacy::Unavailable
            } else {
                Privacy::Ran {
                    scan: privacy_run(&a, "scan", false)?,
                    meta: privacy_run(&a, "meta", false)?,
                }
            };
            let b = evidence::make_bundle(&head, tests, privacy);
            // D-056: the seed is recorded in its own file next to the bundle.
            // The bundle keeps the schema main's verifier reads (an unknown
            // `test_seed` field would fail it: the bootstrap deadlock of the
            // review-final CI notes). A later card can move it into the schema.
            match (a.opts.get("seed"), a.opts.get("seed-out")) {
                (Some(s), Some(f)) => {
                    if !seed::valid_seed(s) {
                        return Err("--seed: want 64 lowercase hex digits".to_string().into());
                    }
                    write(f, &format!("{s}\n"))?;
                }
                (None, None) => {}
                _ => {
                    return Err("--seed and --seed-out go together".to_string().into());
                }
            }
            let text = serde_json::to_string_pretty(&b).map_err(|e| e.to_string())?;
            write(a.get("out")?, &text)?;
            let s = &b.summary;
            println!(
                "evidence: {} tests: {} passed, {} failed, {} skipped, {} not run",
                s.total, s.passed, s.failed, s.skipped, s.not_run
            );
        }
        "verify-evidence" => {
            usage(a.only(
                &[
                    "sha",
                    "privacy-scan",
                    "privacy-scan-exit",
                    "privacy-meta",
                    "privacy-meta-exit",
                    "seed",
                    "seed-file",
                ],
                1,
            ))?;
            let bundle = evidence::parse_bundle(&read(&a.positional[0])?)?;
            let judge = JudgePrivacy {
                scan: privacy_run(&a, "scan", true)?,
                meta: privacy_run(&a, "meta", true)?,
            };
            evidence::verify(&bundle, &a.sha("sha")?, &judge).map_err(Fail::Check)?;
            // D-056: the judge's own derived seed must be the one on record:
            // in the evidence's seed file (make-evidence --seed-out) and, if
            // a bundle carries one (RINZLER's synthesized bundles), there too.
            if let Some(want) = a.opts.get("seed") {
                if !seed::valid_seed(want) {
                    return Err("--seed: want 64 lowercase hex digits".to_string().into());
                }
                let file = match a.opts.get("seed-file") {
                    Some(f) => Some(seed::read_seed_file(Path::new(f))?),
                    None => None,
                };
                seed::check_recorded_all(file.as_deref(), bundle.test_seed.as_deref(), want)?;
            } else if a.opts.contains_key("seed-file") {
                return Err("--seed-file needs --seed".to_string().into());
            }
            println!(
                "verify-evidence: ok ({} tests passed{})",
                bundle.summary.passed,
                match a.opts.get("seed") {
                    Some(s) => format!(", test seed {s}"),
                    None => String::new(),
                }
            );
        }
        "derive-seed" => {
            usage(a.only(&["git-dir", "base", "head", "inject", "out"], 0))?;
            let judge = a.flags.iter().any(|f| f == "judge");
            let git = flynn::git::Git::git_dir(a.get("git-dir")?);
            let d = seed::from_git(&git, a.get("base")?, a.get("head")?)?;
            // Local runs may inject a seed (--inject, or GRID_TEST_SEED in the
            // environment); with --judge any injection, from either place, is refused.
            let env = std::env::var(seed::ENV).ok();
            let injected = a.opts.get("inject").map(String::as_str).or(env.as_deref());
            let chosen = seed::resolve(&d.seed, injected, judge)?;
            let text = format!(
                "seed={chosen}\nseed_u64={}\nmerge_base={}\ntree={}\nderived={}\n",
                seed::as_u64(&chosen)?,
                d.merge_base,
                d.tree,
                d.seed
            );
            if let Some(f) = a.opts.get("out") {
                write(f, &text)?;
            }
            print!("{text}");
        }
        "resolve-pr" => {
            usage(a.only(&["pulls", "sha", "head-repo", "base"], 0))?;
            let pulls = json_stream_flatten(&read(a.get("pulls")?)?)?;
            let n = github::resolve_pr(
                &pulls,
                &a.sha("sha")?,
                a.opts.get("head-repo").map(String::as_str),
                a.get_or("base", "main"),
            )?;
            println!("{n}");
        }
        "check-pr" => {
            usage(a.only(&["pr", "number", "sha", "base"], 0))?;
            github::check_pr_state(
                &read_json(a.get("pr")?)?,
                a.num("number")?,
                &a.sha("sha")?,
                a.get_or("base", "main"),
            )?;
            println!("check-pr: ok");
        }
        "check-protected" => {
            usage(a.only(&["changed", "protected"], 0))?;
            let changed_text = read(a.get("changed")?)?;
            let changed: Vec<&str> = changed_text.lines().filter(|l| !l.is_empty()).collect();
            let prot = github::parse_protected(&read(a.get("protected")?)?);
            if prot.is_empty() {
                return Err("protected-paths list is empty".into());
            }
            let hits = github::protected_hits(&changed, &prot);
            if !hits.is_empty() {
                let mut errs = vec![
                    "PR changes gate-protected paths; these need a human (FLYNN KEY) review path:"
                        .to_string(),
                ];
                errs.extend(
                    hits.iter()
                        .take(50)
                        .map(|h| format!("  {}", truncate(h, 200))),
                );
                return Err(Fail::Check(errs));
            }
            println!("check-protected: ok ({} changed paths)", changed.len());
        }
        "guard-check" => {
            usage(a.only(
                &[
                    "git-dir",
                    "base",
                    "head",
                    "changed",
                    "protected",
                    "pr",
                    "comments",
                    "repo-comments",
                    "repo-comments-since",
                    "bot-id",
                    "allowed-signers",
                    "flynn-key-fp",
                    "now",
                    "out",
                ],
                0,
            ))?;
            let base = a.sha("base")?;
            let head = a.sha("head")?;
            let changed_text = read(a.get("changed")?)?;
            let changed: Vec<&str> = changed_text.lines().filter(|l| !l.is_empty()).collect();
            let protected_text = read(a.get("protected")?)?;
            let comments = json_stream_flatten(&read(a.get("comments")?)?)?;
            let repo_comments = json_stream_flatten(&read(a.get("repo-comments")?)?)?;
            // An unreadable or malformed allowed_signers fails closed only if a card is needed.
            let allowed = flynn::signers::AllowedSigners::parse(&read(a.get("allowed-signers")?)?)?;
            let git = flynn::git::Git::git_dir(a.get("git-dir")?);
            let now: i64 = a.num("now")?;
            let outcome = guard::check(&guard::Input {
                git: &git,
                base: &base,
                head: &head,
                protected_text: &protected_text,
                changed: &changed,
                pr: a.num("pr")?,
                comments: &comments,
                repo_comments: &repo_comments,
                repo_comments_since: a.num("repo-comments-since")?,
                bot_id: a.num("bot-id")?,
                allowed: &allowed,
                pinned_fp: a.get("flynn-key-fp")?,
                now,
            })
            .map_err(Fail::Check)?;
            let text = serde_json::to_string_pretty(&outcome).map_err(|e| e.to_string())?;
            write(a.get("out")?, &text)?;
            if outcome.guarded {
                println!(
                    "guard-check: FLYNN KEY card (comment {}, {} approval, {} protected path(s), signer {}) lifts the block for {head}{}; SAILER also needs the guard-approve environment approval",
                    outcome.comment_id,
                    outcome.approval,
                    outcome.protected_paths,
                    truncate(&outcome.signer, 120),
                    if outcome.weakening {
                        "; weakening (information only)"
                    } else {
                        ""
                    }
                );
                // D-045: the same phrase the FLYNN card showed (this action
                // also runs in SAILER's guard-approve job).
                println!(
                    "guard-check: code phrase \"{}\" ({} card); approve guard-approve only if the FLYNN card showed the same",
                    outcome.code_phrase, outcome.format
                );
            } else {
                println!(
                    "guard-check: ok ({} changed paths, none protected)",
                    changed.len()
                );
            }
        }
        "zoo-diff" => {
            usage(a.only(&["git-dir", "rev", "pr-rev", "rinzler-api", "now"], 0))?;
            let git = flynn::git::Git::git_dir(a.get("git-dir")?);
            let main = a.sha("rev")?.to_string();
            // The PR head: --pr-rev, else the ref .github/actions/judge-guard
            // fetches the target into (so the existing hook call works as is).
            let pr = match a.opts.get("pr-rev") {
                Some(_) => Some(a.sha("pr-rev")?.to_string()),
                None => git.commit(ZOO_PR_REF).ok(),
            };
            // D-171: by day the judge runs the static checks only; the
            // behavioural zoo-diff runs at night over what merged.
            if a.flags.iter().any(|f| f == "night") {
                if a.opts.contains_key("rinzler-api") || a.opts.contains_key("now") {
                    return Err(Fail::Usage(
                        "--night takes no RINZLER API data (--rinzler-api, --now)".into(),
                    ));
                }
                println!(
                    "zoo-diff: {}",
                    flynn::zoo::check_night(&git, &main, pr.as_deref())?
                );
                return Ok(());
            }
            let api = a.opts.get("rinzler-api").map(Path::new);
            let now: Option<i64> = match a.opts.get("now") {
                Some(_) => Some(a.num("now")?),
                None => None,
            };
            let on_main = |sha: &str| git.is_ancestor(sha, &main);
            // Review F9: the PR marker's run judged main's zoo/ as it is now.
            let zoo_now = flynn::zoo::tree_at(&git, &main)?;
            let same_zoo = |sha: &str| flynn::zoo::same_tree(&git, sha, &zoo_now);
            let behaviour = |head: &str| -> Result<String, String> {
                match (api, now) {
                    (Some(d), Some(n)) => flynn::rinzler::verify_api_dir(
                        d,
                        flynn::rinzler::Want::PrHead(head),
                        &on_main,
                        &same_zoo,
                        n,
                    ),
                    _ => Err("no RINZLER API data given (--rinzler-api, --now)".into()),
                }
            };
            println!(
                "zoo-diff: {}",
                flynn::zoo::check_with_behaviour(&git, &main, pr.as_deref(), &behaviour)?
            );
        }
        "rinzler-fresh" => {
            usage(a.only(
                &["rinzler-api", "git-dir", "rev", "now", "guard", "head"],
                0,
            ))?;
            let git = flynn::git::Git::git_dir(a.get("git-dir")?);
            let main = a.sha("rev")?.to_string();
            let on_main = |sha: &str| git.is_ancestor(sha, &main);
            // Night shift (D-146): the
            // newest completed run decides; only red or the dead-man blocks.
            let ok = flynn::rinzler::verify_night(
                Path::new(a.get("rinzler-api")?),
                flynn::rinzler::Want::Nightly,
                &on_main,
                a.num("now")?,
            )
            .map_err(|e| format!("{RINZLER_STALE}: {e}"));
            // D-087: guard-check's verdict for this head (same job).
            let guard = a.opts.get("guard").map(|f| read_json(f)).transpose()?;
            let head = a.opts.get("head").map(String::as_str).unwrap_or("");
            let verdict = guard::rinzler_fresh_or_carded(ok, guard.as_ref(), head);
            // D-171 #2: the RINZLER night is warn-only at first (the judge's mode).
            if a.flags.iter().any(|f| f == "warn-only") {
                println!("{}", guard::night_warn_only(verdict));
            } else {
                println!("{}", verdict?);
            }
        }
        "mutants-fresh" => {
            usage(a.only(
                &["mutants-api", "git-dir", "rev", "now", "guard", "head"],
                0,
            ))?;
            let git = flynn::git::Git::git_dir(a.get("git-dir")?);
            let main = a.sha("rev")?.to_string();
            let on_main = |sha: &str| git.is_ancestor(sha, &main);
            // Night shift: red blocks only on 3 distinct nights (R4).
            let ok = flynn::rinzler::verify_night(
                Path::new(a.get("mutants-api")?),
                flynn::rinzler::Want::Mutants,
                &on_main,
                a.num("now")?,
            )
            .map_err(|e| format!("{MUTANTS_STALE}: {e}"));
            // D-115 with D-087's rule: guard-check's verdict for this head (same job).
            let guard = a.opts.get("guard").map(|f| read_json(f)).transpose()?;
            let head = a.opts.get("head").map(String::as_str).unwrap_or("");
            println!(
                "{}",
                guard::fresh_or_carded(&guard::MUTANTS_NIGHT, ok, guard.as_ref(), head)?
            );
        }
        "mutants-anchor" => {
            usage(a.only(&["mutants-api", "git-dir", "rev", "now", "floor-lock"], 0))?;
            let git_dir = a.get("git-dir")?;
            let rev = a.sha("rev")?.to_string();
            let now: i64 = a.num("now")?;
            let api = a.get("mutants-api")?;
            let git = flynn::git::Git::git_dir(git_dir);
            // B1: every night judges rule 1, a full one from the floor; a
            // floor that is not on this commit's history fails the plan.
            let floor = mutants::parse_floor(&read(a.get("floor-lock")?)?)?;
            if !git.is_ancestor(&floor, &rev)? {
                return Err(format!(
                    "mutants-anchor: the floor {floor} ({}) is not an ancestor of {rev}; failing closed",
                    mutants::FLOOR_LOCK
                )
                .into());
            }
            let on_main = |sha: &str| git.is_ancestor(sha, &rev);
            // B1: unreadable API data is a hard error (the plan fails and
            // the night is red), never a quiet full run.
            let green = flynn::rinzler::last_green(Path::new(api), &on_main, now)?;
            let full = a.flags.iter().any(|f| f == "full");
            let (mode, anchor, why) = match green {
                _ if full => (
                    "full",
                    String::new(),
                    "a full run was asked for (rule 1 from the floor)".to_string(),
                ),
                Err(e) => (
                    "full",
                    String::new(),
                    format!(
                        "no green night to mutate from ({}); rule 1 from the floor",
                        truncate(&e, 300)
                    ),
                ),
                Ok((summary, sha)) if sha == rev => {
                    ("none", sha, format!("{summary}; main has not moved since"))
                }
                Ok((summary, sha)) => {
                    let base = bans::load(git_dir, &sha)?;
                    let head = bans::load(git_dir, &rev)?;
                    let p = mutants::plan(&base.tree, &head.tree, &base.scan, &head.scan);
                    let mode = if p.is_empty() { "none" } else { "diff" };
                    (
                        mode,
                        sha,
                        format!("{summary}; runs [{}]", p.runs().join(", ")),
                    )
                }
            };
            println!("mutants-anchor: {why}");
            println!("mode={mode}");
            println!("anchor={anchor}");
            println!("floor={floor}");
        }
        "mutants-nightly" => {
            usage(a.only(
                &[
                    "git-dir",
                    "rev",
                    "anchor",
                    "floor",
                    "mutants",
                    "shards",
                    "stats-out",
                ],
                0,
            ))?;
            let full = a.flags.iter().any(|f| f == "full");
            // B1: a full night names its floor (rule 1 since it).
            let (sha, is_floor) = match (a.opts.get("anchor"), a.opts.get("floor"), full) {
                (Some(_), None, false) => (a.sha("anchor")?.to_string(), false),
                (None, Some(_), true) => (a.sha("floor")?.to_string(), true),
                _ => {
                    return Err(Fail::Usage(
                        "give exactly one of --anchor SHA, --full --floor SHA".into(),
                    ));
                }
            };
            let since = if is_floor {
                bans::Since::Floor(&sha)
            } else {
                bans::Since::Anchor(&sha)
            };
            let shards: usize = a.num("shards")?;
            if shards == 0 {
                return Err(Fail::Usage("--shards must be at least 1".into()));
            }
            let n = bans::nightly(
                a.get("git-dir")?,
                a.sha("rev")?.as_str(),
                since,
                Path::new(a.get("mutants")?),
                shards,
            )?;
            if let Some(f) = a.opts.get("stats-out") {
                let stats = serde_json::json!({
                    "tested": n.counts.tested,
                    "caught": n.counts.caught,
                    "errors": n.errors.len(),
                });
                write(f, &format!("{stats}\n"))?;
            }
            for note in &n.notes {
                println!("{note}");
            }
            if !n.errors.is_empty() {
                return Err(Fail::Check(n.errors));
            }
            println!("mutants-nightly: ok");
        }
        "mutants-product-plan" => {
            usage(a.only(&["git-dir", "rev"], 0))?;
            let tree = rustsrc::Tree::from_git(a.get("git-dir")?, a.sha("rev")?.as_str())?;
            let (mode, why) = mutprod::plan(&tree);
            println!("mode={mode}");
            println!("mutants-product-plan: {why}");
        }
        "mutants-product-verdict" => {
            usage(a.only(
                &[
                    "git-dir",
                    "rev",
                    "mutants",
                    "shards",
                    "stats-out",
                    "summary",
                    "mode",
                ],
                0,
            ))?;
            // The plan job's mode, checked against the tree (D-150 review).
            let mode = match a.get("mode")? {
                m @ ("full" | "none") => m,
                _ => return Err(Fail::Usage("--mode must be full or none".into())),
            };
            let rev = a.sha("rev")?;
            let head = rustsrc::Tree::from_git(a.get("git-dir")?, rev.as_str())?;
            // The head's units (product units included): an unviable mutant
            // pinned by a caught one of its unit does not count (review-2 P4).
            let units = rustsrc::scan(&head)?.units;
            let mut v = mutprod::judge(
                Path::new(a.get("mutants")?),
                a.num("shards")?,
                &head,
                &units,
            )?;
            if mode != mutprod::plan_mode(&head) {
                v.errors.push(format!(
                    "mutants-product: the plan said mode={mode}, but the tree at {} gives mode={}",
                    rev.as_str(),
                    mutprod::plan_mode(&head)
                ));
            }
            let report = mutprod::report(&v, rev.as_str());
            let stats = serde_json::json!({
                "tested": v.counts.tested,
                "caught": v.counts.caught,
                "errors": v.findings(),
                "missed": v.missed.len(),
                "unviable": v.unviable.len(),
                "known": v.known,
                "product": v.product,
            });
            write(a.get("stats-out")?, &format!("{stats}\n"))?;
            if let Some(f) = a.opts.get("summary") {
                write(f, &report)?;
            }
            print!("{report}");
        }
        "mutants-marker" => {
            usage(a.only(
                &[
                    "sha",
                    "run-id",
                    "run-attempt",
                    "event",
                    "ref",
                    "now",
                    "anchor",
                    "shards",
                    "ok",
                    "stats",
                    "out",
                    "mode",
                ],
                0,
            ))?;
            // D-146 review N3: what the run was, said explicitly.
            let mode = match a.opts.get("mode").map(String::as_str) {
                None => None,
                Some(m @ ("full" | "diff" | "none" | "plan-failed")) => Some(m.to_string()),
                Some(_) => {
                    return Err(Fail::Usage(
                        "--mode must be full, diff, none or plan-failed".into(),
                    ));
                }
            };
            let plan_failed = mode.as_deref() == Some("plan-failed");
            let anchor = match a.get("anchor")? {
                "" => None,
                _ => Some(a.sha("anchor")?.to_string()),
            };
            let ok = match a.get("ok")? {
                "true" => true,
                "false" => false,
                _ => return Err(Fail::Usage("--ok must be true or false".into())),
            };
            // The stats are the verdict step's own file; missing (the step
            // died) means unknown, and the marker is then red anyway.
            let stats = match a.opts.get("stats") {
                Some(f) if Path::new(f).is_file() => read_json(f)?,
                _ => serde_json::Value::Null,
            };
            let num = |k: &str| stats.get(k).and_then(serde_json::Value::as_u64);
            let errors = num("errors");
            let m = flynn::rinzler::MutantsMarker {
                format: flynn::rinzler::MUTANTS_FORMAT.into(),
                sha: a.sha("sha")?.to_string(),
                run_id: a.num("run-id")?,
                // B2: the judge accepts attempt 1 on refs/heads/main only.
                run_attempt: a.num("run-attempt")?,
                event: a.get("event")?.to_string(),
                git_ref: a.get("ref")?.to_string(),
                finished_at: a.num("now")?,
                anchor,
                mode,
                shards: a.num("shards")?,
                tested: num("tested").unwrap_or(0),
                caught: num("caught").unwrap_or(0),
                errors: errors.unwrap_or(0),
                // Green only with the verdict step's success and its stats
                // saying no error, and never for a run whose plan failed
                // (D-150 review: a failed plan skips the shards, and nothing
                // found is not a pass).
                ok: ok && errors == Some(0) && !plan_failed,
            };
            let text = serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?;
            write(a.get("out")?, &format!("{text}\n"))?;
            println!(
                "mutants-marker: {} for {} (ok: {})",
                flynn::rinzler::MUTANTS_FORMAT,
                m.sha,
                m.ok
            );
        }
        "check-env-approval" => {
            usage(a.only(
                &[
                    "env",
                    "approvals",
                    "name",
                    "approver-id",
                    "bot-id",
                    "run-attempt",
                ],
                0,
            ))?;
            let approvals = json_stream_flatten(&read(a.get("approvals")?)?)?;
            let attempt: u64 = a
                .get("run-attempt")?
                .parse()
                .map_err(|_| "bad --run-attempt".to_string())?;
            let who = guard::check_env_approval(
                &read_json(a.get("env")?)?,
                &approvals,
                a.get("name")?,
                a.get("approver-id")?,
                a.get("bot-id")?,
                attempt,
            )?;
            println!(
                "check-env-approval: run attempt {attempt} approved by the pinned approver {who}"
            );
        }
        "verify-miracle" => {
            usage(a.only(&["locks", "flynn-key-fp", "git-dir", "commit"], 0))?;
            let git = flynn::git::Git::git_dir(a.get("git-dir")?);
            let commit = a.sha("commit")?;
            println!(
                "verify-miracle: {}",
                flynn::miracle::verify(
                    Path::new(a.get("locks")?),
                    a.get("flynn-key-fp")?,
                    Some((&git, commit.as_str()))
                )?
            );
        }
        "check-ci-ok" => {
            usage(a.only(&["check-runs", "sha", "app-id"], 0))?;
            github::check_ci_ok(
                &read_json(a.get("check-runs")?)?,
                &a.sha("sha")?,
                a.num("app-id")?,
            )?;
            println!("check-ci-ok: ok");
        }
        "pushed-at" => {
            usage(a.only(&["runs", "sha"], 0))?;
            println!(
                "{}",
                github::pushed_at(&read_json(a.get("runs")?)?, &a.sha("sha")?)?
            );
        }
        "check-merge-request" => {
            usage(a.only(&["comments", "bot", "bot-id", "sha", "pushed-at"], 0))?;
            let comments = json_stream_flatten(&read(a.get("comments")?)?)?;
            let bot = github::Bot {
                login: a.get("bot")?,
                id: a.num("bot-id")?,
            };
            let id =
                github::check_merge_request(&comments, &bot, &a.sha("sha")?, a.num("pushed-at")?)?;
            println!("{id}");
        }
        "check-merge-envelope" => {
            usage(a.only(
                &[
                    "comments",
                    "repo-comments",
                    "bot",
                    "bot-id",
                    "allowed-signers",
                    "flynn-key-fp",
                    "protected",
                    "repo",
                    "pr",
                    "sha",
                    "author",
                    "pushed-at",
                    "now",
                ],
                0,
            ))?;
            let comments = json_stream_flatten(&read(a.get("comments")?)?)?;
            let repo_comments = json_stream_flatten(&read(a.get("repo-comments")?)?)?;
            let bot = github::Bot {
                login: a.get("bot")?,
                id: a.num("bot-id")?,
            };
            let allowed = flynn::signers::AllowedSigners::parse(&read(a.get("allowed-signers")?)?)?;
            let keys = flynn::approval::verify::PinnedKeys::from_allowed_signers(
                &allowed,
                a.get("flynn-key-fp")?,
            )?;
            let pr: u64 = a.num("pr")?;
            let want = approval::merge_want(
                a.get("repo")?,
                pr,
                a.sha("sha")?.as_str(),
                a.get("author")?,
                &read(a.get("protected")?)?,
            );
            let id = approval::check_merge_request_envelope(
                &comments,
                &bot,
                &keys,
                &want,
                a.num("pushed-at")?,
                a.num("now")?,
                &|n| approval::used_elsewhere(&repo_comments, &bot, pr, n),
            )?;
            println!("{id}");
        }
        "tcb" => {
            usage(a.only(&["repo"], 0))?;
            let repo = Path::new(a.get_or("repo", "."));
            let modes = ["check", "explain", "zoo"]
                .iter()
                .filter(|m| a.flags.iter().any(|f| f == *m))
                .count();
            if modes > 1 {
                return Err(Fail::Usage(
                    "--check, --explain and --zoo are exclusive".into(),
                ));
            }
            let table = a.flags.iter().any(|f| f == "table");
            if table && !a.flags.iter().any(|f| f == "zoo") {
                return Err(Fail::Usage("--table goes with --zoo".into()));
            }
            let tree = tcb::Tree::load(repo)?;
            if a.flags.iter().any(|f| f == "check") {
                let r = tcb::check(&tree)?;
                for n in &r.notes {
                    println!("::notice title=xtask tcb::{}", truncate(n, 500));
                }
                if !r.errors.is_empty() {
                    let mut errs = r.errors;
                    if errs.len() > 40 {
                        let more = errs.len() - 40;
                        errs.truncate(40);
                        errs.push(format!("... and {more} more"));
                    }
                    return Err(Fail::Check(errs));
                }
                println!("tcb: ok ({} files in {})", r.files, tcb::LOCK);
            } else if a.flags.iter().any(|f| f == "explain") {
                print!("{}", tcb::explain(&tcb::derive(&tree)?));
            } else if a.flags.iter().any(|f| f == "zoo") {
                let missing = if table {
                    tcb::table_missing(&tree)?.into_iter().collect()
                } else {
                    tcb::zoo_missing(&tree)?
                };
                for (dir, meta, patch) in &missing {
                    let d = repo.join(dir);
                    std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
                    write(&d.join("meta.toml").to_string_lossy(), meta)?;
                    write(&d.join("patch.diff").to_string_lossy(), patch)?;
                }
                println!("tcb: wrote {} zoo entr(ies)", missing.len());
            } else {
                let d = tcb::derive(&tree)?;
                let paths = d.files.keys().cloned().collect();
                write(
                    &repo.join(tcb::LOCK).to_string_lossy(),
                    &tcb::format_lock(&paths),
                )?;
                println!("tcb: wrote {} files to {}", d.files.len(), tcb::LOCK);
            }
        }
        "check-ignored" => {
            usage(a.only(&["repo"], 0))?;
            let hits = gitscan::ignored_tracked(a.get_or("repo", "."))?;
            if !hits.is_empty() {
                let mut errs = vec![format!(
                    "R7: {} tracked file(s) are gitignored; remove them from git:",
                    hits.len()
                )];
                errs.extend(
                    hits.iter()
                        .take(50)
                        .map(|h| format!("  {}", truncate(h, 200))),
                );
                return Err(Fail::Check(errs));
            }
            println!("check-ignored: ok");
        }
        "ram-check" => {
            let card_opts = ["approvals", "allowed-signers", "flynn-key-fp", "now"];
            let mut known = vec!["dir", "today", "base-dir"];
            known.extend(card_opts);
            usage(a.only(&known, 0))?;
            let today = a.get("today").map_err(Fail::Usage)?;
            if !ram::is_date(today) {
                return Err(Fail::Usage(format!(
                    "--today: not a date: {}",
                    truncate(today, 40)
                )));
            }
            let head = ram::read_dir(Path::new(a.get("dir").map_err(Fail::Usage)?))?;
            let genesis = a.flags.iter().any(|f| f == "genesis");
            let base = match (a.opts.get("base-dir"), genesis) {
                (Some(d), false) => ram::read_base(Path::new(d))?,
                (None, true) => BTreeMap::new(),
                _ => {
                    return Err(Fail::Usage(
                        "give exactly one of --base-dir DIR (the base tree) or --genesis".into(),
                    ));
                }
            };
            let opts = ram::Options {
                today,
                reverify_all: a.flags.iter().any(|f| f == "reverify-all"),
            };
            // S5: cards are verified only with a pinned grid-approval key
            // (main's allowed_signers and FLYNN_KEY_FP); else none is trusted.
            let given = card_opts
                .iter()
                .filter(|k| a.opts.contains_key(**k))
                .count();
            // approvals/ is append-only against the base tree's approvals/.
            let mut store_errs = vec![];
            let verifier: Box<dyn ram::CardVerifier> = match given {
                0 => Box::new(ram::NoVerifierYet),
                4 => {
                    let store = ramcard::read_store(Path::new(a.get("approvals")?))?;
                    let base_store = match a.opts.get("base-dir") {
                        Some(d) => ramcard::read_store(&Path::new(d).join(ramcard::STORE))?,
                        None => BTreeMap::new(),
                    };
                    store_errs = ramcard::append_only(&store, &base_store);
                    let allowed =
                        flynn::signers::AllowedSigners::parse(&read(a.get("allowed-signers")?)?)?;
                    let fp = a.get("flynn-key-fp")?;
                    match flynn::approval::verify::PinnedKeys::from_allowed_signers(&allowed, fp) {
                        Ok(keys) => {
                            println!("ram-check: cards are verified as grid-approval/1 envelopes");
                            Box::new(ramcard::EnvelopeVerifier::new(keys, store, a.num("now")?))
                        }
                        Err(e) => {
                            println!(
                                "ram-check: no pinned grid-approval key ({e}); no card is trusted"
                            );
                            Box::new(ram::NoVerifierYet)
                        }
                    }
                }
                _ => {
                    return Err(Fail::Usage(
                        "give all of --approvals, --allowed-signers, --flynn-key-fp and --now, or none"
                            .into(),
                    ));
                }
            };
            let rep = ram::check(&head, &base, opts, verifier.as_ref());
            for line in ram::notices(&rep) {
                println!("{line}");
            }
            let mut errs: Vec<String> = rep.findings.iter().map(|f| f.to_string()).collect();
            errs.extend(store_errs);
            if !errs.is_empty() {
                return Err(Fail::Check(errs));
            }
            println!(
                "ram-check: ok ({} records, {} deferred)",
                rep.records,
                rep.deferred.len()
            );
        }
        "ram-seal" => {
            usage(a.only(&["dir", "draft", "today", "dry-run"], 0))?;
            let today = a.get("today").map_err(Fail::Usage)?;
            if !ram::is_date(today) {
                return Err(Fail::Usage(format!(
                    "--today: not a date: {}",
                    truncate(today, 40)
                )));
            }
            let dir = Path::new(a.get("dir").map_err(Fail::Usage)?);
            let draft = read(a.get("draft").map_err(Fail::Usage)?)?;
            let existing = ram::read_dir(dir)?;
            let files = ram_seal::seal(&existing, &draft, today).map_err(Fail::Check)?;
            if a.get_or("dry-run", "false") != "true" {
                for (name, bytes) in &files {
                    let path = dir.join(name);
                    if name == ram::HEAD {
                        // The one file every append rewrites.
                        std::fs::write(&path, bytes)
                            .map_err(|e| format!("{}: {e}", path.display()))?;
                        continue;
                    }
                    use std::io::Write;
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    f.write_all(bytes.as_bytes())
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                }
            }
            println!(
                "ram-seal: ok ({} records)",
                files.iter().filter(|f| f.0 != ram::HEAD).count()
            );
        }
        "ids-lock" => {
            usage(a.only(&["git-dir", "rev", "out"], 0))?;
            let s = bans::load(a.get("git-dir")?, a.sha("rev")?.as_str())?;
            let (tags, bad) = tracer::collect(&s.scan.tests);
            if !bad.is_empty() {
                return Err(Fail::Check(bad));
            }
            write(a.get("out")?, &tracer::format_lock(&tags))?;
            println!("ids-lock: {} tag(s)", tags.len());
        }
        "ids-check" => {
            let known = [
                "git-dir",
                "rev",
                "work",
                "list",
                "junit",
                "product-list",
                "product-junit",
                "product-inspect",
            ];
            usage(a.only(&known, 0))?;
            let (git_dir, rev) = (a.get("git-dir")?, a.sha("rev")?);
            // ram/ and the committed lock are read from the commit, as data,
            // like the source (never from a path in a checkout).
            let work = Path::new(a.get("work")?);
            gitscan::export_tree(git_dir, rev.as_str(), &["ram", tracer::LOCK], work)?;
            let ram_dir = if work.join("ram").is_dir() {
                ram::read_dir(&work.join("ram"))?
            } else {
                BTreeMap::new()
            };
            let committed = std::fs::read_to_string(work.join(tracer::LOCK)).ok();
            // The IDs must be sound before tags are judged against them.
            let opts = ram::Options {
                today: "9999-12-31",
                reverify_all: false,
            };
            let ram_rep = ram::check(&ram_dir, &BTreeMap::new(), opts, &ram::NoVerifierYet);
            let unclean = tracer::ram_errors(&ram_rep);
            if !unclean.is_empty() {
                return Err(Fail::Check(unclean));
            }
            let items = ram_rep.items;
            // The evidence is read as check-tests reads it: each workspace's
            // results count for its own packages only.
            let evidence = read_test_evidence(a.get("list")?, a.get("junit")?);
            let (product_evidence, tripwire) =
                match (a.opts.get("product-list"), a.opts.get("product-junit")) {
                    (Some(l), Some(j)) => read_product_evidence(l, j),
                    (None, None) => (evidence::ProductEvidence::Absent, vec![]),
                    _ => {
                        return Err(Fail::Usage(
                            "--product-list and --product-junit go together".into(),
                        ));
                    }
                };
            let mut errs = tripwire;
            let gate_results = match evidence {
                Ok(t) => t,
                Err(e) => {
                    errs.push(format!("test evidence unusable: {e}"));
                    vec![]
                }
            };
            let head = bans::load(git_dir, rev.as_str())?;
            let product_packages = product_package_names(&head.scan.packages);
            let product_binaries = product_binary_ids(&head.scan.binaries, &product_packages);
            let (results, e) = evidence::match_workspaces(
                &gate_results,
                evidence::ProductCheck {
                    tree: evidence::product_tree_at(git_dir, rev.as_str())?,
                    packages: &product_packages,
                    demanded: false,
                    evidence: product_evidence,
                    inspection: a
                        .opts
                        .get("product-inspect")
                        .map_or(evidence::Inspection::Absent, |f| read_inspection(f)),
                    metadata: evidence::Metadata::Absent, // not demanded here
                    expected: &product_binaries,
                },
            );
            errs.extend(e);
            let (tags, bad) = tracer::collect(&head.scan.tests);
            let rep = tracer::check(&tags, &bad, &items, &results);
            errs.extend(tracer::lock_errors(committed.as_deref(), &tags));
            errs.extend(rep.errors);
            if !errs.is_empty() {
                return Err(Fail::Check(errs));
            }
            println!(
                "ids-check: ok ({} tag(s), all linked to tests that ran and passed)",
                rep.linked.len()
            );
        }
        "lora-verify" => {
            usage(a.only(&["cert", "pubkey-pin", "ram-dir", "prev-cert"], 0))?;
            let prev = lora::parse_prev(
                a.get("prev-cert").map_err(Fail::Usage)?,
                a.flags.iter().any(|f| f == "genesis"),
            )
            .map_err(Fail::Usage)?;
            let rep = lora::run(
                a.get("cert").map_err(Fail::Usage)?,
                a.get("pubkey-pin").map_err(Fail::Usage)?,
                a.get("ram-dir").map_err(Fail::Usage)?,
                prev,
            )?;
            if !rep.findings.is_empty() {
                return Err(Fail::Check(rep.finding_lines()));
            }
            if !rep.undisposed.is_empty() {
                return Err(Fail::Watch(rep.undisposed_lines()));
            }
            println!(
                "lora-verify: ok ({} utterances, {} ideas, {} suggestions, signer {})",
                rep.leaves, rep.ideas, rep.suggests, rep.signer
            );
        }
        "check-tests" => {
            let known = [
                "list",
                "junit",
                "git-dir",
                "base",
                "head",
                "mutants",
                "mutants-shards",
                "packages",
                "product-list",
                "product-junit",
                "product-inspect",
                "product-metadata",
            ];
            usage(a.only(&known, 0))?;
            // Unusable evidence is reported, not returned early: the source
            // checks below still run, so every reason shows.
            let evidence = read_test_evidence(a.get("list")?, a.get("junit")?);
            // D-147: the product workspace's report, when the run made one.
            let (product_evidence, tripwire) =
                match (a.opts.get("product-list"), a.opts.get("product-junit")) {
                    (Some(l), Some(j)) => read_product_evidence(l, j),
                    (None, None) => (evidence::ProductEvidence::Absent, vec![]),
                    _ => {
                        return Err(Fail::Usage(
                            "--product-list and --product-junit go together".into(),
                        ));
                    }
                };
            let (tests, mut errs) = match evidence {
                Ok(t) => {
                    let e = evidence::check_all_passed(&t).err().unwrap_or_default();
                    (t, e)
                }
                Err(e) => (vec![], vec![format!("test evidence unusable: {e}")]),
            };
            errs.extend(tripwire);
            // Source state (bans.rs): main's and the PR's trees, read from git as data.
            let git_dir = a.get("git-dir")?;
            let base = bans::load(git_dir, a.sha("base")?.as_str())?;
            let head = match bans::load(git_dir, a.sha("head")?.as_str()) {
                Ok(h) => h,
                Err(e) => {
                    errs.push(e);
                    return Err(Fail::Check(errs));
                }
            };
            let packages: Option<std::collections::BTreeSet<String>> = a
                .opts
                .get("packages")
                .map(|p| p.split(',').map(str::to_string).collect());
            // D-147: each workspace's results count for its own packages only.
            let product_packages = product_package_names(&head.scan.packages);
            let product_binaries = product_binary_ids(&head.scan.binaries, &product_packages);
            let product_tree = match evidence::product_tree_at(git_dir, a.sha("head")?.as_str()) {
                Ok(t) => t,
                Err(e) => {
                    errs.push(e);
                    return Err(Fail::Check(errs));
                }
            };
            let (tests, e) = evidence::match_workspaces(
                &tests,
                evidence::ProductCheck {
                    tree: product_tree,
                    packages: &product_packages,
                    demanded: product_in_scope(packages.as_ref(), &product_packages),
                    evidence: product_evidence,
                    inspection: a
                        .opts
                        .get("product-inspect")
                        .map_or(evidence::Inspection::Absent, |f| read_inspection(f)),
                    metadata: a
                        .opts
                        .get("product-metadata")
                        .map_or(evidence::Metadata::Absent, |f| {
                            read_metadata(f, &head.tree, &product_packages)
                        }),
                    expected: &product_binaries,
                },
            );
            errs.extend(e);
            let no_mutants = a.flags.iter().any(|f| f == "no-mutants");
            if no_mutants
                && (a.opts.contains_key("mutants") || a.opts.contains_key("mutants-shards"))
            {
                return Err(Fail::Usage(
                    "--no-mutants excludes --mutants and --mutants-shards".into(),
                ));
            }
            let mdir = a.opts.get("mutants").map(Path::new);
            let shards: usize = match a.opts.get("mutants-shards") {
                Some(_) => a.num("mutants-shards")?,
                None => 1,
            };
            // D-104: the mutation plan is always against the merge base.
            let mb = if no_mutants {
                None
            } else {
                bans::merge_base_side(git_dir, a.sha("base")?.as_str(), a.sha("head")?.as_str())?.1
            };
            let mutants = if no_mutants {
                bans::Mutants::Nightly
            } else {
                bans::Mutants::Evidence {
                    plan_base: mb.as_ref().unwrap_or(&base),
                    dir: mdir,
                    shards,
                }
            };
            let o = bans::check(&base, &head, &tests, packages.as_ref(), mutants)?;
            for n in &o.notes {
                println!("check-tests: {n}");
            }
            errs.extend(o.errors);
            if !errs.is_empty() {
                return Err(Fail::Check(errs));
            }
            println!("check-tests: {} tests passed", tests.len());
        }
        "inventory" => {
            usage(a.only(&["git-dir", "rev", "tests-out", "escapes-out"], 0))?;
            let s = bans::load(a.get("git-dir")?, a.sha("rev")?.as_str())?;
            write(a.get("tests-out")?, &inventory::format_lock(&s.scan.tests))?;
            write(
                a.get("escapes-out")?,
                &escapes::format_lock(&s.scan.hatches),
            )?;
            println!(
                "inventory: {} test(s), {} escape hatch(es)",
                s.scan.tests.len(),
                s.scan.hatches.len()
            );
        }
        "mutants-lock" => {
            usage(a.only(
                &["git-dir", "rev", "mutants", "shards", "out", "unviable-out"],
                0,
            ))?;
            let (gd, rev, dir) = (a.get("git-dir")?, a.sha("rev")?, a.get("mutants")?);
            // D-150: --product reads the product run (`mutants-product*`) and
            // writes the product locks' format (keys prefixed, product header).
            let l = if a.flags.iter().any(|f| f == "product") {
                mutprod::locks(gd, rev.as_str(), Path::new(dir), a.num("shards")?)?
            } else {
                bans::mutants_lock(gd, rev.as_str(), Path::new(dir), a.num("shards")?)?
            };
            write(a.get("out")?, &l.missed)?;
            write(a.get("unviable-out")?, &l.unviable)?;
            println!(
                "mutants-lock: {} missed, {} unviable of {} mutants tested",
                l.n_missed, l.n_unviable, l.tested
            );
        }
        "mutants-plan" => {
            usage(a.only(&["git-dir", "base", "head", "out-dir"], 0))?;
            let (git_dir, base_sha, head_sha) = (a.get("git-dir")?, a.sha("base")?, a.sha("head")?);
            let base = bans::load(git_dir, base_sha.as_str())?;
            let head = bans::load(git_dir, head_sha.as_str())?;
            // D-104: plan against the merge base, so tests changed in one
            // commit and code in another are judged together; main's later
            // changes are not the PR's.
            let mb = bans::merge_base_side(git_dir, base_sha.as_str(), head_sha.as_str())?;
            let (mb_id, mbs) = (mb.0, mb.1.as_ref().unwrap_or(&base));
            let p = mutants::plan(&mbs.tree, &head.tree, &mbs.scan, &head.scan);
            mutants::write_plan(&p, Path::new(a.get("out-dir")?))?;
            write(
                &format!("{}/merge-base.txt", a.get("out-dir")?),
                &format!("{mb_id}\n"),
            )?;
            println!("mutants-plan: runs [{}]", p.runs().join(", "));
        }
        "export-tree" => {
            usage(a.only(&["git-dir", "rev", "paths", "out"], 0))?;
            let rev = a.sha("rev")?;
            let paths: Vec<&str> = a.get("paths")?.split_whitespace().collect();
            if paths.is_empty() {
                return Err(Fail::Usage("--paths is empty".into()));
            }
            let n = gitscan::export_tree(
                a.get("git-dir")?,
                rev.as_str(),
                &paths,
                Path::new(a.get("out")?),
            )?;
            println!(
                "export-tree: {n} file(s) under {} at {rev}",
                paths.join(", ")
            );
        }
        "check-diff" => {
            usage(a.only(&["git-dir", "base", "head", "json-out"], 0))?;
            let base = a.get("base")?;
            if base != gitscan::EMPTY_TREE {
                Sha::parse(base)?;
            }
            let head = a.sha("head")?;
            let findings = cheats::check_diff(a.get("git-dir")?, base, head.as_str())?;
            if let Some(p) = a.opts.get("json-out") {
                let v = serde_json::json!({
                    "ok": findings.is_empty(),
                    "count": findings.len(),
                    "findings": findings,
                });
                write(p, &format!("{v}\n"))?;
            }
            if !findings.is_empty() {
                return Err(Fail::Check(
                    findings
                        .iter()
                        .map(|f| {
                            format!(
                                "{}: {}:{}: {}",
                                f.rule,
                                truncate(&f.path, 200),
                                f.line,
                                f.detail
                            )
                        })
                        .collect(),
                ));
            }
            println!("check-diff: ok (no secrets, stubs or weakened assertions)");
        }
        "canaries" => {
            usage(a.only(&["xtask", "privacy-gate", "privacy-dir", "work"], 0))?;
            let tools = canaries::Tools {
                xtask: a.get("xtask")?,
                privacy_gate: a.get("privacy-gate")?,
            };
            let outcomes = canaries::run(
                &tools,
                Path::new(a.get("privacy-dir")?),
                Path::new(a.get("work")?),
            )?;
            println!("{}", canaries::table(&outcomes));
            let bad: Vec<String> = outcomes
                .iter()
                .filter(|o| !o.ok)
                .map(|o| {
                    if o.control {
                        format!(
                            "gate broken: {} flagged a clean control ({}): {}",
                            o.checker, o.name, o.why
                        )
                    } else {
                        format!(
                            "gate blind: {} did not catch the {} canary: {}",
                            o.checker, o.name, o.why
                        )
                    }
                })
                .collect();
            if !bad.is_empty() {
                return Err(Fail::Check(bad));
            }
            println!(
                "canaries: all {} canaries caught, all controls clean",
                outcomes.iter().filter(|o| !o.control).count()
            );
        }
        "sealed-run" => {
            usage(a.only(
                &[
                    "nextest",
                    "image",
                    "room",
                    "src",
                    "target",
                    "target-src",
                    "meta",
                    "work",
                    "out",
                    "pass-env",
                    "baseline",
                ],
                0,
            ))?;
            let names = sealed::parse_pass_env(a.get_or("pass-env", ""))?;
            let mut pass_env = vec![];
            for n in names {
                let v = std::env::var(&n)
                    .map_err(|_| format!("{}: --pass-env {n} is not set", sealed::RULE))?;
                pass_env.push((n, v));
            }
            let xtask = std::env::current_exe()
                .map_err(|e| format!("{}: current_exe: {e}", sealed::RULE))?;
            let target = a.get("target")?.to_string();
            let o = sealed::RunOpts {
                docker: "docker".into(),
                nextest: a.get("nextest")?.into(),
                xtask: xtask.to_str().unwrap_or_default().to_string(),
                image: a.get("image")?.to_string(),
                room: a.get("room")?.to_string(),
                src: a.get("src")?.to_string(),
                target_src: a.get_or("target-src", &target).to_string(),
                target,
                meta: a.get("meta")?.into(),
                work: a.get("work")?.into(),
                out: a.get("out")?.into(),
                pass_env,
                workspace: sealed_workspace(&a.flags),
                baseline: a.opts.get("baseline").map(Into::into),
            };
            match sealed::sealed_run(&o) {
                Ok(notes) => notes.iter().for_each(|n| println!("{n}")),
                Err(errs) => return Err(Fail::Check(errs)),
            }
        }
        "inspect-programs" => {
            usage(a.only(&["baseline", "tree"], a.positional.len().max(1)))?;
            let allow = match a.opts.get("tree") {
                Some(t) => progcheck::read_allow(Path::new(t))?,
                None => progcheck::Allow::default(),
            };
            let programs: Vec<(String, String)> = a
                .positional
                .iter()
                .map(|f| (f.clone(), f.clone()))
                .collect();
            let r = progcheck::inspect(Path::new(a.get("baseline")?), &allow, &programs)?;
            let errs: Vec<String> = r
                .programs
                .iter()
                .flat_map(|p| {
                    p.refusals
                        .iter()
                        .map(move |w| format!("{}: {}: {w}", progcheck::RULE, p.binary_id))
                })
                .collect();
            println!(
                "inspect-programs: {} program(s) read in {} ms",
                r.programs.len(),
                r.millis
            );
            if !errs.is_empty() {
                return Err(Fail::Check(errs));
            }
        }
        "product-results" => {
            usage(a.only(&["list", "junit"], 0))?;
            let (ev, errs) = read_product_evidence(a.get("list")?, a.get("junit")?);
            match ev {
                evidence::ProductEvidence::Results(t) => {
                    for r in &t {
                        println!("{} {} {:?}", r.binary, r.name, r.status);
                    }
                }
                evidence::ProductEvidence::Absent => return Err("no product report".into()),
                evidence::ProductEvidence::Unusable(e) => return Err(e.into()),
            }
            if !errs.is_empty() {
                return Err(Fail::Check(errs));
            }
        }
        "mutants-run" => {
            usage(a.only(
                &[
                    "cargo-mutants",
                    "image",
                    "src",
                    "scratch",
                    "state",
                    "registry",
                    "git",
                    "name",
                    "toolchain",
                    "work",
                    "out",
                    "plan",
                    "full",
                    "jobs",
                    "memory",
                    "pass-env",
                ],
                0,
            ))?;
            let product = a.flags.iter().any(|f| f == "product");
            let runs = match (a.opts.get("plan"), a.opts.get("full"), product) {
                (Some(p), None, false) => mutrun::plan_runs(std::path::Path::new(p))?,
                (None, Some(k), false) => mutrun::full_run(k)?,
                (None, Some(k), true) => mutrun::product_run(k)?,
                _ => {
                    return Err(Fail::Usage(
                        "give exactly one of --plan, --full (--product only with --full)".into(),
                    ));
                }
            };
            let names = sealed::parse_pass_env(a.get_or("pass-env", ""))?;
            let mut pass_env = vec![];
            for n in &names {
                let v = std::env::var(n)
                    .map_err(|_| format!("{}: --pass-env {n} is not set", mutrun::RULE))?;
                pass_env.push((n.clone(), v));
            }
            let cpus = std::thread::available_parallelism().map_or(1, usize::from);
            let jobs: usize = match a.opts.get("jobs") {
                Some(_) => a.num("jobs")?,
                None => mutrun::default_jobs(cpus),
            };
            let conf = mutrun::Conf {
                image: a.get("image")?.to_string(),
                src: a.get("src")?.to_string(),
                scratch: a.get("scratch")?.to_string(),
                state: a.get("state")?.to_string(),
                registry: a.get("registry")?.to_string(),
                git: a.get("git")?.to_string(),
                name: a.get("name")?.to_string(),
                toolchain: a.get("toolchain")?.to_string(),
                memory: a.get_or("memory", "6g").to_string(),
                cpus,
                pass: names,
            };
            let o = mutrun::RunOpts {
                cargo_mutants: a.get("cargo-mutants")?.into(),
                xtask: std::env::current_exe()
                    .map_err(|e| format!("{}: current_exe: {e}", mutrun::RULE))?,
                conf,
                work: a.get("work")?.into(),
                out: a.get("out")?.into(),
                runs,
                jobs,
                pass_env,
            };
            match mutrun::mutants_run(&o) {
                Ok(notes) => notes.iter().for_each(|n| println!("{n}")),
                Err(errs) => return Err(Fail::Check(errs)),
            }
        }
        "derezz-plan" => {
            usage(a.only(
                &["graphql", "now", "max-age-days", "delete-out", "stale-out"],
                0,
            ))?;
            let now = util::parse_utc(a.get("now")?)?;
            let days: i64 = a.num("max-age-days")?;
            let (del, stale) =
                github::derezz_plan(&read_json(a.get("graphql")?)?, now, days * 86_400)?;
            let lines = |v: &[String]| v.iter().map(|b| format!("{b}\n")).collect::<String>();
            write(a.get("delete-out")?, &lines(&del))?;
            write(a.get("stale-out")?, &lines(&stale))?;
            println!(
                "derezz-plan: {} to delete, {} stale remaining",
                del.len(),
                stale.len()
            );
        }
        "vet-store" => {
            usage(a.only(&["base", "src", "product-root", "out", "summary"], 0))?;
            let log = vet_store::run(
                &vet_store::Opts {
                    base: Path::new(a.get("base")?),
                    src: Path::new(a.get("src")?),
                    product_root: a.get("product-root")?,
                    out: Path::new(a.get("out")?),
                    summary: Path::new(a.get("summary")?),
                },
                &vet_store::random_token()?,
            )?;
            print!("{log}");
        }
        _ => return Err(Fail::Usage(format!("unknown command {cmd:?}"))),
    }
    Ok(())
}

fn main() -> ExitCode {
    // cargo-mutants calls `$CARGO`: mutants-run points it at a symlink named
    // `cargo` to this binary (the sealed mutants path's shim).
    let argv0 = std::env::args().next().unwrap_or_default();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if std::path::Path::new(&argv0).file_name() == Some(std::ffi::OsStr::new("cargo")) {
        return ExitCode::from(mutrun::mutants_cargo(&argv));
    }
    let Some((cmd, rest)) = argv.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if cmd == "mutants-cargo" {
        // cargo's own arguments follow: no option parsing.
        return ExitCode::from(mutrun::mutants_cargo(rest));
    }
    if cmd == "room-exec" {
        // nextest appends the test binary and its own flags: no option parsing.
        return match sealed::room_exec(rest) {
            Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
            Err(e) => {
                eprintln!("xtask room-exec: {e}");
                ExitCode::from(125)
            }
        };
    }
    match run(cmd, rest) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Usage(m)) => {
            eprintln!("xtask {cmd}: {m}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Check(errs)) => {
            // `::error::` lines become annotations; messages are already
            // sanitized of control characters where they carry untrusted text.
            for e in &errs {
                println!("{}", error_line(cmd, e));
            }
            ExitCode::from(1)
        }
        Err(Fail::Watch(lines)) => {
            for l in &lines {
                println!("::warning title=xtask {cmd}::{}", truncate(l, 500));
            }
            ExitCode::from(3)
        }
    }
}

/// One workspace's tests-run evidence: nextest's list plus the JUnit report
/// (absent: nothing ran), combined per test.
fn read_test_evidence(list: &str, junit: &str) -> Result<Vec<evidence::TestResult>, String> {
    let l = evidence::parse_nextest_list(&read(list)?)?;
    let j = if Path::new(junit).exists() {
        evidence::parse_junit(&read(junit)?)?
    } else {
        BTreeMap::new()
    };
    evidence::combine(&l, &j)
}

/// D-147: the product workspace's evidence. Neither file there: the run made
/// no product report. Either one there: it must be usable. D-157: a passed
/// test whose captured output lacks libtest's own success line is not
/// passed; the second value names each.
fn read_product_evidence(list: &str, junit: &str) -> (evidence::ProductEvidence, Vec<String>) {
    if !Path::new(list).exists() && !Path::new(junit).exists() {
        return (evidence::ProductEvidence::Absent, vec![]);
    }
    let outputs = if Path::new(junit).exists() {
        read(junit).and_then(|x| evidence::parse_junit_outputs(&x))
    } else {
        Ok(BTreeMap::new())
    };
    match read_test_evidence(list, junit).and_then(|t| Ok((t, outputs?))) {
        Ok((mut t, o)) => {
            let errs = evidence::libtest_tripwire(&mut t, &o);
            (evidence::ProductEvidence::Results(t), errs)
        }
        Err(e) => (evidence::ProductEvidence::Unusable(e), vec![]),
    }
}

/// D-156: the product programs' inspection report; absent when the file is.
fn read_inspection(path: &str) -> evidence::Inspection {
    if !Path::new(path).exists() {
        return evidence::Inspection::Absent;
    }
    match read(path).and_then(|t| {
        serde_json::from_str::<progcheck::Report>(&t).map_err(|e| format!("{path}: bad JSON: {e}"))
    }) {
        Ok(r) => evidence::Inspection::Report(r),
        Err(e) => evidence::Inspection::Unusable(e),
    }
}

/// The product's `cargo metadata` with resolve data, read against the
/// judged tree's test-attribute list; absent when the file is.
fn read_metadata(
    path: &str,
    tree: &rustsrc::Tree,
    product: &std::collections::BTreeSet<String>,
) -> evidence::Metadata {
    use rustsrc::testattr;
    if !Path::new(path).exists() {
        return evidence::Metadata::Absent;
    }
    // A tree with product packages and no usable list fails the scan
    // before this is read; an empty list binds only the compiler's names.
    let allow = tree
        .get(testattr::LIST)
        .and_then(|t| testattr::Allow::parse(t).ok())
        .unwrap_or_default();
    match read(path).and_then(|t| {
        testattr::check_metadata(&allow, &t, product).map_err(|e| format!("{path}: {e}"))
    }) {
        Ok(bad) => evidence::Metadata::Checked(bad),
        Err(e) => evidence::Metadata::Unusable(e),
    }
}

/// D-147: names of the packages under the product root.
fn product_package_names(packages: &[rustsrc::Package]) -> std::collections::BTreeSet<String> {
    packages
        .iter()
        .filter(|p| flynn::protected::in_product(&p.dir))
        .map(|p| p.name.clone())
        .collect()
}

/// D-156: every nextest binary id of a product package's lib, bin and
/// integration-test targets (`pkg`, `pkg::bin/name`, `pkg::test-name`), with
/// or without tests in it: nextest builds and lists a test program for each,
/// so a target without tests must still be in the inspection.
fn product_binary_ids(
    binaries: &std::collections::BTreeSet<String>,
    product: &std::collections::BTreeSet<String>,
) -> std::collections::BTreeSet<String> {
    binaries
        .iter()
        .filter(|b| product.contains(b.split("::").next().unwrap_or(b)))
        .cloned()
        .collect()
}

/// D-147: product evidence is required when the check covers the whole tree
/// (no `--packages`) or names a product package.
fn product_in_scope(
    scope: Option<&std::collections::BTreeSet<String>>,
    product: &std::collections::BTreeSet<String>,
) -> bool {
    scope.is_none_or(|s| !s.is_disjoint(product))
}

/// D-147: which workspace a `sealed-run` tests: the product's with
/// `--product`, else the gate's.
fn sealed_workspace(flags: &[String]) -> sealed::Workspace {
    if flags.iter().any(|f| f == "product") {
        sealed::Workspace::Product
    } else {
        sealed::Workspace::Gate
    }
}

/// A stable rule id: lowercase kebab-case, at most 40 bytes.
fn is_rule_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// One annotation line: `::error title=xtask <cmd>::<rule>: <message>`.
/// Every line carries a stable rule id (review-2 J-12.b): the message's own
/// leading `<rule>: `, else the command name (a check with one reason).
/// RINZLER's `expect_rule` matches this id exactly.
fn error_line(cmd: &str, e: &str) -> String {
    let e = truncate(e, 500);
    match e.split_once(": ") {
        Some((id, _)) if is_rule_id(id) => format!("::error title=xtask {cmd}::{e}"),
        _ => format!("::error title=xtask {cmd}::{cmd}: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn args_parse_options_flags_positional() {
        let a = Args::parse(
            &v(&["b.json", "--sha", "x", "--privacy-unavailable"]),
            &["privacy-unavailable"],
        )
        .unwrap();
        assert_eq!(a.positional, vec!["b.json"]);
        assert_eq!(a.get("sha"), Ok("x"));
        assert_eq!(a.flags, vec!["privacy-unavailable"]);
        assert!(a.only(&["sha"], 1).is_ok());
        assert!(a.only(&[], 1).is_err());
        assert!(a.only(&["sha"], 0).is_err());
    }

    #[test]
    fn args_reject_missing_value_and_duplicates() {
        assert!(Args::parse(&v(&["--sha"]), &[]).is_err());
        assert!(Args::parse(&v(&["--sha", "a", "--sha", "b"]), &[]).is_err());
    }

    #[test]
    fn unknown_command_is_usage_error() {
        assert!(matches!(run("nope", &[]), Err(Fail::Usage(_))));
    }

    #[test]
    fn every_error_line_carries_a_rule_id() {
        assert_eq!(
            error_line("check-tests", "mutants-missing: no list"),
            "::error title=xtask check-tests::mutants-missing: no list"
        );
        // No id of its own: the command name is the rule.
        assert_eq!(
            error_line("guard-check", "PR changes 1 path(s): no card"),
            "::error title=xtask guard-check::guard-check: PR changes 1 path(s): no card"
        );
        // The no-card refusal carries its own stable id.
        assert_eq!(
            error_line(
                "guard-check",
                &format!(
                    "{}: PR changes 1 gate-protected path(s)",
                    guard::NO_GUARD_CARD
                )
            ),
            "::error title=xtask guard-check::no-guard-card: PR changes 1 gate-protected path(s)"
        );
        assert_eq!(
            error_line("check-tests", "locks/tests.lock:3: bad"),
            "::error title=xtask check-tests::check-tests: locks/tests.lock:3: bad"
        );
        assert!(!is_rule_id("Mutants") && !is_rule_id("-x") && !is_rule_id(""));
        assert!(is_rule_id("include-own-source"));
    }

    /// D-147: `sealed-run --product` tests the product workspace, and
    /// nothing else does.
    #[test]
    fn sealed_run_picks_its_workspace_from_the_product_flag() {
        assert_eq!(sealed_workspace(&v(&[])), sealed::Workspace::Gate);
        assert_eq!(
            sealed_workspace(&v(&["no-mutants", "products"])),
            sealed::Workspace::Gate
        );
        assert_eq!(
            sealed_workspace(&v(&["x", "product"])),
            sealed::Workspace::Product
        );
    }

    /// D-147: the product packages are the ones under the product root
    /// (exact first path component), by name.
    #[test]
    fn product_packages_are_the_ones_under_the_product_root() {
        let root = flynn::protected::PRODUCT_ROOT;
        let pkg = |name: &str, dir: String| rustsrc::Package {
            name: name.into(),
            dir,
        };
        let all = [
            pkg("gate", "crates/gate".into()),
            pkg("prod", format!("{root}/crates/prod")),
            pkg(
                "fixture",
                format!("crates/gate/tests/fixtures/x/{root}/crates/f"),
            ),
            pkg("lookalike", format!("{root}-x/crates/l")),
            pkg("other", format!("{root}/other")),
        ];
        let names: Vec<String> = product_package_names(&all).into_iter().collect();
        assert_eq!(names, ["other", "prod"]);
        assert!(product_package_names(&all[..1]).is_empty());
    }

    /// D-156: the expected product test programs are every product target
    /// the scan knows, tests or not, and nothing of the gate.
    #[test]
    fn product_binary_ids_are_every_product_target() {
        let set = |xs: &[&str]| -> std::collections::BTreeSet<String> {
            xs.iter().map(|s| s.to_string()).collect()
        };
        let all = set(&[
            "gate",
            "gate::bin/g",
            "prod",
            "prod::bin/tool",
            "prod::it",
            "prod-two",
            "prod-two::bin/x",
        ]);
        let got: Vec<String> = product_binary_ids(&all, &set(&["prod"]))
            .into_iter()
            .collect();
        assert_eq!(got, ["prod", "prod::bin/tool", "prod::it"]);
        let got: Vec<String> = product_binary_ids(&all, &set(&["prod", "prod-two"]))
            .into_iter()
            .collect();
        assert_eq!(
            got,
            [
                "prod",
                "prod-two",
                "prod-two::bin/x",
                "prod::bin/tool",
                "prod::it"
            ]
        );
        assert!(product_binary_ids(&all, &set(&[])).is_empty());
        assert!(product_binary_ids(&set(&[]), &set(&["prod"])).is_empty());
    }

    /// D-147: product evidence is demanded for the whole tree, or when the
    /// scope names a product package.
    #[test]
    fn product_evidence_is_in_scope_for_the_whole_tree_or_a_product_package() {
        let set = |xs: &[&str]| -> std::collections::BTreeSet<String> {
            xs.iter().map(|s| s.to_string()).collect()
        };
        let product = set(&["prod"]);
        assert!(product_in_scope(None, &product));
        assert!(product_in_scope(None, &set(&[])));
        assert!(product_in_scope(Some(&set(&["gate", "prod"])), &product));
        assert!(!product_in_scope(Some(&set(&["gate"])), &product));
        assert!(!product_in_scope(Some(&set(&[])), &product));
        assert!(!product_in_scope(Some(&set(&["gate"])), &set(&[])));
    }

    /// D-147: no product report at all is "absent"; one file of the two is a
    /// report that must be usable. D-157: a pass needs libtest's own line.
    #[test]
    fn product_evidence_is_absent_only_when_neither_file_exists() {
        use evidence::{ProductEvidence, TestResult, TestStatus};
        let d = flynn_testkit::tempdir("xt-product-evidence");
        let f = |n: &str| d.join(n).to_str().unwrap().to_string();
        let list = r#"{"rust-suites":{"prod":{"status":"listed","testcases":{"t::p":{"ignored":false,"filter-match":{"status":"matches"}}}}}}"#;
        let line = "running 1 test\ntest t::p ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        let junit = format!(
            r#"<testsuites><testcase name="t::p" classname="prod"><system-out>{line}</system-out></testcase></testsuites>"#
        );
        let read_ev = || read_product_evidence(&f("list.json"), &f("junit.xml"));
        assert_eq!(read_ev(), (ProductEvidence::Absent, vec![]));
        // Only the JUnit file: a report without its list.
        std::fs::write(d.join("junit.xml"), &junit).unwrap();
        assert_eq!(
            read_ev(),
            (
                ProductEvidence::Unusable(format!(
                    "{}: No such file or directory (os error 2)",
                    f("list.json")
                )),
                vec![]
            )
        );
        // Both: the combined results.
        std::fs::write(d.join("list.json"), list).unwrap();
        let result = |status| TestResult {
            binary: "prod".into(),
            name: "t::p".into(),
            status,
        };
        assert_eq!(
            read_ev(),
            (
                ProductEvidence::Results(vec![result(TestStatus::Passed)]),
                vec![]
            )
        );
        assert_eq!(
            read_test_evidence(&f("list.json"), &f("junit.xml")),
            Ok(vec![result(TestStatus::Passed)])
        );
        // D-157: a pass by exit status alone is not a pass.
        std::fs::write(
            d.join("junit.xml"),
            r#"<testsuites><testcase name="t::p" classname="prod"><system-out>running 1 test
</system-out></testcase></testsuites>"#,
        )
        .unwrap();
        assert_eq!(
            read_ev(),
            (
                ProductEvidence::Results(vec![result(TestStatus::Failed)]),
                vec!["product-libtest-line: prod t::p: passed by its exit status, but its captured output does not end with libtest's own success line (D-157)".to_string()]
            )
        );
        // A JUnit file whose outputs do not parse.
        std::fs::write(
            d.join("junit.xml"),
            "<testsuites><testcase name=\"t::p\" classname=\"prod\"/></x>",
        )
        .unwrap();
        assert!(matches!(read_ev(), (ProductEvidence::Unusable(_), e) if e.is_empty()));
        // Only the list: listed, never run.
        std::fs::remove_file(d.join("junit.xml")).unwrap();
        assert_eq!(
            read_ev(),
            (
                ProductEvidence::Results(vec![result(TestStatus::NotRun)]),
                vec![]
            )
        );
        // A list that does not parse.
        std::fs::write(d.join("list.json"), "{").unwrap();
        assert_eq!(
            read_ev(),
            (
                ProductEvidence::Unusable(format!(
                    "nextest list: bad JSON: {}",
                    serde_json::from_str::<serde_json::Value>("{").unwrap_err()
                )),
                vec![]
            )
        );
        assert!(read_test_evidence(&f("list.json"), &f("junit.xml")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn check_failure_on_bad_sha() {
        let r = run("pushed-at", &v(&["--runs", "/nonexistent", "--sha", "zz"]));
        assert!(matches!(r, Err(Fail::Check(_))));
    }
}
