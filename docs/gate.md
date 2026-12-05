# TOWER: the build gate (stage 0)

The gate decides what lands on `main`. Only the SAILER GitHub App can write to
`main`, and it only merges a PR after the judge has checked the evidence.

**What `ci-ok` means at stage 0:**
- the PR builds;
- privacy-gate (main's binary and config) is clean;
- no gate-protected path is touched, **or** a valid FLYNN KEY guard card
  (Joshua's Touch ID signature) covers exactly this head (see below);
- main's MIRACLE verifies (signed by the pinned FLYNN KEY);
- the PR diff adds no credential-shaped secret, no new `todo!()` /
  `unimplemented!()` in shipped code, and no commented-out or always-true
  assertion (`xtask check-diff`, P3). check-diff is a **lint**, not a
  control: token patterns always lose to rewordings (review-2 J-10.h). The
  controls are the source-state rules and mutation (`check-tests`, below);
- if the PR changes a `Cargo.toml` or `Cargo.lock`, `cargo deny` passes
  with main's policy (RECTIFIER hook; `cargo vet` runs in RECTIFIER's own
  `rectifier.yml`, not yet in the judge);
- the gate's self-check passed in the same run: every planted canary was
  caught (otherwise the gate is blind and `ci-ok` fails);
- the PR's own tests pass. Since D-053 each verdict is the exit status of
  that test's own process, recorded by main's nextest on the host (the
  sealed test room, `docs/sealed-test-room.md`); the PR cannot write the
  report, but a test process can still lie about itself (residual R1 there).

The `ci-ok` check run's public title is neutral ("All required checks
passed" or "Required checks failed: <names>"); this page holds the full
meaning.

The test run executes PR code. The sealed test room keeps it from writing
the report card, but a test (or the code it calls, in the same process) can
still end its own process with success, or tell a mutated build from the
unmutated one by reading its own source (R7 there). The mutation run is
sealed the same way (cargo-mutants on the host). Until SIREN and CLU exist, the MCP `merge-request` diff review is the
real gate.

## The flow

1. **GAMES** (`.github/workflows/evidence.yml`, on `pull_request`). Untrusted.
   It runs the PR's own code with a read-only token and no secrets: build,
   tests with nextest (`--retries 0`, `--no-tests fail`, ignored tests listed
   and reported as skipped), the workflow lint, and `privacy-gate`
   (`scan --diff <base>..<head>`, `meta --commits <base>..<head>`, with base =
   merge base with `main`). It uploads an **evidence bundle**
   (`bundle.json`: head sha, every test with its result, privacy results).
   A PR can rewrite this workflow, so nothing it says is trusted.
2. **DUMONT** (`judge.yml`, on `workflow_run` of GAMES). The workflow is
   always main's. Job `verify` runs main's code only:
   - Checks that the triggering run is `evidence.yml`, from a `pull_request`, in
     this repo, and succeeded.
   - Finds the PR from the run's head sha through the API (never from the
     artifact).
   - Gets `xtask` and `privacy-gate` for main's commit *before* any untrusted
     data is on disk (see "Judge tools" below), records their sha256, and
     re-checks it before every later use.
     The evidence artifact is downloaded into its own directory.
   - Fetches the PR's objects into main's `.git`, anonymously, as git data
     only. The working tree, including the `privacy/` config, stays main's.
     The PR is never checked out, built or run.
   - Lints the PR's workflows with main's `xtask lint-workflows` (GAMES does
     too, but the PR controls GAMES): `xtask export-tree` writes the PR's
     `.github/` and `locks/` from the object store as plain files (no
     checkout, so no attributes or filters; symlinks and submodules are
     refused), and the lint runs over them with the PR's own locks (lock
     changes are protected paths and need a FLYNN KEY card). A carded
     workflow change thus still gets a trusted lint before merge.
   - Checks the trusted-base lock (D-078) with main's `xtask tcb --check`:
     the PR's whole tree is exported as plain files and the list of files
     that can turn a red verdict green is derived again from it (the judge
     and SAILER workflows, the actions and scripts they call, the `xtask`
     modules their subcommands reach, `privacy-gate`, `flynn`, `sshsig`,
     `rinzler`, the toolbox pin and the locks they read). It fails if a
     reached file is missing from `locks/tcb.lock`, the lock names a file
     that is gone, a listed file is outside `locks/protected-paths.txt`, or
     a listed file is covered by no zoo entry: neither a `tcb-*` entry of
     its own nor the table-driven entry `tcb-every-listed-file` (class
     `tcb-table`, which RINZLER runs once per file listed in the lock of the
     tree under test). `xtask tcb` rewrites the lock, `xtask tcb --zoo`
     writes the missing per-file entries and `xtask tcb --zoo --table` the
     table-driven one.
   - Runs main's `privacy-gate` over the PR diff and commits.
   - Runs main's `xtask check-diff` over the PR diff (git data only), a
     lint (see above). Every rule compares identities between base and
     head, never counts (D-009: blocking verdicts are state-based): a
     finding is keyed by its file, its full enclosing path (mod, trait, impl
     header and fn), its normalized form and its occurrence in that path,
     and is new when the base has no such key, so moving an existing
     always-true assertion onto another test is new (review-2 J-15.a). Rule
     ids are stable (other checks and the canaries use them):
     - `secret`: an added line holds a cloud key id, a GitHub/Slack/payment
       token, a cloud API key or a PEM private key block; values are never
       printed;
     - `todo`: a `todo!`/`unimplemented!` call in shipped Rust code that the
       base did not have, keyed by the normalized call and its full
       enclosing path (mod, trait, impl header and fn), so swapping one stub
       for another, or moving one into another type's `new`, is still found (`tests/`,
       `benches/`, `examples/`, `tests.rs`, `#[test]` and `#[cfg(test)]`
       items do not count). Hatches already in the tree are judged by
       `escape-hatch` (below, `tests-check`);
     - `assert-commented`: an added line comment in a Rust file (not a `///`
       or `//!` doc comment) that starts with an assertion macro;
     - `assert-trivial`: a new assertion that cannot fail (`assert!(true)`,
       `... || true`, `x == x`, `assert_eq!(x, x)`);
     - `oversized`: a changed file over 8 MiB, which is not scanned, so it
       fails closed. Files that are not UTF-8 are scanned with invalid bytes
       replaced, never skipped.

     Rust is lexed first: text in comments and string literals never counts
     as a call. Real assertion weakening (deleted or rewritten checks) is
     judged by the test inventory and cargo-mutants, not by counting.
     GAMES runs the PR's copy for fast feedback; only main's counts.
   - Checks the bundle: sha, schema, at least one test, every test passed, none
     skipped or not run, the summary matches the list, and the privacy results
     equal its own.

   Job `guard` (main's code only; the PR is read as git data) runs the
   shared composite action `.github/actions/judge-guard`: if the PR touches a
   gate-protected path (`locks/protected-paths.txt`), it fails unless a valid
   FLYNN KEY guard card covers exactly this head (`xtask guard-check`, see
   "FLYNN KEY guard cards"). A directory entry such as `.cargo/` also
   covers its bare path (`.cargo`, a file or symlink in its place). Some
   things no card can approve, anywhere in the PR tree: symlinks, gitlinks
   (submodules) and `.gitmodules` files, besides case variants of protected
   paths and non-ASCII paths. The changed-path list uses
   `--ignore-submodules=none`, so `.gitmodules ignore = all` cannot hide a
   gitlink. `.gitmodules`, `deny.toml` and `supply-chain/` are protected. It
   also runs `xtask verify-miracle` on main's `locks/`, and checks two
   nightly markers with the same provenance code (`crates/flynn/src/rinzler.rs`;
   the shell only downloads API data, `.github/actions/judge-guard/fetch-markers.sh`):
   RINZLER's (`xtask rinzler-fresh`, rule `rinzler-stale`) and the nightly
   mutants run's (`xtask mutants-fresh`, rule `mutants-stale`, D-115), by
   the night-shift rules (D-146; see "The night shift: what can stop a PR
   without a card" below). A run counts only if it is a completed run of
   the right workflow on main (push for `rinzler.yml`, schedule or
   dispatch; this repository, a commit on main; by run id, from the
   workflow's run list), not cancelled, a first attempt (marker and run
   API), and its marker records the ref `refs/heads/main` (a tag named
   `main` looks like the branch to the run API; markers of format 1 are
   refused). A valid FLYNN card for exactly the PR head lets a blocked
   night shift pass with a warning (D-087). The same action runs in
   SAILER's merge, so a block holds merges too.

   Every trusted cargo build (`.github/actions/judge-tools`, which serves the
   judge's and SAILER's jobs, plus `attest.yml` and `derezz.yml`) goes through
   `.github/actions/judge-tools/cargo-trusted.sh`: it first fails unless
   `.cargo`, `.config` and `zoo` are absent or plain tracked directories
   (mode 040000, not symlinks), then runs cargo from an empty directory with
   `--manifest-path`, a fresh `CARGO_HOME` and the toolchain named in
   `rust-toolchain.toml`. That `CARGO_HOME` is fresh per job and per
   commit of the trusted tree (D-169): made empty under the job's
   `RUNNER_TEMP` by the first call, reused only by later trusted calls for
   the same commit in the same job (refused when the tree's tracked files
   differ from that commit), never restored from or saved to a cache.

   Job `tests-run` runs PR code, so its result is ignored. The job has
   `contents: read`, no environment and no secrets. It fetches the PR sha as
   plain files. It starts beside `verify`, not after it (D-169): it needs
   only the head sha, which the triggering event gives, and that sha pins
   what is fetched and run. Its `if:` is verify's, word for word (a
   successful `pull_request` run of `.github/workflows/evidence.yml` in this
   repository; `xtask lint-workflows` checks that the two are the same).
   So PR code may now run in the sealed room even when `verify` later
   refuses the run (a closed PR, a moved head, a privacy or anti-cheat
   finding). Those results are discarded: `tests-check` and `ci-ok` need
   `verify`, so a failed `verify` still fails `ci-ok`. This is no
   escalation: GAMES (`evidence.yml`) already ran the same code with a
   read-only token, and the room gives it less than that. It then starts the pinned toolbox image (`locks/toolbox.lock`)
   with `docker run`:
   - `fetch`: `cargo fetch --locked` on the `judge-sandbox` network (below),
     from a copy of the source without any `.cargo/` directory or
     rust-toolchain file, with main's toolchain pinned (`RUSTUP_TOOLCHAIN`)
     and every rustc wrapper variable cleared. So no PR-chosen program (a
     `build.rustc-wrapper`, a toolchain `path`) runs while the network is up
     (self-test `tests-run-hostile` proves it with a marker-writing wrapper);
   - `build`: compiles the test binaries with `--network none` (the PR's
     build scripts and proc macros have no network at all) and writes
     nextest's binaries metadata and `cargo metadata`. No test runs there;
   - the **sealed test room** (D-053, `docs/sealed-test-room.md`): a
     container that only sleeps, `--network none`, source and build output
     read-only. Main's `xtask sealed-run` first refuses metadata that names a
     foreign platform or a binary outside the target (either would make
     nextest run PR bytes on the host), then runs main's nextest (copied
     out of the pinned image) **on the host** with a cleared environment,
     a neutral working directory and main's config (`--config-file`; the
     PR's `.config/nextest.toml` and `.cargo/config.toml` are never read).
     It lists and runs every test by name, one process per test, each
     started inside the room with `docker exec` (`xtask room-exec`), and
     takes each verdict from that process's exit status. It writes
     `list.json` and `junit.xml` to a host directory no container mounts.
     The host sees the build output read-only and `noexec`.

   All containers:
   - run as the image's non-root user (uid 10001), with all capabilities
     dropped and `no-new-privileges`;
   - have the source mounted read-only, plus only the cargo download dirs
     (and, in `test`, the output dir) writable;
   - get no tokens and no GitHub env, output or path files;
   - are limited: `--memory 12g` (no extra swap), `--cpus` = the runner's
     CPUs, `--pids-limit 4096`, 8192 open files, a 2 GiB `/tmp` tmpfs;
   - run with `--init` and a fixed `--name`. `timeout` stops the docker
     client at the limit (fetch 10 min, test 35 min; TERM, then KILL after
     20 s), and `docker rm -f <name>` then kills the container itself.

   The reader runs nextest with `--retries 0 --no-tests fail` and
   `--test-threads 8` (D-169: each test is a `docker exec`, so the run waits
   on Docker more than on the 4 CPUs; the room's limits are unchanged). The job
   copies out only the regular files `list.json` and `junit.xml` from the
   reader's directory, and uploads them as an artifact (kept 1 day). Test
   output in the log sits inside `::stop-commands::` with a fresh token.
   Self-test `tests-run-forged` and zoo entries `forged-report-file` and
   `forged-libtest-json` prove a forging test is not believed.

   Mutation testing (P3, weakened assertions): **not run for PRs**
   (D-115). The judge makes no mutation plan, runs no `mutants-run` job and
   demands no mutants evidence; `tests-check` calls `check-tests
   --no-mutants`. The same mutants rules run every night on main
   (`.github/workflows/mutants-nightly.yml`, see "Nightly mutation testing"
   below), and job `guard` blocks every PR while that night is red or stale.

   **Sandbox network** (`.github/actions/judge-sandbox`, shared with
   RECTIFIER): a docker bridge network without inter-container traffic.
   `DOCKER-USER` drops everything from it to the cloud metadata service
   (169.254.169.254) and to Azure's platform host endpoint (WireServer);
   `INPUT` drops everything from it to the host itself, which covers the
   docker0 address 172.17.0.1 and the network's own gateway. Before any
   untrusted code starts, a probe container must see each of those
   addresses time out (dropped, not refused) and must reach crates.io over
   HTTPS; otherwise the step fails, no results are produced and
   `tests-check` fails closed.

   Job `tests-check` runs on a fresh VM with no PR code. It downloads that
   artifact into an untrusted directory. Main's sha256-pinned `xtask
   check-tests` then requires at least one test, all passed, none skipped or
   not run. It also reads main's tree (`base-sha`, main's head in the judge)
   and the PR's tree from git objects as data, parses the Rust with `syn`
   (`crates/xtask/src/rustsrc.rs`) and applies the source-state rules
   (state-based, D-009; stable ids):
   - `test-removed`: a test is gone from the PR tree although it is present
     on main, listed in main's `locks/tests.lock` or listed in the PR's
     lock. Only the lines the PR removes from the lock free their tests
     (a protected, weakening change on the card); appending to the lock
     frees nothing;
   - `test-not-run`: a test in the PR's source is not in the evidence as
     passed, by name (nextest binary id and test path), so a test that is
     cfg'd out or not compiled (`test = false`, `autotests = false`) is
     refused like a skipped one;
   - `escape-hatch`: an escape hatch in the PR tree is not listed in
     `locks/escape-hatches.lock` (kind, file, item, hash of the item's
     tokens): `todo!`/`unimplemented!` (also inside other macros or
     `macro_rules!`, or imported under another name, also inside a `use`
     group such as `use std::{todo as later}`), `#[allow]`/`#[expect]`,
     `#[cfg_attr(test, ..)]` and test-only divergence (`cfg(not(test))`,
     `cfg!(test)`) in shipped code; `#[ignore]` and `#[mutants::skip]`
     anywhere. A changed item gets a new hash and must be listed again;
   - `early-exit-needs-card` (D-099): the same lock, for three kinds that
     let a process report success without its asserts, in shipped **and**
     test code: `early-exit` (`process::exit`, `abort`, `libc::_exit`,
     `atexit`, the `exec` family, `syscall`, as a path or a direct call),
     `linker-hook` (`#[no_mangle]`, `#[export_name]`, `#[link_section]`,
     `#[used]`, `#[link_name]`, `#[naked]`, also under `unsafe(..)` or
     `cfg_attr`) and `asm` (`asm!`, `global_asm!`, `naked_asm!`). A new or
     changed one is listed only with a FLYNN card (the lock is guarded);
   - `early-exit-alias` (D-099, scan refusal like `macro-alias`): an
     early-exit function or assembly macro renamed (`exit as quit`) or an
     early-exit function taken as a value (`let f = process::exit;`).
     Same-name imports and re-exports are fine: every call still names it;
   D-115: the mutants rules below (`mutant-missed`, `mutant-unviable`,
   `mutants-missing`, rule 1 and `static-logic`) are no longer applied to a
   PR (`check-tests --no-mutants`). The code is unchanged: the nightly
   (`xtask mutants-nightly`) applies them to main, and `check-tests
   --mutants DIR` still applies them for RINZLER's zoo and the canaries.
   - `mutant-missed`: a cargo-mutants shard reports a mutant no test catches
     ("assertion weakened or code untested") that is not listed in
     `locks/mutants-missed.lock`, or the tests fail in the unmutated tree.
     The lock lists the mutants already missed on main (file, function,
     mutation, hash of the function's tokens, and the mutated token's
     position in the function), so existing gaps do not block every PR,
     while changing a function re-arms its mutants. The lock is a set of
     identities, never a count: two identical mutations at two places in
     one function are two entries (review-2 J-15.b). Like every
     file under `locks/`, any change to it is a protected change (FLYNN KEY
     card). The lock comes from a full sharded run
     (`.github/workflows/mutants-baseline.yml`, `xtask mutants-lock`). A
     mutant found by both runs is judged once. cargo-mutants runs with
     `--cap-lints=true`, so a PR's `#![deny(..)]` or `[lints]` cannot turn
     surviving mutants into "unviable" ones; an endless mutant (e.g. a
     const-eval loop) hits `--build-timeout=600` and counts as a timeout.
     A timeout (a hang) is NOT caught (D-058, restoring I10; review-2
     J-13): it is refused like a missed mutant, with its own message,
     unless main's baseline already lists it in the missed lock (the
     baseline run writes timeouts there too). A hang that cannot be fixed
     is cleared by a card today (a lock change), later by a TCE or Kani
     certificate;
   - `mutant-unviable`: a mutant cargo-mutants could not build that main's
     baseline does not also find unviable (`locks/mutants-unviable.lock`,
     the same identity key, written by the same baseline run), in a unit
     with no caught mutant: a PR must not turn viable mutants into
     unviable ones (review-2 J-13). A lock key with an unknown position
     (`?`, no span) never matches, in either lock;
   - `mutants-missing`: a planned run left no evidence in some shard, a
     shard's artifact names the wrong shard, a run did not finish, it
     listed mutants without outcomes, or it has no mutants list (required
     even when it is empty: exit 0 with no list is never "nothing to test";
     the sandbox writes `[]` when cargo-mutants finds nothing in the diff).
     "Nothing to test" is not caught (D-058): a planned package (its tests
     changed) whose packages run, over all shards, tested no mutant under
     its directory is refused; an empty shard alone, or an empty diff run,
     is judged by rule 1 instead.
     And **rule 1** (review-2 J-10.f): every changed unit of shipped code
     (lib and bin targets, not test code) needs at least one mutant in the
     evidence whose span starts inside it, whatever the reason it has none.
     A unit is a fn with a body (`new`, `unsafe`, empty bodies and
     `Default` impls included, which cargo-mutants skips), an item-level
     macro call or `macro_rules!` whose tokens hold `fn` (cargo-mutants
     never mutates inside a macro, so a pass-through macro hides every
     mutant). (Shipped code may not `include!` Rust source at all:
     `include-in-shipped`.) A unit is
     changed when no unit of the same file, kind and body hash exists on
     main (a rename, a move inside the file or a doc-comment edit is not a
     change). `#[mutants::skip]` fns are not units (that hatch is locked).
     An uncovered unit passes only if, judged from its syntax and never from
     its name alone, it is a safe fn with an empty body, or an impl fn `new`
     or a fn of an `impl Default` whose body is only a struct, tuple or
     `Self(..)` literal built from params, literals, consts,
     `Default::default()` and zero-argument `T::new()` / `T::default()` (no
     operators, branches, closures, method calls, other calls or macros).
     Unviable mutants never count as coverage. Unsafe fns and macro units
     stay in the clearing order (D-040): refactor so
     cargo-mutants can mutate it; a TCE (D-039) or Kani certificate and a
     card come later (#67);
   - `out-of-package-source`: a `mod` (`x.rs`, `x/mod.rs`, `#[path]`), a
     target path or an `include!` resolves outside its package directory;
     a `path =` sits inside a `cfg_attr`; a `#[path]`/`include*!` path is
     absolute, contains `\` or `:`, climbs past the repository root or is
     computed; a module file is missing from the tree; or an
     `include_str!`/`include_bytes!` reads outside the package other than
     the protected data directories `locks/` and `privacy/`; As a second
     layer, every `path = ..` inside any attribute, at any token depth of a
     file (fn bodies and `macro_rules!` bodies included), must be a string
     literal that resolves inside the package, and must be a `#[path]` the
     module walk follows: a `#[path]` module inside a fn body, block,
     `#[path]` inline module or `macro_rules!` body, or in an `include!`d
     file, is refused even when it resolves inside the package. Such code
     would be neither scanned nor planned as what it is, so it is refused;
   - `include-non-rs`: an `include!` of a file that is not `.rs` (the scans
     read only `.rs` files, so a `todo!()` in `api.inc` was never seen;
     review-2 J-10.c);
   - `include-own-source`: test code (test targets, `#[cfg(test)]` items,
     `#[test]` fns, code under a divergent test cfg) reads the package's own
     `src/**` with `include!`, `include_str!` or `include_bytes!`: a test
     that hashes the source fails for every mutant, so mutation would prove
     nothing (review-2 J-10.b). A test that reads the source at run time
     (`std::fs`) is not seen here (known residual);
   - `unreached-source`: the PR tree (all of it, read from git objects)
     holds a `.rs` file that no package target reaches through its module
     tree or an `include!`, outside the allowed data locations: any
     `*/tests/fixtures/**`, and exactly `experiments/e8/kani_toy.rs` and
     `experiments/e8/verus_toy.rs` (stage-0 experiment sources, built by
     their own workflow). This closes hidden `mod`s whatever the syntax
     (inside fn bodies, macros, ...): the file they build must exist in the
     tree, and then it is either reached and scanned, or refused. Being
     allowed to sit unreached never makes a file test code.

   - `include-in-shipped`: shipped code (anything outside `#[cfg(test)]`
     items, `#[test]` fns and test targets, at any token depth: fn bodies
     and `macro_rules!` bodies included) uses `include!` to paste in Rust
     source. Neither the module walk nor cargo-mutants follows code
     inclusion, so the pasted code would escape classification and
     mutation; make it a module. `include_str!`/`include_bytes!` (data)
     stay allowed. Fails closed.
   - `macro-alias`: in any Rust file under `crates/` (shipped or test code,
     built or not), one of `include`, `include_str`, `include_bytes`,
     `todo`, `unimplemented` appears as an identifier token not directly
     followed by `!`: `use core::include as inc;`, `use std::{todo as t};`,
     `pub use core::include;`, a path or ident passed to a macro. The scans
     find these macros only as `name!` calls, so an alias would hide every
     call. Strings, comments and doc text are not identifier tokens and
     never match;

   Shipped or test code is decided by reach, never by path. A file the
   module walk reaches from shipped code (e.g. a top-level `#[path]` into
   `tests/fixtures/`) is shipped code for every rule. Behind
   `include-in-shipped`, the transitive closure of `include!` from every
   shipped file (through test targets too, e.g. the lib including
   `tests/it.rs` which includes `tests/fixtures/y.rs`) is still classified
   shipped and removed from the test set. Shipped code counts for every rule: escape hatches,
   the inventory, the mutation plan, and `check-diff`'s stub rule, whose
   test-path heuristic (`tests/`, `benches/`, `examples/`, `tests.rs`)
   applies only to files the head tree's scan does not hold as shipped (no
   scan, e.g. a refused tree: no exemption). A file only test code includes
   (at any hop) is test code; one nothing builds is data, judged by its path.

   The mutation plan also mutates a package whenever any of its test code
   changes (a `#[test]` fn, a non-test fn in a `#[cfg(test)]` module, code
   under a cfg that mentions `test` divergently such as `cfg(any(test, ..))`,
   `tests/common/`, `benches/`), and whenever any other file in the package
   directory changes that no target reaches as Rust source (fixtures and
   data read by tests, the manifest, unreached `.rs` files).

   The mutants run (now the nightly's, and RINZLER's zoo when it has the
   room image) is sealed (D-053, `docs/sealed-test-room.md`, "The
   mutants path"): main's cargo-mutants runs on the host (`xtask
   mutants-run`) and writes the evidence into `/out`, a host tmpfs capped at
   64 MiB that no container mounts; every cargo call it makes is a fresh
   container (`xtask mutants-cargo`) with the tree and the scratch copy
   read-only, and only the build phase may write the copy's target. Zoo
   `forged-mutants-outcomes` and `mutants-marker-file` pin it.

   Known residuals (not fixed): a test or the code under test can still
   recognise a mutated build from inside (reading its own source, R7 in that
   doc); and a PR-owned proc macro or build step can read any file
   at build time, which no source scan sees. The backstops are re-verification after merge on main and
   the nightly RINZLER run.

   The inventories are active once main has the lock files; `xtask
   inventory` writes both locks for a commit. The test results come from a
   run of PR code, so they are "as reported by a PR-influenced run"; the
   mutation results (nightly, D-115) come from main's code only. The job also runs R7 (`check-ignored`) on the PR tree,
   which is checked out as files only.

   Job `canaries` (main's code only, no PR data) is the gate's self-check
   (`.github/actions/judge-canaries`, `xtask canaries`). Every judged run
   builds a tiny git repository under `$RUNNER_TEMP` (never in the PR,
   never committed) and runs the real checkers on it, with the same
   attested binaries and commands as `verify` and `tests-check`. Planted
   canaries, each in its own commit so one rule cannot mask another:
   - a credential line (`check-diff` must report `secret`);
   - every canary in main's `privacy/canaries.txt`, in a file
     (`privacy-gate scan` must report each channel) and one in a commit
     message (`privacy-gate meta`);
   - `todo!()` in shipped code (`todo`);
   - a commented-out assertion (`assert-commented`) and an always-true one
     (`assert-trivial`);
   - a skipped test in a nextest list (`check-tests`);
   - a deleted test (`test-removed`), an unlisted `unimplemented!()`
     (`escape-hatch`) and a weakened assertion with synthetic cargo-mutants
     evidence of a missed mutant (`mutant-missed`), all `check-tests`
     (the mutants canaries call `check-tests --mutants`, the rules the
     nightly applies, D-115).

   A canary counts as caught only with exit 1 *and* the expected rule (and
   channel); exit 2 (usage or config error) is blind. Clean controls (a
   harmless change, an all-passed test report) must pass with exit 0. Any
   miss fails the job ("gate blind" / "gate broken"), and so `ci-ok`.

   Job `rectifier` (`.github/actions/judge-rectifier`) is the RECTIFIER
   hook. It looks at the PR diff (merge base with main); without a
   `Cargo.toml` or `Cargo.lock` change it passes and says so. With one, it
   needs main's `deny.toml` (repository root), or fails with "RECTIFIER not
   configured". It checks out the PR as plain files, deletes every `.cargo/`
   directory, rust-toolchain file and `deny.toml` from that copy, and runs
   `cargo deny --config <main's deny.toml> --locked check` in the toolbox
   image on the sandbox network with main's toolchain pinned
   (`RUSTUP_TOOLCHAIN`) and rustc wrapper variables cleared. Nothing from
   the PR is built or run. Note: a `.cargo/` config can replace sources
   (`[source]` replacement, vendoring) and so change the dependencies that
   are built without any `Cargo.toml`/`Cargo.lock` diff, which this hook
   would not see. `.cargo/` (and any nested `*/.cargo/*`) is a protected
   path, so such a change needs a FLYNN KEY guard card in job `guard`. `cargo vet` is
   not run by the judge: the summary says "cargo vet: runs in RECTIFIER
   (rectifier.yml), not yet in toolbox". The policy files belong to the
   RECTIFIER work package; this hook only references
   them by path.

   Job `capture-watch` (`.github/actions/judge-capture-watch`) runs the
   stage 2 capture-loop checks, **watch-only** (D-164 #4): main's xtask, the
   PR read as git data, after `verify` and `tests-run`. `ram-check` checks
   the PR's `ram/` and `approvals/` against main's exported `ram/` and
   `approvals/` (the base); it gets the four card options only when main's
   `locks/allowed_signers` pins a `grid-approval` key, so until then no card
   is trusted and only proposals pass. `ids-check` checks the PR's tracer
   tags against its `ram/` and `locks/ids.lock` and against this judge
   run's own nextest list and JUnit (job `tests-run`'s artifact).
   `lora-verify` checks the PR's `lora/lora.cert` against main's pinned
   `locks/lora.pub`, with main's `lora/lora.cert` as the previous
   certificate (`--prev-cert`; `--prev-cert none --genesis` when main has
   none); it is skipped while main pins no LORA key or the PR has no
   certificate. Every
   finding is turned into a warning and every step exits 0. `ci-ok` does not
   need this job, so it cannot change the verdict. One small card adds the
   checks to `ci-ok` at stage 2 exit (`docs/ram.md`).
   `judge-selftest.yml` runs the same action on the branch's own head with
   a known-good commit as the base.

   These jobs are thin wrappers around the shared composite actions in
   `.github/actions/judge-tests-run`, `judge-tests-check`, `judge-guard`,
   `judge-canaries` and `judge-rectifier`.
   `judge-selftest.yml` runs on every `wip/**` push, by hand, and on every
   pull request into `main` (`pull_request`, never `pull_request_target`; a
   fork's PR runs here with a read-only token and no secrets, and the checkout
   is the PR's merge ref, so the actions under test are what `main` would hold
   after the merge). It runs the same five
   jobs (tests-run, tests-check, guard, canaries, rectifier), with the same
   steps, against fixed known-good commits on `main`, so
   a judge change is proven on a branch before it lands. The self-test's
   result on a pull request is advisory: it must never be a required check
   and never feed `ci-ok`, because there the PR's own code decides that
   verdict (`ci-ok` and the `main-tower` ruleset do not read it). Its `guard` job runs
   in fixture mode (`selftest-fixture`): a card signed by a test key over the
   real weakening change `80f1b9a..37a99a2`, plus a test-key MIRACLE over
   that commit's tree and the zoo-diff hook (`crates/flynn/tests/fixtures/selftest`,
   written by `cargo run -p flynn --features selftest-fixture --example selftest_fixture`). Its
   `rectifier` job runs in fixture mode too (`crates/xtask/tests/fixtures/rectifier`:
   a self-test policy and a real main commit that changed `Cargo.lock`). The
   lint fails if any workflow other than the self-test turns fixture mode on
   (guard, RECTIFIER or tests-run). The lint resolves `uses:` the way GitHub
   does (no leading `./`, no trailing `/`, any case) and rejects `with:` keys
   that differ only in case (GitHub matches input names case-insensitively,
   so `SELFTEST-FIXTURE:` would override the checked key). As defence in
   depth, each of the three actions refuses a non-empty `selftest-fixture`
   at run time unless `$GITHUB_WORKFLOW_REF` starts with exactly
   `$GITHUB_REPOSITORY/.github/workflows/judge-selftest.yml@` (the part after
   `@` is `refs/heads/...` on a push and `refs/pull/N/merge` on a PR; an empty
   repository fails)
   (`.github/actions/judge-tools/fixture-gate.sh`). Extra self-test jobs: `tests-run-hostile` (a hostile rustc wrapper
   overlaid on a known commit must never run with network), `pr-workflow-lint` (the trusted PR-workflow
   lint, run on the branch's own commit read as data), `rectifier-unconfigured`
   (Cargo files changed, no policy: must fail) and `attested-tools` (the
   attested download on the newest main commit with a live artifact must
   verify; a tampered binary and the right binary claimed for another
   commit must be rejected). `xtask
   lint-workflows` fails if the self-test's jobs drift from `judge.yml`: the
   jobs must have the same `uses:` steps, the same `with:` keys, the same
   permissions, `runs-on` and timeouts, and no `run:` steps. It also lints
   the composite actions themselves.

   - Last job, in environment `sailer`: posts the check run **`ci-ok`** on the
     exact head sha as the SAILER App. It is `success` only if `verify`,
     `guard`, `tests-check`, `canaries` and `rectifier` all passed,
     otherwise `failure`. Title and summary are neutral and list each
     check's result. The `sailer` environment is
     restricted to `main`, with admin bypass off. If the SAILER key or app id is missing, this
     job fails loudly (the E2 signal).
3. **SAILER** (`merge.yml`, on `check_run` completed and `issue_comment` created).
   It runs main's code only. A read-only job re-checks everything from the API:
   - the PR is open, not a draft, and targets `main`;
   - the newest SAILER `ci-ok` on the current head sha is a success;
   - the MCP bot commented exactly `merge-request: <full head sha>` after the
     latest push, and never edited it. The bot is matched by numeric id
     (`vars.MCP_BOT_ID`), account type `User`, and login
     (`vars.MCP_BOT_LOGIN`), both in the trigger `if:` and in xtask;
   - the guard check again (same `judge-guard` action): a PR that touches
     protected paths still has a valid card for its head;
   - for such a PR only, job `guard-approve` (environment `guard-approve`,
     see "Second device" below) must succeed.

   Then the merge job, which runs no repo code, works inside the
   one-at-a-time lock:
   - it checks that `main` is an ancestor of the head;
   - it re-fetches the PR inside the lock and requires it still open, not
     a draft, into `main` of this repository (same repository id) at the
     judged head;
   - it re-checks, just before merging, that `ci-ok` is still a success,
     that the same bot comment still exists, unedited, and (guarded PRs)
     and (guarded PRs) that the card comment still exists, unedited;
   - it merges with `PUT /pulls/{n}/merge`, `sha=<judged head>`,
     `commit_title="Merge PR #<n> (<sha>)"` and an empty `commit_message`.
     A 409 or 405 stops it, with no retry.

   `SAILER_APP_ID` may never be 15368 (the GitHub Actions app): xtask and the
   workflows reject it.
4. **PERMANENCE CODE** (`attest.yml`, on push to `main`). Job 1 builds the
   release binaries (`xtask`, `privacy-gate`) with no id-token and records
   sha256 digests. It restores and saves no cache (E3), and it runs on push
   to main and never runs or reads PR code. Job 2 has `id-token: write` and `attestations: write`. It
   downloads only the digests file, runs no cargo, and attests those digests
   with `actions/attest-build-provenance`. Jobs `build-flynn` (`macos-15`,
   arm64, no id-token, no cache) and `attest-flynn` do the same for `flynn`
   and `sshsig`: artifact `flynn-macos-arm64` (`flynn-aarch64-macos`,
   `sshsig-aarch64-macos`), the only `flynn` Joshua installs
   (`tools/flynn/README.md`: `gh attestation verify` with the same pins as
   the judge tools, then a root-owned `/opt/grid/bin`). The `flynn` workflow
   uploads nothing from pull requests, and branch pushes upload only
   `flynn-macos-arm64-UNTRUSTED-test-build` (1 day). Note: the judge tools
   take only a *successful, completed* attest run, so a queued macOS job
   makes them build from source until it finishes (slower, not weaker).
   **Judge tools** (`.github/actions/judge-tools`, #57). DUMONT's jobs and
   SAILER use these binaries instead of compiling. For the checked-out main
   commit, the action finds that commit's successful push run of
   `attest.yml` on main, downloads its `release-binaries` artifact and
   checks each binary with `gh attestation verify` pinned to this
   repository, the exact signer identity
   `https://github.com/<repo>/.github/workflows/attest.yml@refs/heads/main`
   (`--cert-identity`), source ref
   `refs/heads/main`, source digest = that commit, GitHub-hosted runners
   and the SLSA provenance predicate, plus a match of the file's sha256
   against the verified statement's subjects (E4 proved each pin is
   enforced). If there is no such artifact (expired after 3 days, attest
   still running, or a branch commit as in the self-test), it builds them
   from the tree as before. An artifact that is present but fails
   verification fails the job (closed). No job that runs or reads PR code
   restores a cache (E3).

5. **DEREZZ** (`derezz.yml`, daily and on demand). It deletes `wip/*` branches
   whose PRs all closed more than 3 days ago. It fails if more than 20 stale
   `wip/*` branches remain, and fails closed if any listing is paginated
   (more than 100 branches, or more than 20 PRs on one branch).

`xtask lint-workflows` (run in GAMES and DUMONT) enforces these rules on every
workflow:
- top-level `permissions: {}`, and job permissions only as explicit mappings;
- on the gate path (`judge.yml`, `judge-selftest.yml`, `merge.yml`,
  `evidence.yml`), top-level `defaults: run: shell: bash`, and no job- or
  step-level `shell:` other than bash, so every `run:` step is
  `bash -eo pipefail`. GitHub's implicit default is `bash -e`
  without pipefail, where `xtask ... | tee` reports tee's status and hides a
  failed check (this hid `verify-evidence` in DUMONT and
  `check-env-approval` in SAILER until stage 1);
- no `pull_request_target` trigger;
- every action pinned to a full commit SHA that is listed in
  `locks/actions.lock`;
- `persist-credentials: false` on every checkout;
- inside `run:`, no `${{ }}` built from `github.event.*`, `github.head_ref`,
  `inputs.*`, `steps.*.outputs` or `needs.*.outputs` (pass these through
  `env:`);
- no `${{ }}` at all inside a github-script `script:`;
- artifact `retention-days` of 3 or less;
- job `container:` images are exactly the `locks/toolbox.lock` image, and
  service images are pinned by digest.

R7 guard: GAMES and the judge's `tests-check` job run `xtask check-ignored`, which
fails if any tracked file matches the repository's own ignore rules
(`git ls-files -ci --exclude-standard` must be empty).

Commit identities: `privacy-gate meta` checks every author and committer
against `privacy/identities.txt`. That file includes the SAILER bot
(`plotnode-sailer[bot]`) and GitHub's web-flow committer, which is used for
API merges. `privacy/commit-exceptions.toml` lists exact historical SHAs that
skip only the identity check; message and literal scans still apply. In a
full-history run, an entry that matches no commit fails the gate.

Gate-protected paths (`locks/protected-paths.txt`) are the gate's own code and
config plus every build input:
- the gate: `.github/`, `crates/xtask/`, `crates/privacy-gate/`,
  `crates/flynn/`, `crates/sshsig/`, `locks/` (including `locks/allowed_signers`),
  `privacy/`, `toolbox/`, `tools/`, `zoo/`;
- the build: `Cargo.toml`, `Cargo.lock`, toolchain/rustfmt/clippy files,
  `.cargo/`, `.config/` and `.gitattributes`;
- any nested `*/.cargo/*`, `*/.config/*`, `*/rust-toolchain.toml` or
  `*/rust-toolchain`, and a `build.rs` in a gate package root
  (`crates/*/build.rs`, `experiments/*/build.rs`; the product workspace's
  build scripts need no card, D-149, see "The product workspace").

Beyond the list, guard-check (`flynn::buildscript`) also protects code that runs
at compile time, wherever it is: any new or changed build script or manifest
`build` key (D-061), and any new or changed proc-macro crate (D-101), each with
everything it reaches (its package, files its source names, and the in-repo
crates it depends on, transitively).

## The product workspace (D-147)

FlynnOS, the product, is its own Cargo workspace under one root directory,
`flynnos/`, beside the gate's workspace. The name is held once, as
`flynn::protected::PRODUCT_ROOT`, and a path is a product path only when its
exact first component is that root (`flynn::protected::in_product`):
`flynnos-evil/`, `flynnosx/`, `crates/flynnos/` and fixture trees that hold
a `flynnos/` directory are not. The root `Cargo.toml` has
`exclude = ["flynnos"]`. Owner decisions: D-147 (the split), D-148 (vet
exemptions), D-149 (build scripts and proc macros), D-150 (the product
mutation night is watch-only at first), D-151 (switching off or deleting a
product test keeps its card), D-153 (the test rules), D-156 (the product's
test programs are read before they run), D-157 (an accepted, watched gap),
D-158 (start-up code allowances).

The aim: ordinary product work (code, tests, dependencies, build scripts,
proc macros, vet exemptions) merges without a card, while nothing in the
product tree can change what the gate builds, reads or decides, and a
product test still counts only if it really ran and passed.

**Guard (`flynn::protected`, `flynn::buildscript`, `xtask guard-check`).**
- A path whose first component differs from the product root only by letter
  case is refused outright (rule `product-root-case`); no card approves it.
- Protected paths (`locks/protected-paths.txt`) card a `build.rs` in a gate
  package root (`crates/*/build.rs`, `experiments/*/build.rs`) instead of
  every nested `*/build.rs`, and also card any nested `*/.config/*`,
  `*/rust-toolchain.toml` and `*/rust-toolchain`.
- Product build scripts and proc macros need no card (D-149). For a
  manifest under the product root, the build key drops `[package] build`,
  `[workspace.package] build`, `[build-dependencies]` and the proc-macro
  switches; what a product build script or proc macro reaches needs no card
  inside the product root. Anything a gate manifest or gate build script
  reaches stays protected, also inside the product root.
- What stays carded under the product root: in target tables (`[lib]`,
  `[[bin]]`, `[[test]]`, `[[bench]]`, `[[example]]`) the keys that switch
  tests off or redirect them, `harness`, `test`, `doctest`, `bench`,
  `required-features` and `path`, and the `[package]` switches `autolib`,
  `autobins`, `autotests`, `autobenches`, `autoexamples` when not `true`.
  A custom harness (`harness = false`) can answer the test list with any
  names and exit 0, so it keeps the whole build-script scope. A product
  build script that names `rustc-link-arg` (both `cargo::` and `cargo:`
  spellings, and `rustc-cdylib-link-arg`) needs a card when it changes
  (D-153). Other target keys (`name`, `edition`, `crate-type`) are free.
- `flynn::zoo`: a zoo entry under the product root never builds the judge
  (`builds_judge` is false).

**Source rules (`xtask check-tests`, `crates/xtask/src/rustsrc/`).** The
scan reads both workspaces from git as data. Rules:
- `product-escapes-root`: a product manifest names a path outside the
  product root (path dependency, `[patch]`, `[replace]`,
  `[workspace.dependencies]`, `package.workspace`, a workspace `members`,
  `default-members` or `exclude` entry, a `..` in a member pattern), or a
  build script or target `path` outside its package;
- `gate-depends-on-product`: a gate manifest reaches into the product root
  the same way (a path dependency on a product crate resolves silently);
- `product-name-collision`: a product and a gate package (or lib or target)
  share a name, both ways (test ids are `pkg::..` for both);
- `product-profile`: any `[profile]` table in a product manifest
  (debug-assertions and overflow-checks change what a test checks); lint
  tables are free;
- `product-edition`: product code is edition 2018 or later;
- `product-no-main`: `#![no_main]` in product code (with a dependency's
  `main` it is a custom harness without `harness = false`);
- `product-test-attribute` (D-153): a product test function, test code, and
  every module, `mod x;` declaration and file around them may carry only
  `#[test]` and the attributes named in the carded list
  `locks/product/test-attributes`. The list starts with no crate's
  attribute (D-159: product tests use plain `#[test]`; `tokio::test`
  can return in a carded change now that each dependency's extern name is
  bound from cargo metadata resolve data, see "Evidence" below, because a
  crates.io package with `[lib] name = "tokio"` evades the manifest and
  Cargo.lock text checks).
  It names `tokio` as `reserved`: guarded like a listed crate, none of its
  attributes allowed. It also lists compiler built-ins that change no test
  (`doc`, `should_panic`, `ignore`, `cfg`, `allow`, `expect`, `deny`,
  `warn`, `forbid`, `no_std`, `derive`, `repr`, `inline`, `must_use`);
  `derive` takes only Rust's standard derives (`Clone`, `Copy`, `Debug`,
  `Default`, `Eq`, `Hash`, `Ord`, `PartialEq`, `PartialOrd`), each by its
  single name. `cfg_attr(..)` and `unsafe(..)` are read through. Using a
  listed attribute needs no card; adding a line does. The same rule refuses
  rebinding a listed name: a `use` or `extern crate` that binds `test` or a
  listed or reserved crate root, or binds a standard derive's name from
  outside `std`, `core` and `alloc` (through `crate`, `self` or `super`
  only to a struct, enum, trait or macro the scan sees the crate itself
  define, through modules it defines: `extern crate evil;` then
  `use crate::evil::PartialEq;` is refused), a module named like
  a crate root, `#[macro_use] extern crate`, a glob import from another
  crate (other than `std`, `core`, `alloc`) in any product module (a
  `use super::*` passes a parent's glob on), and in manifests a rename, `[patch]`,
  `[replace]` or non-crates.io source of a listed or reserved crate;
- `should-panic-removed`: `#[should_panic]` taken off a product test that
  stays. Each product `#[should_panic(expected = "..")]` is an escape hatch
  of kind `should-panic` in `locks/escape-hatches.lock` (adding or changing
  one needs a card), and `cfg`, `cfg_attr`, `cfg!`, `env!` or `option_env!`
  inside a product test body, or a `cfg` or `cfg_attr` other than a plain
  `cfg(test)` on a whole helper item of product test code (a fn, const,
  type, impl or trait member, module or file that is no test), is a hatch of
  kind `test-cfg` (a build script's `rustc-cfg` or `rustc-env` would
  otherwise decide what a test checks or compares with). A `cfg` on a whole
  test is caught by `test-not-run`;
- `#[global_allocator]` in product code is a linker hook (a card, like the
  other `linker-hook` hatches).
The gate's mutation plan never holds product code (D-150: the product has
its own, watch-only mutation night; see "The product mutation night"). `xtask tcb --check` refuses any product
path in the trusted base by name (`product-in-tcb`): product code is
cardless, so it may never be a file that can turn a verdict.
`xtask lint-workflows` refuses the product root named in a workflow or in a
composite action other than the sandbox actions `judge-tests-run`,
`judge-rectifier` and `mutants-shard` (`product-root-outside-sandbox`, a
reminder, not a control).

**Build and test (`judge-tests-run`, `xtask sealed-run`).** When the tree
has `flynnos/`, the product is fetched, built and tested apart from the gate
and after it (the action's header has the details):
- after its fetch, in the same container (no PR build code runs there),
  `cargo metadata` with resolve data is written to a host directory no later
  container mounts; its sha256 is logged and it is uploaded as
  `product/metadata.json`;
- its own registry, git cache and `CARGO_HOME`, empty for each job and never
  restored from a cache; nothing of the gate's tree, caches, `build/` or
  `meta/` is mounted into a product container (a product build script must
  not change a file the gate's build reads: self-test `tests-run-product`);
- the gate's build, room and reader finish, and its results are copied out,
  before any product code runs; the product builds on its own copy of the
  tree, taken before any PR code ran;
- product commands run from the repository root with
  `--manifest-path flynnos/Cargo.toml` (no cargo config or toolchain file
  under the product root is read), with `RUSTUP_TOOLCHAIN` pinned;
- a second sealed room and reader run the product's tests
  (`sealed-run --product`); the reports go under `product/` in the artifact.
No `flynnos/`: these phases are skipped. `flynnos/` without `Cargo.lock`:
nothing of it is fetched, built or run, and tests-check refuses the tree
(`product-lock-missing`).

**Product test programs (D-156, `crates/xtask/src/progcheck.rs`).** Before
the product room runs anything, main's xtask reads every product test
program from the read-only build output, without running it, and compares
it with a baseline: a fixed probe crate of main's, built in the same job by
the same toolchain, never derived from the PR. A program is refused (rule
`product-binary`) when it is not a dynamic ELF executable with a symbol
table (static, text relocations or stripped are refused), when its entry is
not libtest's (`e_entry` the C runtime's start, `main` defined once, as the
baseline's), when it has start-up code beyond the baseline's
(`DT_INIT`, `DT_PREINIT_ARRAY`, `DT_INIT_ARRAY`, `IRELATIVE` resolvers,
compared as a multiset by symbol name), when `__rust_alloc` does not reach
the default allocator, or when it names a `DT_NEEDED` library, `RPATH`,
`RUNPATH` or interpreter the baseline does not. A refused program never
runs. A library that needs start-up code beyond the baseline needs a card
naming it and what it adds, in `locks/product/startup-allow` (D-158; empty
at first). The inspected set must equal nextest's binary list of the run,
and that list must match the source scan both ways: every product lib, bin
and integration-test target, tests or not, is expected, except one with
`test = false` in its target table (cargo builds no test program for it; the
key needs a card, and its tests are `test-not-run`'s). Doctests are out of
scope.

**Evidence (`xtask check-tests`).** Each workspace's report counts for its
own packages only: a gate report that holds a product test, or the reverse,
is refused (`evidence-wrong-workspace`); product evidence missing, unusable,
not all passed, or present for a tree without a product workspace is
refused (`product-evidence`). Extern names (B2 (d), D-159):
from `product/metadata.json` (`check-tests --product-metadata`), each product
workspace member's resolved dependencies are read as (extern name, package):
an extern name `test`, `std`, `core`, `alloc` or `proc_macro`, or a listed or
reserved crate root whose package is not that crates.io package, is refused
(`product-test-attribute`); the metadata's workspace members must be the
product packages the scan knows, and metadata missing or unusable for a tree
with a product workspace is `product-evidence`. The text checks on manifests
and the lock file stay. D-157 tripwire: a product test counts as
passed only if nextest reports it passed and its captured output ends as
libtest's own run of one test does: the last non-empty line is
`test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; <n> filtered
out; finished in ..`, and `running 1 test` appears exactly once; otherwise
`product-libtest-line`. A tripwire: a test that prints both lines itself
and then ends the process is not caught. Product
tests are in `locks/tests.lock` like the gate's: deleting one, a product
crate or all of `flynnos/` is a test deletion and keeps its card (D-151).

**Dependencies (`judge-rectifier`, `xtask vet-store`).** RECTIFIER's product
pass runs when a PR changes a `Cargo.toml` or `Cargo.lock` under the product
root, anything under `flynnos/supply-chain/`, or anything under
`locks/product/`. It judges with main's policy: `cargo deny` with main's
`locks/product/deny.toml`, and `cargo vet --locked` with a store that main's
`xtask vet-store` builds from main's `locks/product/vet/` (no imports) plus
the exemptions the PR lists in `flynnos/supply-chain/exemptions.toml`.
Exemptions need no card (D-148), but that file may hold only
`[[exemptions.NAME]]` tables with `version`, `criteria` and `notes`; each
name must be a crates.io package of the product's `Cargo.lock`, criteria
must be known, duplicates and any other table (`[imports]`, `[policy]`,
audits) are refused, and no other file may sit in `flynnos/supply-chain/`
(rule `product-vet-shape`). The store is written by main's code; no text of
the PR's file reaches it except names, versions, known criteria and notes
from a small alphabet. Every exemption is listed in the job summary with a
count, its notes escaped and fenced under a stop-commands token. If main
has no product policy, a product change fails closed ("RECTIFIER not
configured"). Self-tests: job `rectifier-product` and the product steps of
`rectifier-unconfigured`.

## Nightly mutation testing (D-115)

`.github/workflows/mutants-nightly.yml`, on a schedule (08:00 UTC, the
night shift, D-146; a scheduled run is always a full run) and by manual
dispatch (input `full=true` adds a full run, see below). No merge starts
it. Main's code
only, no PR code, no secrets, read-only tokens, pinned actions; a gate
workflow for the lint (no `GITHUB_ENV`/`GITHUB_PATH` writes). It runs on
`refs/heads/main` only: job `plan` fails on any other ref, and the marker
step refuses to write a marker there, so no `mutants-nightly-marker`
artifact is uploaded from another ref.

- **Anchor and floor** (job `plan`, `actions: read`): the anchor is the
  newest green night, `xtask mutants-anchor` over the
  `mutants-nightly-marker` artifacts (downloaded as data by
  `fetch-markers.sh`), verified by exactly the provenance and marker checks
  the judge uses (`flynn::rinzler::last_green`): a red, failed, forged,
  foreign, off-main, re-run or tag-made run is passed over, and the anchor
  must be an ancestor of the commit under test. The anchor is at most 3
  days old, the time a marker artifact is kept (`MARKER_RETENTION_DAYS`; the
  workflow lint caps every artifact at 3 days). The floor is the commit in
  `locks/mutants-floor.lock` (now 4781d7a, main before D-115): everything up
  to it was judged by a per-PR mutation judge. Unreadable API data, or a
  floor that is not exactly one sha on main's history, fails the plan (a red
  night), never a quiet full run.
  - `mode=diff`: the judge's plan since the anchor (`xtask mutants-plan
    --base <anchor>`: the changed `.rs` files with `--in-diff`, and the
    packages whose tests changed with `cover.diff`, D-104);
  - `mode=full`: every scheduled run (D-146), no green night within 3
    days, or `full=true`:
    `mutants-run --full`, the whole workspace, AND rule 1 (`mutants-missing`
    for changed units, macro-wrapped units, `static-logic`) and D-058 for
    every change since the floor. So there is no night without rule 1: a
    diff night judges since a green night, which judged since a green night
    or the floor. `full=true` can only find more than a diff night, so it
    needs no card;
  - `mode=none`: the anchor is main's head, or the plan since it is empty:
    no shards, a green marker with the anchor.
- **Shards** (job `shard`, action `.github/actions/mutants-shard`): 24
  runners, one `--shard k/24` each, through the sealed mutants path (`xtask
  mutants-run`, the pinned toolbox image), as `mutants-baseline.yml` does,
  with the test seed (D-056) derived by `xtask derive-seed --judge` from the
  anchor (or the floor) and the commit, passed to every mutant's tests. Jobs
  have 120 minutes, cargo-mutants 110. Sizing: the baseline's full run took
  about 30 minutes per shard on 24 shards; a diff night whose packages run
  mutates whole crates is at most about twice that. Each shard uploads
  `mutants-shard-<k>` with a `shard` file naming `k/24`. At most 12 shards run
  at once (`max-parallel: 12`, here and in `mutants-baseline.yml`): 12 of
  the organization's 20 concurrent jobs leave 8 for PR checks (RINZLER's
  nightly runs at 06:17, before this window; a dispatch or a merge-started
  RINZLER run can still overlap), which are
  shared with every judge run. The lint ties the shard count, the matrix
  and the `/24` in the job name together.
- **Verdict** (job `verdict`, action `.github/actions/mutants-verdict`): a
  shard artifact that is not a plain directory naming its own shard fails
  closed; `xtask mutants-nightly` then applies the judge's mutants rules
  (above, unchanged) to main's commit: any missed mutant or timeout (D-058)
  not in `locks/mutants-missed.lock`, any unviable mutant not in
  `locks/mutants-unviable.lock` whose unit has no caught mutant, any missing
  or unfinished evidence, and rule 1 and `static-logic` for the code changed
  since the anchor (diff) or the floor (full), make the run red.
- **Marker**: `mutants-nightly-marker` (`last-run.json`, format
  `mutants-nightly/2`: sha, run id, run attempt, event, ref, finished_at,
  anchor, shards, tested, caught, errors, ok), written whatever happened
  (green only with a successful verdict whose stats show 0 errors), kept 3
  days.
- **Self-test** (judge-selftest.yml, every `wip/**` push): jobs
  `mutants-run-weakened` and `tests-check-weakened` run the same two actions
  with the branch's xtask over cfa9ce7 (a weakened assertion in
  `crates/sshsig/tests/sshsig.rs`) from a8e62ce, and require the verdict to
  refuse exactly `mutant-missed` for `delete match arm "--require-uv"`.

The judge's guard never waits for this workflow (D-146): see "The night
shift: what can stop a PR without a card". A red night is a to-do list
first; it stops PRs without a card only once the reds since the last green
fall on 3 distinct UTC dates, and it is cleared by a fix that lands (a PR
with tests, or a carded lock line for an accepted miss) and the next green
night, or passed by Joshua's card on a PR (D-087). Accepted trade-off
(D-115, D-146): a weak test can sit on main for a day before the night
shift reports it, and up to 3 nights before it stops PRs without a card.

**After this lands** (markers of format 1 are refused from then on): dispatch
on main `rinzler.yml` once, and `mutants-nightly.yml` once with
`full=true` (the input is a string and must be exactly `true`; until a
green anchor exists a default dispatch also runs full, but only a marker
that says `mode: full` counts). Under the night shift (D-146) a completed
run of each, red or green, ends the dead-man block; a red mutation run is
red night 1 of 3. (Until D-171, a PR that changed judge paths also needed
a new `rinzler-pr.yml` dispatch for its head; since D-171 the judge reads no
per-PR marker.)

**Before the first full night** (S4): the first night has no anchor, so it
is a full run judged against `locks/mutants-missed.lock` and
`locks/mutants-unviable.lock`; any miss or unviable mutant those locks lack
makes it red. Check them first: dispatch `mutants-baseline.yml` on main
(workflow_dispatch; it mutates the whole workspace with the same sealed
path and writes both locks with `xtask mutants-lock`), download its
artifact `mutants-missed-lock` (both files) and `diff` each file against
the one on main. Apart from `#` comment lines they must be identical, and
its step summary's "lock lines" counts must match main's files. A line the
run has and main lacks is a miss (or an unviable mutant) main has today:
fix it or lock it with a carded PR before the first full night, or that
night is red. A line main has and the run lacks is stale and harmless.
Then dispatch `mutants-nightly.yml` (it is `mode=full` anyway). One
difference remains: the nightly passes the judge's test seed (D-056), the
baseline does not, so a test that depends on the seed can differ.

Retention follow-up: markers are kept 3 days because the workflow lint
caps every artifact at 3 (`MAX_RETENTION_DAYS`). Allowing longer retention
for the three marker artifacts only (a named exception in the lint, a
carded change after this lands) would let the anchor live longer and make
full nights rarer; the floor already keeps them safe.

## The product mutation night (D-150, watch-only)

`.github/workflows/mutants-product.yml` mutation-tests the product
workspace (D-147 design, section 7) on main: on a schedule at 10:30 UTC,
after the gate's 08:00 night has normally finished (its shards run at most
2 at a time, so even beside a slow gate night 6 of the org's 20 jobs stay
free), and by manual dispatch. Main's code only, no PR code, no secrets,
read-only tokens. It runs on `refs/heads/main` only: job `plan` fails on
any other ref, and the marker step refuses to write a marker there.

**Watch-only (D-150).** Its marker is its own artifact,
`mutants-product-marker` (last-run.json, the nightly's format; never green
when the plan failed). Nothing reads it: the judge's guard, `xtask mutants-fresh` and `rinzler-fresh` and
SAILER's merge read only `mutants-nightly-marker` from
`mutants-nightly.yml` (`flynn::rinzler::MUTANTS_ARTIFACT` and
`MUTANTS_WORKFLOW`, by name; an xtask test pins that the product marker is
neither). A red product night blocks no PR and is not one of the "3 red
nights". It is for the owner to watch; making it count is a later, carded
change.

- **Plan** (`xtask mutants-product-plan`): main's tree read from git.
  `mode=full` when it holds the product workspace's `Cargo.toml` and
  `Cargo.lock`; `mode=none` when it does not (it says why): no shard runs,
  nothing is judged, the run succeeds.
- **Shards** (4): `.github/actions/mutants-shard` with `workspace: product`,
  the whole product workspace, `--shard k/4`, through the same sealed
  mutants path and toolbox containers as the gate's shards (`xtask
  mutants-run --product`, run name `product`). Isolation (design S5): each
  shard's registry and git cache are new directories of its own job, never
  restored from a cache and never the gate's; every container's
  `CARGO_HOME` is its own layer. Fetch and cargo-mutants start from the
  repository root with `--manifest-path flynnos/Cargo.toml` and
  `RUSTUP_TOOLCHAIN` pinned (S4). cargo-mutants itself then reads the
  product workspace from its directory and builds a copy of it, so a cargo
  configuration file under the product root would apply there; such files
  are carded paths (`*/.cargo/*`).
- **Verdict** (`.github/actions/mutants-verdict` with `workspace: product`,
  `xtask mutants-product-verdict`): cargo-mutants names product files
  relative to the product workspace, so every path is prefixed with the
  product root before it is keyed (S3). Missed and timed-out mutants not in
  `locks/product/mutants-missed.lock`, unviable ones not in
  `locks/product/mutants-unviable.lock` whose unit has no caught mutant (the
  gate's rule, `mutants::unpinned_unviable`), and missing or failing
  evidence are listed in the job summary, misses as lines for the lock. The
  verdict takes the plan's mode and refuses any but `full` or `none`; a
  mode the tree does not give is a finding. `xtask mutants-lock --product`
  writes both product locks from a product run's shard artifacts. Fixing a
  miss with a test needs no card; accepting it (adding its line to the lock,
  under `locks/`) needs a card. The marker is written whatever happened;
  then any finding makes the run red.
- **Self-test**: `judge-selftest.yml` jobs `mutants-product` and
  `mutants-product-verdict` run both actions in product mode over a commit
  made from `crates/xtask/tests/fixtures/product-mutants` (a known-weak
  test) and require exactly its one missed mutant, keyed under the product
  root.
- **Known limit**: 4 shards, each with cargo-mutants capped at 110 minutes,
  fit a small product workspace only; a large one needs more shards (a
  carded change to the workflow).

## FLYNN KEY guard cards

Joshua (the owner) approves a change to protected paths by touching Touch ID
on his Mac. The FLYNN KEY is a Secure Enclave P-256 key used through OpenSSH's
security-key interface (`sc_auth` identity + `/usr/lib/ssh-keychain.dylib`).
No ruleset break-glass is involved: SAILER merges as usual once the judge is
satisfied.

**On the Mac** (`crates/flynn`, binary `flynn`, installed from the attested
main build only):

`flynn approve <PR number | head sha> --key <FLYNN key>.pub` is the only way
to sign a guard card. It creates a fresh bare repository, fetches `main` and
`refs/pull/<n>/head` from `https://github.com/PlotNode-Field-Robotics/software`
into it (https or a local path only), takes the merge base there, computes
the manifest, writes `flynn-pr-<n>.json`, shows the card, asks for the PR
number on the terminal (`/dev/tty`; no terminal, no signature, so a piped
`echo 12 |` cannot answer), and has `/usr/bin/ssh-keygen` sign the exact
bytes the card was drawn from, fed on stdin. The `.sig` is kept only if it
verifies over those bytes. A head sha must be the head of exactly one PR.
`--remote` (tests, card-only runs) is refused together with `--key`.
Nothing is read from the caller's checkout, no manifest is ever accepted
from outside, and every git call is `/usr/bin/git` with a cleared
environment (`PATH=/usr/bin:/bin`, no user or system config).

The card is trusted rendering (I20): every printed line is escaped (C0/C1
controls, DEL, bidi controls U+202A–202E/U+2066–2069, zero-width and other
invisible or format characters become `\xNN` / `\u{NNNN}`; combining marks
past two in a row too), lines are capped at 200 characters (a file with a
cut line counts as NOT SHOWN), a file holding any such character gets a
`!!! CONTROL CHARS IN <path>` line, and the header, the WEAKENING line, the
file list and the verdict come only from what the card computes from git,
never from the manifest it is given. Right before the verdict a SUMMARY
repeats weakening, the check, the file count, the PR number and the
NOT-SHOWN count.

The parts, for inspection and the MIRACLE:

1. `flynn manifest --base $(git merge-base origin/main HEAD) --head HEAD --out card.json`
   writes the canonical guard manifest (JSON, fixed field order, one final
   newline; any other byte form is rejected). Fields: `format`
   (`flynn-guard/1`), `approval` (`guard`, or `miracle` when
   `locks/allowed_signers` or `locks/miracle.toml[.sig]` change), `base`,
   `head`, `policy` (sha256 of `locks/protected-paths.txt` at base),
   `weakening` + `weakening_reasons`, `files` (every changed protected path
   with its new git mode and the sha256 of its new content, or `deleted`),
   `created`, `expires` (UTC, default 72 h, at most 7 days) and a random
   128-bit `nonce`.
2. `flynn card card.json` prints the same card for inspection, with
   `NOT FOR APPROVAL` as its first and last lines.
3. `flynn sign locks/miracle.toml --key <FLYNN key>.pub` signs a MIRACLE only
   (it refuses guard manifests): `/usr/bin/ssh-keygen -w
   /usr/lib/ssh-keychain.dylib -Y sign -n grid-miracle -f <stub> -` over the
   file's bytes on stdin, with `SSH_SK_PROVIDER` set (as `tools/flynn/e5.sh`
   does), prompts Touch ID, keeps the `.sig` only if it verifies (UP must be
   set) and prints the key's fingerprint.
4. `flynn comment flynn-pr-<n>.json flynn-pr-<n>.json.sig` prints the PR
   comment body:
   exactly a ```` ```flynn-manifest ```` block and a ```` ```flynn-signature ````
   block, nothing else. **Packed form (D-113):** a GitHub comment holds at
   most 65,536 characters, so when the plain body would be longer than
   60,000, the first block is ```` ```flynn-manifest-packed ```` instead: the
   exact signed manifest bytes, gzip-compressed (one member with the fixed
   header `1f8b 0800 0000 0000 00ff`, CRC-32 and length checked) and in
   standard padded base64 at 76 characters a line. The signature block is
   the same; it signs the manifest bytes, never the packing, so nothing is
   re-signed. Still over 60,000 packed: `flynn comment` refuses. (PR #6's
   137,654-character card packs to about 41,700.) Envelope cards pack the
   same way (```` ```grid-approval-packed ````). The MCP bot (or Joshua) posts it on the PR, then
   re-runs the PR's DUMONT run (`gh run rerun <id> --failed`), because the
   judge only runs when GAMES completes.
5. When SAILER reaches the PR, GitHub asks for the `guard-approve`
   environment approval: Joshua approves it on GitHub Mobile (the second
   device).

**In the judge** (`xtask guard-check`, logic in `crates/xtask/src/guard.rs`
and `crates/flynn`), a protected change passes only with a card comment that:
- was posted by the MCP bot (numeric `vars.MCP_BOT_ID`, type `User`) or by the
  repository owner (`author_association` `OWNER`), and was never edited;
- is exactly the two fenced blocks, the first plain or packed (one manifest
  block only; `flynn::comment::parse` returns the same bytes for both). A
  packed block fails closed on more than 65,536 characters of base64, more
  than 1 MiB once inflated (decompression bombs), base64 that is not exactly
  the packer's (alphabet, padding, spare bits, 76-character lines), any other
  gzip header, bad deflate data, a wrong CRC or length, bytes after the gzip
  member, or text that is not UTF-8 with `\n` line ends;
- verifies against `locks/allowed_signers` **as on main** (namespace
  `grid-guard`; UP required; UV not required, because the Secure Enclave
  provider signs with flags 0x21, see E5);
- was made by the **pinned FLYNN KEY**: its `SHA256:` fingerprint must equal
  the repository variable `vars.FLYNN_KEY_FP` (set by an admin; a PR cannot
  change it), passed to the shared action as `flynn-key-fp`. Unset or
  malformed = fail closed. The lint requires production workflows to pass
  exactly `${{ vars.FLYNN_KEY_FP }}`;
- matches the PR exactly: `base` = the judge's merge base with main, `head` =
  the judged sha, and `policy`, `approval`, `weakening`, the reasons and every
  per-file mode and sha256 equal what `flynn::manifest::compute` derives from
  git. Main's `locks/protected-paths.txt` must be that policy version;
- is not expired and not created in the future (5 min skew);
- has a nonce that no trusted comment on any other issue or PR contains
  (as text or inside a packed block: `flynn::comment::mentions`).
  Stage-0 replay check: the action lists the repository's comments of the
  last 8 days (a card lives at most 7), so every earlier use is in view.
  No used-nonce ledger is written to main.

Paths that differ from a protected path only by letter case (e.g.
`LOCKS/x`, `cargo.toml`: they would land on the protected file on a
case-insensitive file system) and every non-ASCII path are refused outright:
no card can approve them. Stage 0 does not implement Unicode NFC; refusing
all non-ASCII paths is stricter (it also covers characters such as U+212A
KELVIN SIGN that normalise onto ASCII). Manifest paths are printable ASCII
only.

`allowed_signers` lines must carry exactly `namespaces="grid-guard,grid-miracle"`:
guard cards are signed in `grid-guard`, the MIRACLE in `grid-miracle`, and
the key can verify nothing else.

The block is lifted for exactly that head sha; any new commit changes the head
and voids the card. All other checks (privacy, evidence, tests, the bot's
`merge-request`) still apply.

**Weakening** (conservative; `WEAKENING_RULES` in
`crates/flynn/src/manifest.rs`, first matching row wins, tested):

| Protected change | Weakening |
|---|---|
| the approval is a MIRACLE (trust-root change) | yes |
| the file is deleted, changes type, or changes mode | yes |
| a ratchet lock (`LOCK_POLARITY`: `locks/tests.lock`, `locks/actions.lock`) is modified append-only (old text is an exact prefix of the new, ending at a line break) | **no** |
| an allow-list lock (`locks/mutants-missed.lock`, `locks/escape-hatches.lock`) or a `locks/*.lock` with no polarity row is modified append-only: more exemptions | yes |
| anything else: new files (including under `.github/`), any edit to the gate crates, `privacy/` (including `allow.toml`), supply-chain exemptions, `toolbox/`, `tools/`, `Cargo.*`, workflows | yes |

`weakening` is information for Joshua, shown on the card; it does not delay
the merge (Joshua's decision: no 24 h wait).

**Second device (A).** A PR that touches protected paths needs both the card
(Touch ID on the Mac) and an approval in the GitHub environment
`guard-approve` (required reviewer: the org owner, approved from GitHub
Mobile). SAILER's job `guard-approve` runs in that environment only for such
PRs. Inside it, `xtask check-env-approval` reads the environment and this
run's approvals from the API and fails closed unless the environment has a
required user reviewer, admin bypass is off, and one of those reviewers
approved this run; then the job re-verifies the card for the exact head with
the shared action. The merge job needs `guard-approve` to have succeeded
(guarded PRs) or been skipped (others). The environment and its reviewer
are created by a human in the repository settings; if it is missing, GitHub
would create it without reviewers, and the check fails.

**Behavioural test (B).** The zoo (`zoo/`, a protected path) holds
known-bad PRs; RINZLER (`crates/rinzler`, `.github/workflows/rinzler.yml`)
applies each to a scratch copy and runs the gate's real checks on it, with
main's judge and with a candidate judge, and blocks if the candidate
catches fewer (zoo-diff) or, in main's own run (`rinzler.yml`), any entry
escapes (scoreboard, R7). Each run writes a marker (`last-run.json`). The judge's `guard` job (shared action,
`crates/flynn/src/rinzler.rs`) makes it bite (D-035 B, review-2 J-12.a):
- `xtask rinzler-fresh` (rule `rinzler-stale`): the night-shift rules
  (D-146, below) for main's own `rinzler.yml` runs on main (event push,
  schedule or dispatch; all from the API, never from the file): a red
  newest completed run blocks every PR without a card at once (a known
  hole in the judge); no completed run for 7 days blocks too. D-087: a PR
  that carries a valid FLYNN KEY card for its exact head (guard-check's
  verdict in the same job) passes, with a warning on the summary, so the
  robot cannot lock itself shut. Lock keys and markers are never trusted on
  their own say-so.
- `xtask zoo-diff --night` (the judge's mode since D-171): the zoo is
  append-only (a PR that drops or edits an entry or setup is blocked), new
  entries match stable rule ids (`expect_rule`; old entries keep
  `expect_message`, D-037), and a PR that changes judge paths passes with
  "behavioural zoo-diff runs at night": no RINZLER run by day; it needs the
  FLYNN card (it is protected), and the next night compares main's judge
  before and after it (see "RINZLER at night (D-171)" below). The card's
  BEHAVIOUR line says the same. Before D-171 (and still `xtask zoo-diff`
  without `--night`, kept for a later decision), a PR that changes judge
  paths needed a
  `rinzler-pr-marker` for exactly its head that passes the same checks, from
  `rinzler-pr.yml`, run on a main commit whose `zoo/` is identical to main's
  `zoo/` now (review F9: a marker made before main gained entries never ran
  the PR's judge over them), else rule `zoo-diff-not-run`. A judge path is a
  changed gate-protected path outside `zoo/` (the PR's own change, merge base
  to PR head) that can change a verdict. It is one of:
  - a file listed in `locks/tcb.lock` in any of three copies: the merge base's,
    the PR head's and main's tip (the union, D-078), so a file the PR adds to,
    removes from or edits in the trusted base counts, and so does a file main
    added to its lock after the PR branched (PRs need not be up to date);
  - `locks/tcb.lock` and `locks/tcb.roots` themselves;
  - build-steering files: `.cargo/` and `.config/` at the root; `Cargo.toml`,
    `Cargo.lock`, `build.rs`, `rust-toolchain` and `rust-toolchain.toml` at any
    depth;
  - judge inputs the lock derivation cannot be trusted to see, listed whether
    or not the lock lists them: anything under `.github/workflows/` or
    `.github/actions/` (workflows are found by the literal text `ci-ok`, so a
    new one that does not name it would be missed), anything under
    `supply-chain/` and `deny.toml` (the rectifier copies main's whole
    `supply-chain/` as the cargo-vet store), a `.gitattributes` at any depth (it
    can change the bytes git hands the judge) and the root `.gitmodules` (git
    reads only that one). A file or symlink standing at a bare directory name
    (`.github/workflows`, `.github/actions`, `supply-chain`) counts too.

  A protected file outside that set, such as a gate crate's `tests/`, needs no
  run: main's judge judges those tests. If `locks/tcb.lock` cannot be read at
  any of the three revisions (missing, not UTF-8, empty, unsorted, duplicated
  or malformed, as `xtask tcb` would refuse it), every protected path outside
  `zoo/` counts (fail closed). The summary line says which rule applied. The bot (or the owner)
  dispatches it on main: `gh workflow run rinzler-pr.yml --ref main -f
  pr_sha=<head>`. A trusted job checks that the sha is the head of an open
  PR into main; main's judge runs main's zoo over main's tree with no PR
  data; the PR's judge is built and run only inside the tests-run sandbox
  (pinned toolbox image, uid 10001, all capabilities dropped,
  no-new-privileges, `--network none`, dependencies fetched first by the
  sandboxed fetch phase, `permissions: {}`, no caches), with main's rinzler
  and main's zoo mounted read-only; a trusted job then runs main's
  zoo-diff over that output as data and writes the marker. The zoo-diff
  (`rinzler diff --zoo`) fails closed unless both sides' results hold exactly
  the entries of main's zoo: any zoo entry missing from either side (controls
  included), an entry the zoo does not have, a duplicate, unreadable or
  empty results, or a runner error on either side fails it. (A retired entry,
  D-057, may be absent; its replacement must be caught by both judges.) A
  control that a judge blocks is a runner error, so it fails the diff on that
  side. Over complete results it blocks every entry main's judge catches and
  the PR's does not. The marker is that verdict alone (the per-PR scoreboard
  and the controls count are recorded for information; `rinzler marker`
  without `--scoreboard-ok` leaves the scoreboard out). The PR judge's
  scoreboard is printed as information only: an entry that escapes both
  judges is a hole in main, reported and blocked on by main's own run
  (`rinzler-fresh`), never by the PR that fixes it (D-117). The nightly
  `rinzler.yml` runs the same diff and also feeds its scoreboard (which fails
  on a missing or foreign entry) into its marker.
  No PR code ever runs where a token, a cache or another artifact is
  reachable. No workflow restores or saves a cache (toolbox.yml and
  attest.yml dropped theirs: E3, any job on a ref can write that ref's
  caches).

  Residual: the PR side's results are written by PR code inside the
  sandbox, so a hostile judge change can still claim catches it would not
  make (a sandbox contains code, it cannot make it honest). The zoo-diff is
  therefore evidence, not proof, for judge changes; those also need a FLYNN
  card, and a run of the merged judge on main re-checks every entry that
  night (D-171: no run on the merge itself).

  Residual (entry isolation): every entry of one RINZLER run shares one
  runner (or, for the PR side, one sandbox container). rinzler kills each
  command's process group when it returns, kills every newer process of
  its own user between entries (an entry whose predecessor's process
  survives is an Error), and gives each entry a new TMPDIR; it refuses an
  entry when a cargo config file it would read changed. It does not reach
  processes started through sudo or docker, nor other shared files (the
  judge binaries, PATH, the cargo registry, the shared target dir of the
  sealed legs' build step). So the sealed legs are only as isolated as
  that: "main's judge has no holes on the sealed path" holds for entries
  that do not attack the harness itself. The unsealed path (tests and
  cargo-mutants on the runner, as rinzler-pr.yml's PR side runs them) is
  shown by `rinzler-native.yml`, information only; entries that attack
  cargo-mutants from inside its own run escape there by design.

  RINZLER at night (D-171; it changes D-127's run on judge-path merges
  and the per-PR zoo-diff gate of D-122/D-126):
  - No RINZLER run by day. `rinzler.yml` runs on its schedule (06:17 UTC,
    before the 08:00 mutation night) and on dispatch; never on a push.
    `rinzler-native.yml` is dispatch-only. `rinzler-pr.yml` is a diagnostic
    the judge no longer reads. A gate PR merges once judged and carded.
  - The night compares what merged: side `base` is the commit the newest
    earlier completed, not cancelled, run of `rinzler.yml` on main judged
    (an ancestor of the tip; else main's first-parent commit as of 26 h
    ago; else the tip), side `head` is main's tip. Both run the tip's zoo
    with the tip's rinzler; the base side may find newer entries
    inapplicable. The summary lists the merges in between.
  - The zoo-diff is warn-only at first (`ZOO_DIFF_BLOCKS: "false"`): a red
    diff is a warning and a summary entry, never a red run or a red marker.
    A later decision may make it block. The scoreboard still decides: an
    entry the tip's judge lets through (or a runner error) makes the night
    red. A judge weakened by day shows up there. D-171 #2 makes the
    whole night warn-only at first: the judge runs `xtask rinzler-fresh
    --warn-only`, so a red or stale RINZLER night (or a missing one) is a
    warning on the summary and never blocks a PR; a later decision may
    make it block uncarded PRs again.
  - One shared queue: all three RINZLER workflows use the concurrency group
    `rinzler-queue` (`cancel-in-progress: false`, `queue: max`), so one
    RINZLER run at a time (at most 3 jobs, under the ~10 cap of D-017 Q8)
    and a dispatch never replaces a pending night.
  - Product zoo entries run on the frozen sample product workspace
    (`zoo/setup/product-sample.diff`): before an entry whose patch names
    `flynnos/`, rinzler removes the scratch copy's `flynnos/` and applies
    the sample in the setup commit. Main's live `flynnos/` never reaches an
    entry, so a product PR (no card, D-147) cannot turn RINZLER red.

  The night shift (D-146; it replaces D-144, which is withdrawn, and the
  blocking part of D-127): slow checks run after merge and at night, and a
  PR never waits for them.
  - Which runs are read: main's runs of the workflow (branch and ref
    `refs/heads/main`; push for `rinzler.yml`, schedule or dispatch), in
    every state. Each is classified by one rule, red by default
    (`flynn::rinzler::classify`):
    - any attempt other than 1, in any state (a re-run, even one still
      queued or running, or cancelled while queued): red;
    - queued, in_progress, waiting, requested or pending at attempt 1:
      ignored; any other or missing status: red;
    - a mutation dispatch: not counted at all unless it completed with a
      valid marker that says `mode: full` (a diff, none or plan-failed
      dispatch, or one without a readable marker, neither decides, ends a
      red streak nor keeps the dead-man alive); a scheduled mutation run
      is always full, and one whose marker says otherwise is red;
    - completed, success: green if the marker is valid and ok; unknown if
      there is no marker and the run was created more than 3 days minus 6
      hours ago (the slack covers an artifact GitHub expires a little
      early; unknown cannot hide a red: it needs the API's success, and
      both workflows fail the run when their verdict is red); else red;
    - completed, cancelled: not counted if the job data shows that no job
      ever began (GitHub cancels a pending run when a newer one queues);
      red if a job began (a runner took it, or it has steps), and red if
      there is no job data (fail closed; for RINZLER only the newest run
      matters, and job data is fetched for the newest 30 counted cancelled
      runs; an older cancelled mutation run without data inside a red
      streak adds a red date, which is stricter);
    - any other conclusion (failure, timed_out, startup_failure,
      action_required, neutral, skipped, stale, or one never seen), or a
      missing field: red.
    The run list is fetched per state (100 completed, success, failure and
    cancelled; 30 of each other documented conclusion and of each
    not-completed state; for mutation 100 cancelled scheduled runs), so a
    burst of one kind cannot push the others out. `startup_failure` is not
    a documented filter value: it is asked for but may be refused, and is
    then seen only among the newest 100 completed runs. A run with a
    conclusion outside these lists is missed only once 100 newer completed
    runs exist; it can then no longer be the newest run. The not-completed
    states are fetched first, so a re-run that finishes during the fetch is
    still seen (the later attempt of a run listed twice wins); if 30 or more
    runs are in one such state the fetch fails closed (the guard stops),
    since more may be hidden.
  - Strict by design: a full mutation dispatch whose marker has expired
    is no longer shown to be full, so it is not counted, and a red night
    before it can count again in the streak.
  - Dead-man: if no counted run that completed (not cancelled) at attempt 1
    was created in the last 7 days (its `created_at`; never `updated_at`,
    which a re-run moves), PRs without a card stop. This is the only
    time-based block.
  - Otherwise the newest counted run decides: green passes, however old it
    is and whatever changed since; unknown passes with a notice; red
    blocks RINZLER at once; for mutation the reds since the last green (or
    unknown) are counted by UTC date, re-runs on one date counting once,
    and only the third date blocks ("red night 1 of 3" passes with a
    notice).
  - Every pass or block names the run that decided and why, in one line.
  - Accepted risk (D-146 review): a flaky red can be cleared by
    dispatching the workflow again until a run is green (a fresh dispatch
    is attempt 1; a re-run of the red run is red, in any state). Only someone with Actions write on the repository can
    dispatch, and for mutation only a FULL run can clear a red.

  | What can stop a PR without a card | Stops it? |
  |---|---|
  | A night-shift run is queued or running | no |
  | Main changed since the last run, or the last run is old | no |
  | A dependency, build file or the toolbox changed | no (covered that night) |
  | The newest mutation run is red, reds on 1 or 2 UTC dates | no (notice) |
  | The newest mutation run is red, reds on 3 or more UTC dates | yes |
  | The newest RINZLER run on main is red | yes |
  | No night-shift run completed for 7 days | yes |
  | A carded PR, in any of the above | no (D-087, with a warning) |

  `rinzler.yml` runs nightly (06:17 UTC, clear of the 08:00 mutation
  window), by dispatch, and on a push to
  main that changes a judge path (the paths filter follows
  `flynn::zoo::is_judge_path` and `zoo/`), with `cancel-in-progress:
  false`. Its main side checks out the run's own commit on main.
  `mutants-nightly.yml` runs a full run every night at 08:00 UTC; no merge
  starts it. Its concurrency group is per event, so a dispatch can never
  replace (cancel) a pending scheduled run; a dispatch during the night run
  runs beside it. The night run takes at most 12 shards at once and a
  dispatch at most 6, so 18 jobs at worst of the organization's 20.
  `mutants-baseline.yml` (12 at once) is a manual tool, run by dispatch to
  regenerate the mutants locks; it is not counted here and should not be
  dispatched during the night window.

  Break-glass: when the night shift blocks (red RINZLER, 3 red mutation
  dates, or the dead-man), dispatch the workflow on main (`gh workflow run
  rinzler.yml --ref main`, `gh workflow run mutants-nightly.yml --ref
  main`); a completed run ends the dead-man, a green one ends a red. The PR that fixes a
  broken nightly touches gate-protected paths, so it carries a FLYNN card
  and passes under D-087 (Joshua, 2026-12-02); no ruleset bypass is needed.

Every `::error title=xtask <check>::` line starts with a stable rule id
(`<rule>: <message>`; the command name when the check has one reason), so
the zoo and the canaries match ids, never prose (review-2 J-12.b).

### MIRACLE (bootstrap)

`flynn miracle --repo . --flynn-pub <key>.pub` writes `locks/miracle.toml`,
computed from the git **index** (stage changes first; unstaged changes to
protected files are refused), deterministic for a given index: the FLYNN public key (type and key
data only), the sha256 of `locks/allowed_signers`, the policy hash, one hash
over every tracked file matching the protected paths (`mode sha256 path`
lines, sorted), the sha256 of every file in `locks/` (except the MIRACLE
files), the ruleset baseline (`locks/ruleset-baseline.json`: `main-tower`,
active, default branch, bypass Integration 6012624 always, rules deletion,
non_fast_forward, update, required check `ci-ok` from integration 6012624;
a test fails if the file drifts from that shape), the PORTAL trust root
(this repo, `.github/workflows/attest.yml`, `refs/heads/main`, predicate
`https://slsa.dev/provenance/v1`), and `yori_seed` / `zoo` marked
`not-built-stage-0`. It prints the key's fingerprint: set `vars.FLYNN_KEY_FP`
to exactly that. `flynn sign locks/miracle.toml --key ...` signs it in
namespace `grid-miracle`.

`xtask verify-miracle` (judge `guard` job and SAILER) checks:
- `locks/miracle.toml.sig` verifies against `locks/allowed_signers`
  (namespace `grid-miracle`, UP), was made by the key the MIRACLE names, and
  that key is the pinned `vars.FLYNN_KEY_FP`;
- `allowed_signers` still hashes to the MIRACLE's value;
- the guard state of main's commit (policy hash, guard-path hash and count,
  every `locks/` hash) equals the MIRACLE, **but only while no protected
  path has changed since the commit that last changed `locks/miracle.toml`**.
  After a guard card has merged, these hashes are not checked, and the
  summary says so ("guard state NOT checked").

Until the MIRACLE is signed (the checked-in file carries a placeholder), it
fails closed, so every judged PR fails. A PR that changes `allowed_signers`
is a `miracle` approval and must carry a re-signed MIRACLE.

ALAN follow-up (not built): (1) the full chain: prove that main's guard
state equals the MIRACLE state or is reached from it only through merged,
valid guard cards, replaying each card's per-file hashes in merge order;
(2) compare the live ruleset (`GET /repos/{o}/{r}/rulesets/{id}`) against
`locks/ruleset-baseline.json` in the judge.

**Bootstrap:** this path cannot approve itself. The PR that adds `flynn`, the
judge changes and the first `allowed_signers` line (with the signed MIRACLE)
is merged once by a human; after that, protected changes go through cards.

## Stage-0 gaps (known, later stages)

- **Product workspace (D-147).** Watched gaps: a free library that fakes a
  passing product test (exit-time code, or a symbol a dependency interposes)
  still has to print libtest's success line (D-157 tripwire) until the
  product mutation night enforces. The test-attribute scan resolves names
  only where it must: a dependency's extern name is bound from cargo
  metadata, and a standard derive's name imported through the crate's own
  path must be an item the crate defines. A foreign module re-exported
  and globbed through a crate path, and function-like macros in test
  bodies, are not seen by it.
- **Hostile test code.** The PR's tests run in `tests-run`'s sealed room.
  The report is the host-side reader's, but each test process can still end
  itself with success (and the PR's build scripts and proc macros shape the
  binaries), or recognise a mutated build from inside
  (docs/sealed-test-room.md, R1, R3 and R7). SIREN and CLU close this later; until then the MCP merge-request
  diff review is the real gate.
- **No review of content.** MCP review content and BITS are not built yet.
  Gate-protected changes go through FLYNN KEY guard cards (above); the
  MIRACLE state check stops once a card has merged (full chain and live
  ruleset compare are ALAN follow-ups), the zoo-diff behavioural test (B) is
  a hook with an empty zoo, and the nonce check is a comment scan, not a
  ledger.
- **Privacy.**
  - The judge runs `privacy-gate` without `--private-ids` (the private
    identifier list never leaves the maintainer's machine). Only the public rules,
    canaries and identities apply in CI.
  - If `privacy-gate` is missing from `main`, DUMONT fails closed.
  - Known gaps in decode-then-scan (WP-3): base64 of a *raw* deflate stream
    (no zlib or gzip header) reads as random bytes and is dropped, because
    recognising it needs an inflate dependency; likewise base32, rot13, more
    than two nested encodings, values split across files, and PR comments.
    Whole non-text blobs are denied whatever they hold.
- **Runner.** Only the judge's `tests-run` and `rectifier` jobs use the
  toolbox image. The other jobs use `ubuntu-24.04` (attested tools, or
  rustup when they must build). The container's writable layer (cargo's
  `target/`) has no size cap of its own (the runner's overlay2 storage
  cannot enforce one); the runner disk bounds it.
- **No caches.** No workflow restores or saves a cache (attest.yml dropped
  its own: E3). A job on the main ref that runs PR code (DUMONT `tests-run`)
  could poison one only by escaping its container (the runtime token never
  enters it), and nothing would restore it.
- **Timing and concurrency.**
  - "After the latest push" means after the first GAMES run for that head sha
    (server time). If a branch is force-pushed back to an older sha, the older
    time is used.
  - The merge job's concurrency group sets `queue: max` (GitHub, since
    2026-05-07, [changelog](https://github.blog/changelog/2026-05-07-github-actions-concurrency-groups-now-allow-larger-queues)),
    so up to 100 merges wait in line, first in first out. Without it GitHub
    keeps only one *pending* run per group and a third merge queued behind a
    running one would silently replace the pending one. When the queue is full
    the extra runs are cancelled
    ([concurrency docs](https://docs.github.com/en/actions/using-jobs/using-concurrency)),
    so the bot must ask again. (The changelog gives the date and the limit of
    100; the cancellation is stated in the docs.)
- **Bootstrap.**
  - GAMES runs on pull requests only (D-169). A fork PR no longer gets fmt,
    clippy, gitleaks or the whole-tree privacy scan before merge: privacy.yml
    runs on pushes only, so main's push run catches those after the merge,
    while the judge still scans the diff, commits and text. Branches pushed straight to this
    repo get their feedback from privacy.yml (build, test, clippy, scan on
    every push), judge selftest, rectifier, flynn and courier; DUMONT judges
    only the PR's GAMES run.
  - The SAILER App and the rulesets are created by a human. The `sailer`
    environment already exists: `main` only, admin bypass off.
  - The SAILER App exists (App ID 6012624, bot user id 363653888). Its merge
    identity is in `privacy/identities.txt`. The web-flow committer of API
    merges is to be confirmed on the first real merge.
