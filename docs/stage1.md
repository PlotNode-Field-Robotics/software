# Stage 1: TOWER bans and inventories

What the gate checks from the source state at stage 1, and what is left for
stage 2. The rule ids are listed in `docs/gate.md`.

## Test inventory (`locks/tests.lock`)

- Test names are parsed from the Rust source with `syn`, by main's xtask,
  from git objects. PR code is never built or run for this.
- A test present on main, or listed in main's or the PR's lock, must still
  exist in the PR (`test-removed`), unless the PR removes its line from the
  lock: a FLYNN-carded change.
- Every test in the PR's source must appear as passed in the tests-run
  evidence, by name (`test-not-run`).
- New tests are kept by main's tree from the next PR on. They join the lock
  when it is refreshed (`xtask inventory`, a carded change).

## Escape hatches (`locks/escape-hatches.lock`)

- Every hatch in the tree must be listed: kind, file, item, and a hash of
  the item (`escape-hatch`).
- Main has none today, so the lock is empty.

## Weakened assertions: cargo-mutants

> D-115 (2026-12-03): PRs no longer run mutation testing. The rules below
> run nightly on main (`.github/workflows/mutants-nightly.yml`, docs/gate.md
> "Nightly mutation testing"), and a red or stale night blocks every PR.
> The text below is the stage-1 record.

- Stage 1 mutates:
  - the PR's changed Rust lines (`--in-diff`);
  - every package whose tests the PR added or changed (`--package`).
- The package-wide run is a stand-in for "the code this test covers". It
  is sharded with `--shard k/N` across the judge's `mutants-run` matrix
  (N = 12, sized from the baseline run so the largest crate, xtask, fits
  well inside the 40-minute phase limit; one job per shard, far below the
  256-jobs-per-run limit).
- It is differential: `locks/mutants-missed.lock` lists the mutants already
  missed on main. Only a missed mutant not in the lock blocks
  (`mutant-missed`), in both runs. A shard that does not finish fails
  closed (`mutants-missing`).
- **Stage 2 (requirement anchoring):** once RAM gives requirements and
  tests stable ids, each test is anchored to the requirement and the
  functions it covers. Mutation then targets those functions only, and an
  assertion change is judged against its requirement.

## Known limits at stage 1

- Mutation and test results come from a run of PR code, so they are "as
  reported by a PR-influenced run".
- Tests that macros generate are not in the source inventory. They are
  still judged through the nextest list.
- `locks/configs.lock` (crate-level manifest flips such as `build = "x.rs"`,
  `[lints]`, `harness = false`) is not built yet:
  - root manifests and build scripts are already protected paths;
  - `test = false` and `autotests = false` are caught by `test-not-run`.
