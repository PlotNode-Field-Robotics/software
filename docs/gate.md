# TOWER: the build gate (stage 0)

The gate decides what lands on `main`. Only the SAILER GitHub App can write to
`main`, and it only merges a PR after the judge has checked the evidence.

**What `ci-ok` means at stage 0:**
- the PR builds;
- privacy-gate (main's binary and config) is clean;
- no gate-protected path is touched;
- the PR's own tests pass, *as reported by a run the PR could influence*.

The test run executes PR code, so hostile test code can fake its result.
Until SIREN and CLU exist, the MCP `merge-request` diff review is the real
gate.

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
   - Builds `xtask` and `privacy-gate` from main *before* any untrusted data is
     on disk, records their sha256, and re-checks it before every later use.
     The evidence artifact is downloaded into its own directory.
   - Fetches the PR's objects into main's `.git`, anonymously, as git data
     only. The working tree, including the `privacy/` config, stays main's.
     The PR is never checked out, built or run.
   - Fails if the PR touches a gate-protected path (`locks/protected-paths.txt`).
   - Runs main's `privacy-gate` over the PR diff and commits.
   - Checks the bundle: sha, schema, at least one test, every test passed, none
     skipped or not run, the summary matches the list, and the privacy results
     equal its own.

   Job `tests-run` runs PR code, so its result is ignored. The job has
   `contents: read`, no environment and no secrets. It fetches the PR sha as
   plain files. It then starts the pinned toolbox image (`locks/toolbox.lock`)
   with `docker run`:
   - as the image's non-root user (uid 10001), with all capabilities dropped
     and `no-new-privileges`;
   - with the source mounted read-only and one writable output directory;
   - with no tokens and no GitHub env, output or path files.

   Inside the container, nextest runs with `--retries 0 --no-tests fail`. The
   job copies out only the regular files `list.json` and `junit.xml`, and
   uploads them as an artifact (kept 1 day).

   Job `tests-check` runs on a fresh VM with no PR code. It downloads that
   artifact into an untrusted directory. Main's sha256-pinned `xtask
   check-tests` then requires at least one test, all passed, none skipped or
   not run. The job also runs R7 (`check-ignored`) on the PR tree, which is
   checked out as files only.

   Both jobs are thin wrappers around the shared composite actions in
   `.github/actions/judge-tests-run` and `judge-tests-check`.
   `judge-selftest.yml` runs on every `wip/**` push. It runs the same two
   jobs, with the same steps, against a fixed known-good commit on `main`, so
   a judge change is proven on a branch before it lands. `xtask
   lint-workflows` fails if the self-test's jobs drift from `judge.yml`: the
   jobs must have the same `uses:` steps, the same `with:` keys, the same
   permissions, `runs-on` and timeouts, and no `run:` steps. It also lints
   the composite actions themselves.

   - Last job, in environment `sailer`: posts the check run **`ci-ok`** on the
     exact head sha as the SAILER App. It is `success` only if `verify` and
     `tests-check` both passed, otherwise `failure`. The `sailer` environment is
     restricted to `main`, with admin bypass off. If the SAILER key or app id is missing, this
     job fails loudly (the E2 signal).
3. **SAILER** (`merge.yml`, on `check_run` completed and `issue_comment` created).
   It runs main's code only. A read-only job re-checks everything from the API:
   - the PR is open, not a draft, and targets `main`;
   - the newest SAILER `ci-ok` on the current head sha is a success;
   - the MCP bot commented exactly `merge-request: <full head sha>` after the
     latest push, and never edited it. The bot is matched by numeric id
     (`vars.MCP_BOT_ID`), account type `User`, and login
     (`vars.MCP_BOT_LOGIN`), both in the trigger `if:` and in xtask.

   Then the merge job, which runs no repo code, works inside the
   one-at-a-time lock:
   - it checks that `main` is an ancestor of the head;
   - it re-checks, just before merging, that `ci-ok` is still a success and
     that the same bot comment still exists, unedited;
   - it merges with `PUT /pulls/{n}/merge`, `sha=<judged head>`,
     `commit_title="Merge PR #<n> (<sha>)"` and an empty `commit_message`.
     A 409 or 405 stops it, with no retry.

   `SAILER_APP_ID` may never be 15368 (the GitHub Actions app): xtask and the
   workflows reject it.
4. **PERMANENCE CODE** (`attest.yml`, on push to `main`). Job 1 builds the
   release binaries (`xtask`, `privacy-gate`) with no id-token and records
   sha256 digests. Job 2 has `id-token: write` and `attestations: write`. It
   downloads only the digests file, runs no cargo, and attests those digests
   with `actions/attest-build-provenance`.
5. **DEREZZ** (`derezz.yml`, daily and on demand). It deletes `wip/*` branches
   whose PRs all closed more than 3 days ago. It fails if more than 20 stale
   `wip/*` branches remain, and fails closed if any listing is paginated
   (more than 100 branches, or more than 20 PRs on one branch).

`xtask lint-workflows` (run in GAMES and DUMONT) enforces these rules on every
workflow:
- top-level `permissions: {}`, and job permissions only as explicit mappings;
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
- the gate: `.github/`, `crates/xtask/`, `crates/privacy-gate/`, `locks/`,
  `privacy/`, `toolbox/`, `tools/`;
- the build: `Cargo.toml`, `Cargo.lock`, toolchain/rustfmt/clippy files,
  `.cargo/`, `.config/` and `.gitattributes`;
- any nested `*/.cargo/*` or `*/build.rs`.

## Stage-0 gaps (known, later stages)

- **Hostile test code.** The PR's tests run in `tests-run`. That job holds
  nothing worth stealing, but the PR controls its VM and its artifact. So the
  test result is only what the PR reports. SIREN and CLU close this later;
  until then the MCP merge-request diff review is the real gate.
- **No review of content.** MCP review content, BITS and the FLYNN KEY human
  path for gate-protected changes are not built yet. For now a human merges
  gate changes.
- **Privacy.**
  - The judge runs `privacy-gate` without `--private-ids` (the private
    identifier list never leaves the maintainer's machine). Only the public rules,
    canaries and identities apply in CI.
  - If `privacy-gate` is missing from `main`, DUMONT fails closed.
- **Runner.** Only the judge's `tests-run` job runs in the toolbox image. The
  other jobs use `ubuntu-24.04` with rustup.
- **Timing and concurrency.**
  - "After the latest push" means after the first GAMES run for that head sha
    (server time). If a branch is force-pushed back to an older sha, the older
    time is used.
  - GitHub keeps only one *pending* run per concurrency group. A third merge
    queued behind a running one replaces the pending one, so the bot must ask
    again.
- **Bootstrap.**
  - GAMES also runs on pushes to `wip/**` (stage-0 only). DUMONT ignores those
    runs.
  - The SAILER App and the rulesets are created by a human. The `sailer`
    environment already exists: `main` only, admin bypass off.
  - The SAILER App exists (App ID 6012624, bot user id 363653888). Its merge
    identity is in `privacy/identities.txt`. The web-flow committer of API
    merges is to be confirmed on the first real merge.
