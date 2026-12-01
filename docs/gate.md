# TOWER: the build gate (stage 0)

The gate decides what lands on `main`. Only the SAILER GitHub App can write to
`main`, and it only merges a PR after the judge has checked the evidence.

## The flow

1. **GAMES** (`.github/workflows/evidence.yml`, on `pull_request`). Untrusted.
   It runs the PR's own code with a read-only token and no secrets: build,
   tests with nextest (`--retries 0`, `--no-tests fail`, ignored tests listed
   and reported as skipped), the workflow lint, and `privacy-gate`
   (`scan --diff <base>..<head>`, `meta --commits <base>..<head>`, with base =
   merge base with `main`). It uploads an **evidence bundle**
   (`bundle.json`: head sha, every test with its result, privacy results).
   A PR can rewrite this workflow, so nothing it says is trusted.
2. **DUMONT** (`judge.yml`, on `workflow_run` of GAMES). It runs main's code only.
   - Checks that the triggering run is `evidence.yml`, from a `pull_request`, in
     this repo, and succeeded.
   - Finds the PR from the run's head sha through the API (never from the
     artifact).
   - Builds `xtask` and `privacy-gate` from main *before* any untrusted data is
     on disk.
   - Fetches the PR's objects into main's `.git`, anonymously, as git data
     only. The working tree, including the `privacy/` config, stays main's.
     The PR is never checked out, built or run.
   - Fails if the PR touches a gate-protected path (`locks/protected-paths.txt`).
   - Runs main's `privacy-gate` over the PR diff and commits.
   - Checks the bundle: sha, schema, at least one test, every test passed, none
     skipped or not run, the summary matches the list, and the privacy results
     equal its own.
   - Last job, in environment `sailer`: posts the check run **`ci-ok`** on the
     exact head sha as the SAILER App. It is `success` only if all of the above
     passed, otherwise `failure`. If the SAILER key or app id is missing, this
     job fails loudly (the E2 signal).
3. **SAILER** (`merge.yml`, on `check_run` completed and `issue_comment` created).
   It runs main's code only. A read-only job re-checks everything from the API:
   - the PR is open, not a draft, and targets `main`;
   - the newest SAILER `ci-ok` on the current head sha is a success;
   - `vars.MCP_BOT_LOGIN` commented exactly `merge-request: <full head sha>`
     after the latest push, and never edited it.

   Then the merge job, holding the App token and running no repo code, checks
   inside the one-at-a-time lock that `main` is an ancestor of the head. It
   merges with `PUT /pulls/{n}/merge` and `sha=<judged head>`. A 409 or 405
   stops it, with no retry.
4. **PERMANENCE CODE** (`attest.yml`, on push to `main`). Job 1 builds the
   release binaries (`xtask`, `privacy-gate`) with no id-token and records
   sha256 digests. Job 2 has `id-token: write` and `attestations: write`. It
   downloads only the digests file, runs no cargo, and attests those digests
   with `actions/attest-build-provenance`.
5. **DEREZZ** (`derezz.yml`, daily and on demand). It deletes `wip/*` branches
   whose PRs all closed more than 3 days ago. It fails if more than 20 stale
   `wip/*` branches remain.

`xtask lint-workflows` (run in GAMES and DUMONT) enforces these rules on every
workflow:
- top-level `permissions: {}`, and job permissions only as explicit mappings;
- no `pull_request_target` anywhere;
- every action pinned to a full commit SHA that is listed in
  `locks/actions.lock`;
- `persist-credentials: false` on every checkout;
- no `${{ github.event.* }}` or `${{ github.head_ref }}` inside `run:`;
- artifact `retention-days` of 3 or less.

## Stage-0 gaps (known, later stages)

- **Tests are not re-run by the judge.** Their results come from the untrusted
  run. The protected-path rule stops a PR from changing the gate itself, but a
  PR can still lie about its own tests. CLU (the oracle) and SIREN close this
  later.
- **No review of content.** MCP review content, BITS and the FLYNN KEY human
  path for gate-protected changes are not built yet. For now a human merges
  gate changes.
- **Privacy.**
  - The judge runs `privacy-gate` without `--private-ids` (the private
    identifier list never leaves the maintainer's machine). Only the public rules,
    canaries and identities apply in CI.
  - If `privacy-gate` is missing from `main`, DUMONT fails closed.
- **Runner and identity.**
  - Jobs run on `ubuntu-24.04` with rustup. They do not run yet in the pinned
    toolbox image (`locks/toolbox.lock`).
  - `MCP_BOT_LOGIN` is matched by login. A numeric user id would be stronger.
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
  - The SAILER App, the `sailer` environment and the rulesets are created by a
    human.
