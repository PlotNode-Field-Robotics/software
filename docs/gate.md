# TOWER: the build gate (stage 0)

The gate decides what lands on `main`. Only the SAILER GitHub App can write to
`main`, and it only merges a PR after the judge has checked the evidence.

**What `ci-ok` means at stage 0:**
- the PR builds;
- privacy-gate (main's binary and config) is clean;
- no gate-protected path is touched, **or** a valid FLYNN KEY guard card
  (Joshua's Touch ID signature) covers exactly this head (see below);
- main's MIRACLE verifies (signed by the pinned FLYNN KEY);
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
   - Runs main's `privacy-gate` over the PR diff and commits.
   - Checks the bundle: sha, schema, at least one test, every test passed, none
     skipped or not run, the summary matches the list, and the privacy results
     equal its own.

   Job `guard` (main's code only; the PR is read as git data) runs the
   shared composite action `.github/actions/judge-guard`: if the PR touches a
   gate-protected path (`locks/protected-paths.txt`), it fails unless a valid
   FLYNN KEY guard card covers exactly this head (`xtask guard-check`, see
   "FLYNN KEY guard cards"). It also runs `xtask verify-miracle` on main's
   `locks/`.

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

   These jobs are thin wrappers around the shared composite actions in
   `.github/actions/judge-tests-run`, `judge-tests-check` and `judge-guard`.
   `judge-selftest.yml` runs on every `wip/**` push. It runs the same three
   jobs, with the same steps, against fixed known-good commits on `main`, so
   a judge change is proven on a branch before it lands. Its `guard` job runs
   in fixture mode (`selftest-fixture`): a card signed by a test key over the
   real weakening change `80f1b9a..37a99a2`, plus a test-key MIRACLE over
   that commit's tree and the zoo-diff hook (`crates/flynn/tests/fixtures/selftest`,
   written by `cargo run -p flynn --example selftest_fixture`). The lint
   fails if any workflow other than the self-test turns fixture mode on. `xtask
   lint-workflows` fails if the self-test's jobs drift from `judge.yml`: the
   jobs must have the same `uses:` steps, the same `with:` keys, the same
   permissions, `runs-on` and timeouts, and no `run:` steps. It also lints
   the composite actions themselves.

   - Last job, in environment `sailer`: posts the check run **`ci-ok`** on the
     exact head sha as the SAILER App. It is `success` only if `verify`,
     `guard` and `tests-check` all passed, otherwise `failure`. The `sailer` environment is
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
- the gate: `.github/`, `crates/xtask/`, `crates/privacy-gate/`,
  `crates/flynn/`, `crates/sshsig/`, `locks/` (including `locks/allowed_signers`),
  `privacy/`, `toolbox/`, `tools/`, `zoo/`;
- the build: `Cargo.toml`, `Cargo.lock`, toolchain/rustfmt/clippy files,
  `.cargo/`, `.config/` and `.gitattributes`;
- any nested `*/.cargo/*` or `*/build.rs`.

## FLYNN KEY guard cards

Joshua (the owner) approves a change to protected paths by touching Touch ID
on his Mac. The FLYNN KEY is a Secure Enclave P-256 key used through OpenSSH's
security-key interface (`sc_auth` identity + `/usr/lib/ssh-keychain.dylib`).
No ruleset break-glass is involved: SAILER merges as usual once the judge is
satisfied.

**On the Mac** (`crates/flynn`, binary `flynn`):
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
2. `flynn card card.json` prints the plain-language card: what changes, old
   vs new for small text files, whether it is weakening, what goes stale. It
   also re-checks the manifest against the repository.
3. `flynn sign card.json --key <FLYNN key>.pub` runs
   `/usr/bin/ssh-keygen -w /usr/lib/ssh-keychain.dylib -Y sign -n grid-guard -f <stub>`
   with `SSH_SK_PROVIDER` set (as `tools/flynn/e5.sh` does), prompts Touch ID,
   writes `card.json.sig`, verifies it (UP must be set) and prints the key's
   fingerprint. `flynn card` prints the FLYNN KEY fingerprints on main, and
   marks any file it cannot show (binary, large) with `!!! NOT SHOWN: review
   in the PR`.
4. `flynn comment card.json card.json.sig` prints the PR comment body:
   exactly a ```` ```flynn-manifest ```` block and a ```` ```flynn-signature ````
   block, nothing else. The MCP bot (or Joshua) posts it on the PR, then
   re-runs the PR's DUMONT run (`gh run rerun <id> --failed`), because the
   judge only runs when GAMES completes.
5. When SAILER reaches the PR, GitHub asks for the `guard-approve`
   environment approval: Joshua approves it on GitHub Mobile (the second
   device).

**In the judge** (`xtask guard-check`, logic in `crates/xtask/src/guard.rs`
and `crates/flynn`), a protected change passes only with a card comment that:
- was posted by the MCP bot (numeric `vars.MCP_BOT_ID`, type `User`) or by the
  repository owner (`author_association` `OWNER`), and was never edited;
- is exactly the two fenced blocks;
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
- has a nonce that no trusted comment on any other issue or PR contains.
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
| a `locks/*.lock` file is modified append-only (old text is an exact prefix of the new, ending at a line break) | **no** |
| anything else: new files (including under `.github/`), any edit to the gate crates, `privacy/`, `toolbox/`, `tools/`, `Cargo.*`, workflows | yes |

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

**Behavioural test (B), hook only.** `xtask zoo-diff` (in the shared action)
will run main's judge and the PR's judge over the known-bad fixtures in
`zoo/` and block if the new judge catches fewer. The zoo is not built: with
an empty `zoo/` it records "zoo empty: B not active" in the judge summary
(and `flynn card` shows it); if `zoo/` has entries before the runner exists,
it fails closed. `zoo/` is a protected path.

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

- **Hostile test code.** The PR's tests run in `tests-run`. That job holds
  nothing worth stealing, but the PR controls its VM and its artifact. So the
  test result is only what the PR reports. SIREN and CLU close this later;
  until then the MCP merge-request diff review is the real gate.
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
