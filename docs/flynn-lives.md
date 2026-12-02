# FLYNN LIVES (D-049, D-051, D-052)

Two nightly watchdogs in one workflow, `.github/workflows/flynn-lives.yml`
(04:41 PT-ish, 08:41 UTC, plus manual). The logic is `crates/flynn-lives`
(protected path); the workflow only runs its commands. Both fail the run and
name what is wrong in the job summary.

## 1. Sealed verdicts, cards, and the walk over `main`

- **Ledger.** The orphan branch `flynn-ledger`, one file `ledger.jsonl`. Each
  line is a record with `seq`, `prev` (hash of the line before) and its own
  `hash`, so any edit, drop or reorder breaks the chain. Records:
  - `verdict`: PR, head sha, the `ci-ok` conclusion, check run id, and an
    evidence digest (sha256 over the check run's id, App, head, status,
    conclusion, time, URL, title and summary);
  - `card`: PR, comment id, head, approval, signer fingerprint, and the full
    signed manifest and signature (so deleting the comment changes nothing).
    Sealed only if the signature verifies against `locks/allowed_signers` and
    the pinned `FLYNN_KEY_FP`.
- **Sealing** runs at the start of every nightly run. It finds every head the
  judge ran on (judge workflow runs, plus main's merges and the ledger's own
  heads), reads their `ci-ok` check runs from the SAILER App (by App id), and
  appends what is new. It also re-reads every sealed verdict from GitHub and
  fails if GitHub does not show it or shows it differently (check runs cannot
  be deleted), so a forged ledger line is caught the next night.
  Verdicts are sealed up to a day after the judge posts them. Real-time
  sealing would need a hook in `judge.yml`; not done (see "Left open").
- **Walk.** Every commit on main's first-parent chain must be one of:
  1. in `locks/flynn-lives-allowlist.toml` (known break-glass history: stage-0
     bootstrap, D-033 windows 1 to 3, D-036); or
  2. a SAILER merge: authored by the SAILER App, committed and signed by
     GitHub (`web-flow`, verified `valid`), subject `Merge PR #N (<head>)` with
     that head as second parent, tree identical to the judged head's tree,
     first parent an ancestor of the head, a sealed `ci-ok` success for that
     head (the newest verdict before the merge decides), and, if the PR
     changed protected paths, a sealed card that passes the judge's own card
     check (`flynn::check_card`) against the change, the signers at the merge
     base and the merge time; or
  3. covered by a signed override card (below).

  Anything else is flagged: "pushed with the ruleset off, no signed override".
  An allowlist entry that is not on main's chain is only warned about.
- **Override card (new break-glass).** After a break-glass push, Joshua signs
  a normal guard card for the exact `base..head` range (`flynn approve` as for
  a PR) and it is committed as `locks/overrides/<name>.card` (comment format)
  through a carded PR. The walk then accepts the commits in that range.
  Limit: the existing card format needs protected-path changes in the range;
  a break-glass that touched only unprotected files cannot be carded and
  goes in the allowlist by a reviewed change.

## 2. Settings audit against a signed baseline

- `flynn-lives collect` reads, with the job's own `GITHUB_TOKEN`: repo,
  rulesets (+ bypass actors when visible), effective rules on main, the
  `main` branch and its classic protection, environments (reviewers, admin
  bypass, wait timer, branch policies), environment variables, Actions
  permissions, the org's App installations. `VARS_JSON` (`toJSON(vars)`)
  supplies the repo variables the workflow sees.
- `locks/settings-baseline.json` is canonical JSON; `locks/settings-baseline.json.sig`
  is the FLYNN KEY's signature over its exact bytes (namespace `grid-guard`,
  checked against `locks/allowed_signers` and `FLYNN_KEY_FP`). Both are
  `locks/`, so a change needs a card. The audit checks the signature first.
- Account ids (reviewers, bot ids) are stored as short hashes, not values;
  only `FLYNN_KEY_FP` and `SAILER_APP_ID` are kept readable.
- Drift names the field path (`environments.guard-approve.can_admins_bypass`,
  `repo_vars.FLYNN_KEY_FP.value`). Extra checks hold whatever the baseline
  says: `guard-approve` exists, admin bypass off, exactly one User reviewer who
  is `GUARD_APPROVER_ID`; and the baseline's `main-tower` ruleset equals
  `locks/ruleset-baseline.json`.
- **Blind spots.** A section the token cannot read is a gap. A gap fails the
  run unless the signed baseline lists it in `accepted_gaps`. With
  `GITHUB_TOKEN` expect these four (permission needed to close each):
  - `ruleset_bypass`: repository Administration: read (App or fine-grained token);
  - `actions_permissions`: repository Administration: read;
  - `environment_variables`: repository Variables: read (also the way to catch an
    environment variable overriding `FLYNN_KEY_FP`; `repo_vars` only shows
    what a job without an environment sees);
  - `installed_apps`: organization Administration: read.
  Nothing is granted by this change.

### Making the first baseline (needs Joshua once)

1. Run the workflow manually: mode `baseline-draft` (default accepted gaps
   are the four above). Download artifact `flynn-lives-baseline-draft`.
2. On the Mac, with the FLYNN KEY: `flynn-lives sign-baseline --baseline settings-baseline.json --key <key>.pub`
   (Touch ID). It writes `settings-baseline.json.sig`.
3. Put both files in `locks/` through a PR with a guard card.
4. The nightly audit starts passing. Until then it fails with "baseline
   signature" (fail closed), so merge the workflow and the baseline together.

### Repo settings the ledger needs (a human, once)

A branch ruleset on `flynn-ledger` with `deletion` and `non_fast_forward`
(no bypass actors) makes the branch append-only at the git level. It then
shows up in the signed baseline like any ruleset.

## Left open

- Real-time sealing (judge `ci-ok` job writing the seal) and a record of the
  MIRACLE chain of merged cards from MIRACLE onward (issue #65).
- Tests use recorded synthetic responses; `Gh` (the `gh api` shell-out) is
  thin glue and is exercised only by the first live run.
