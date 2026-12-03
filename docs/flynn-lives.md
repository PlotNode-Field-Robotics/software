# FLYNN LIVES (D-049, D-051, D-052)

Two nightly watchdogs in one workflow, `.github/workflows/flynn-lives.yml`
(08:41 UTC, on every push to `main`, and manual). The logic is
`crates/flynn-lives` (protected path); the workflow only runs its commands.
Both fail the run and name what is wrong in the job summary.

The walk and the settings audit **always run**, whatever happened to the
ledger (W-4). The job summary reports each outcome on its own (`anchor`,
`seal`, `verify`, `history`, `collect`, `settings`), in a heartbeat line at
the end of every run (the ntfy push comes later, D-089).

**Who watches the watchdog (W-1).** FLYNN LIVES runs `main`'s own code, so
whoever can push to `main` could also disable or edit it. The courier on the
Mac checks it from outside before every publish: the newest completed FLYNN
LIVES run on `main`, at the tip it just fetched, must be green and at most
26 hours old. Otherwise nothing is published and the courier raises an alert.
That is why the workflow also runs on every push to `main`.

**The pin (W-6).** The FLYNN KEY fingerprint comes from the judge's trust root,
`locks/miracle.toml` (`--trust-root`). `vars.FLYNN_KEY_FP` must equal it, or
every command fails.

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
    the pinned FLYNN KEY;
  - `baseline`: the serial, digest and signer of `main`'s signed settings
    baseline, when its serial is new (W-6, below).
- **Sealing** runs at the start of every nightly run. It finds every head the
  judge ran on (judge workflow runs, plus main's merges and the ledger's own
  heads), reads their `ci-ok` check runs from the SAILER App (by App id), and
  appends what is new. It also re-reads every sealed verdict from GitHub and
  fails if GitHub does not show it or shows it differently (check runs cannot
  be deleted), so a forged ledger line is caught the next night.
  A check run on a fork PR's head names no PR (every PR comes from the bot
  fork), so such a verdict takes its PR from GitHub's commit-to-PR lookup: the
  one PR whose head is exactly that commit (W-7). Cards on that PR are then
  sealed while it is still open.
- **Anchor (W-5).** `publish-ledger` attests every ledger it pushes (build
  provenance, before the push). The next run reads the ledger back and runs
  `gh attestation verify` on it (signer workflow `flynn-lives.yml`, source ref
  `main`): a ledger this workflow did not produce is not extended, and the run
  fails (`anchor`). The run also fetches the branch's whole history and
  requires every commit's ledger to extend its parent's (`flynn-lives
  ledger-history`, N-3), so an older attested ledger committed on top as a
  fast-forward (by any workflow with `contents: write`) is refused too. Off
  GitHub, the courier on the Mac pins the ledger's line count, the hash of
  those lines and the highest baseline serial, and stops publishing if the
  ledger ever goes back (N-3). If the anchor fails, the walk runs on an empty
  ledger and fails (N-9), and a human must find out why before anything
  else: sealing stays off until the branch again holds an attested ledger
  with a clean history.
  Verdicts are sealed up to a day after the judge posts them. Real-time
  sealing would need a hook in `judge.yml`; not done (see "Left open").
- **Walk.** Every commit on main's first-parent chain must be one of:
  1. in `locks/flynn-lives-allowlist.toml` (known break-glass history: stage-0
     bootstrap, D-033 window 1, D-097 windows 2 and 3 (approved after the fact), D-036); or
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
- **What the walk cannot see (W-2).** A commit pushed with the ruleset off and
  force-pushed away before the night's run is not on `main` any more, but
  `attest.yml` built and attested it. So the walk also reads GitHub's
  repository activity for `refs/heads/main` and `refs/heads/flynn-ledger`
  (all of it) and every `attest.yml` run on `main`, and flags:
  - on `main`: a force-push or deletion; a push whose `after` is not on main's
    first-parent chain; a push that is neither a verified SAILER merge by the
    SAILER App nor reviewed history (allowlist or override card);
  - on `flynn-ledger`: a force-push or deletion, or a push by anyone but the
    workflow's `github-actions[bot]`;
  - an `attest.yml` run whose head is not on main's chain, or is on it but
    did not arrive as a SAILER merge (reviewed history aside).
  A reviewed exception goes in the allowlist by activity id (`[[activity]]`
  with `id`, `decision`, `reason`). Bootstrap pushes whose `after` is an
  allowlisted commit pass as they are; a bootstrap force-push, if there was
  one, shows up on the first live run and needs an entry. The activity read
  uses the job's `GITHUB_TOKEN` (`contents: read`); confirm on the first live
  run that it is enough.
- **Override card (new break-glass).** After a break-glass push, Joshua signs
  a normal guard card for the exact `base..head` range (`flynn approve` as for
  a PR) and it is committed as `locks/overrides/<name>.card` (comment format)
  through a carded PR. The walk then accepts the commits in that range.
  The card is read with the same parser as PR comments, so a packed card
  (D-113) would parse too, but override cards are committed **plain**: a
  file has no 65,536-character limit, and the privacy gate refuses gzip
  inside base64 in the tree (`binary-not-allowed`). The walk checks the
  signature against the signers and the FLYNN KEY pin **at the tip** and
  that the card matches `base..head` exactly; it does not check expiry. So
  a FLYNN KEY rotation (D-044) stops old override cards from counting until
  they are re-signed or their commits are allowlisted.
  The first one is `locks/overrides/pr6-a769a07.card` (D-112): PR #6's
  signed card for `68fa22f..a769a07`, the range main was fast-forwarded by,
  byte for byte as signed.
  Limit: the existing card format needs protected-path changes in the range;
  a break-glass that touched only unprotected files cannot be carded and
  goes in the allowlist by a reviewed change.

## 2. Settings audit against a signed baseline

- `flynn-lives collect` reads, with the read-only audit App's token when the
  App is configured (W-3, below), else the job's own `GITHUB_TOKEN`: repo,
  rulesets (+ bypass actors when visible), effective rules on `main` and on
  `flynn-ledger`, the `main` branch and its classic protection, environments (reviewers, admin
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
  is `GUARD_APPROVER_ID`; the baseline's `main-tower` ruleset equals
  `locks/ruleset-baseline.json`; `flynn-ledger` has `deletion` and
  `non_fast_forward` rules and (when bypass actors are visible) no bypass
  (W-5); environment `flynn-audit`, if it exists, allows the branch `main`
  only (W-3).
- **Replay (W-6).** The baseline carries a signed `serial` (format 2). Sealing
  records main's validly signed baseline in the ledger when its serial is new;
  the audit then refuses a baseline with a lower serial than the highest
  sealed one, or different bytes under the same serial. So putting back an
  older signed baseline fails. Every new baseline takes the next serial.
- **Blind spots.** A section the token cannot read is a gap. A gap fails the
  run unless the signed baseline lists it in `accepted_gaps`. With only
  `GITHUB_TOKEN` expect these four (permission needed to close each); with
  the audit App there should be none:
  - `ruleset_bypass`: repository Administration: read (App or fine-grained token);
  - `actions_permissions`: repository Administration: read;
  - `environment_variables`: repository Variables: read (also the way to catch an
    environment variable overriding `FLYNN_KEY_FP`; `repo_vars` only shows
    what a job without an environment sees);
  - `installed_apps`: organization Administration: read.
  Not collected at all (known blind spots even with the App): collaborators
  and team roles, deploy keys, webhooks, secret names, org member
  privileges.

### The read-only audit App (W-3; Joshua creates it once)

Create a GitHub App owned by the organization (Settings, Developer settings,
GitHub Apps, New GitHub App):

- **Name:** `plotnode-flynn-audit` (any free name). **Homepage URL:** the
  repository URL. **Webhook:** off (untick "Active"). **Where can it be
  installed:** only this account.
- **Repository permissions** (everything else "No access"; Actions and
  Environments were approved on top of D-096 as D-100):
  - Administration: **Read-only** (ruleset bypass actors, classic branch
    protection, Actions permissions);
  - Variables: **Read-only** (repository variables);
  - Environments: **Read-only** (environment variables: the way an
    environment could override `FLYNN_KEY_FP`);
  - Actions: **Read-only** (environments and their branch policies, as the
    job token reads them today);
  - Metadata: Read-only (GitHub sets this itself).
- **Organization permissions:** Administration: **Read-only** (the list of
  installed Apps and their permissions). Everything else "No access".
- **Subscribe to events:** none.

Then install it on the organization for the repository `software` only,
generate a private key, and in the repository's environment `flynn-audit`
(Settings, Environments; the workflow creates it on its first run if it is
missing):

- Deployment branches: **Selected branches**, add `main` only (an invariant
  of the audit). No required reviewers (the run is nightly and unattended).
- Environment variable `FLYNN_AUDIT_APP_ID` = the App's id.
- Environment secret `FLYNN_AUDIT_APP_KEY` = the private key (`.pem` text).

The workflow mints a token with exactly those read permissions for this one
repository (`actions/create-github-app-token`, masked, never printed) and
uses it only for `collect`. Without the App the job's token is used and the
four blind spots stay gaps. Once the App exists, draft the next baseline with
`accept_gaps = auto` (the default): it accepts no gaps when the App's token
was used.

### Making the first baseline (needs Joshua once)

1. Run the workflow manually: mode `baseline-draft`, `serial` 1 (one more
   than the last signed baseline's, later), `accept_gaps` `auto` (the four
   blind spots above without the App, none with it). Download artifact
   `flynn-lives-baseline-draft`.
2. On the Mac, with the FLYNN KEY: `flynn-lives sign-baseline --baseline settings-baseline.json --key <key>.pub`
   (Touch ID). It writes `settings-baseline.json.sig`.
3. Put both files in `locks/` through a PR with a guard card.
4. The nightly audit starts passing. Until then it fails with "baseline
   signature" (fail closed), so merge the workflow and the baseline together.

### Repo settings the ledger needs (the lead, once; W-5)

A branch ruleset, say `flynn-ledger-lock`:

- **Enforcement:** Active. **Target:** branch `flynn-ledger` (include by
  name: `refs/heads/flynn-ledger`).
- **Rules:** Restrict deletions; Block force pushes. Nothing else (the
  workflow's `GITHUB_TOKEN` must still be able to push fast-forward).
- **Bypass list:** empty. Nobody, no role, no App.

The settings audit fails until it exists (`flynn-ledger has no deletion
rule`). It then shows up in the signed baseline like any ruleset.

## Left open

- The reviewer's other FLYNN LIVES ideas not built: pinning the workflow and
  crate tree hashes in the courier (the courier checks freshness and outcome
  only).

- Real-time sealing (judge `ci-ok` job writing the seal) and a record of the
  MIRACLE chain of merged cards from MIRACLE onward (issue #65).
- Tests use recorded synthetic responses; `Gh` (the `gh api` shell-out) is
  thin glue and is exercised only by the first live run.
