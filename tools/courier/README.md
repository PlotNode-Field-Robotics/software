# COURIER

The courier is the only way anything reaches a public GitHub repository (D-050, D-055). It runs only on
Joshua's Mac, as its own hidden macOS user `courier`, started by launchd (C-2). Cloud agents drop a git
bundle and a request file into a shared inbox. The courier checks everything with the privacy gate and
the private identifier list, and only then pushes to the bot fork and opens or updates the PR, or
posts the comment.

Who can do what:

| | `courier` user | Joshua's user (and every agent that uses it) |
| --- | --- | --- |
| Private identifier list, bot `gh` login, `published.log`, reports | read and write (0600/0700) | nothing |
| `/Users/Shared/grid-courier/inbox/` (1730, group staff) | read, move out | add files only (cannot list) |
| `/Users/Shared/grid-courier/status.txt` | write | read |

So an agent on Joshua's login cannot read the list, borrow the bot's token, rewrite the log or read
another request's report. The courier refuses to `run` as any other user, and refuses a list, login
folder, log or freeze file that is not owned by `courier` with mode 0600 (files) or 0700 (folders).

Code: `crates/courier` (a protected path). It uses `crates/privacy-gate` as a library, so it runs the
same code as CI and the pre-push hook.

## What it checks, per request

1. **The request** (`<id>.toml`). It must match the schema exactly: unknown fields, and fields the
   kind does not use, are refused. `repo` must be `PlotNode-Field-Robotics/software`. The branch must
   be a plain name; `main`, `master`, `HEAD`, `gh-pages`, `trunk` and `refs/...` are refused.
2. **The bundle** (`<id>.bundle`). It must be a regular file (not a symlink) of at most 64 MiB, and
   its sha256 must equal `bundle_sha256` in the request. The courier works on a private copy.
   `git bundle verify` runs in a fresh scratch repository that holds upstream `main` and the bot fork,
   both fetched from GitHub in this run. Every fetched object is fsck-checked. The bundle ref must be a
   commit (tags are never published), must not already be on upstream `main`, and must fast-forward
   the fork branch unless the request says `force = true`. A forced update is leased on the fork
   branch's current commit. The new objects must be small enough to scan: at most 32 MiB each,
   256 MiB and 100,000 objects in all (a small bundle can inflate enormously).
3. **The privacy gate**, with the gate config (`privacy/`) taken from upstream `main`, never from the
   bundle, and with the courier user's `~/.config/grid/private-identifiers.txt`:
   - every object the push would add (`<upstream main>..<head>`): every blob of every commit (not only
     the last one), tree entry names and raw commit objects. Besides the plain text, the gate checks
     folded forms (invisible characters, look-alike letters) and a set of common encodings. It does
     not catch every transformation: what it covers and what it cannot see are listed under
     "Known limits" in `crates/privacy-gate/README.md`;
   - commit metadata: author and committer against `privacy/identities.txt`, and the time zone (must
     be `+0000`; the gate's pre-cutoff warning blocks here too);
   - every public text: branch, base, PR title and body, comment, and the bundle's ref names.
4. **Hidden characters** (`hidden-char`): zero-width, bidi, format, tag and variation characters, and
   raw control characters, in commit objects, path names, UTF-8 blobs and every public text. Path
   names and commit objects that are not valid UTF-8 are refused too. All of these are refused
   outright, even when they hide nothing the gate knows.

A hit **blocks**. Nothing is ever stripped or rewritten.

- A structural hit (an email, a phone number shape, a hidden character, a wrong author) names the
  location (`file:line`, `commit:<sha>`, `request:<field>:<line>`) and the rule, never the matched
  value. If a file's own path matched, the path is shown as `<path-name>`.
- A **private-list or canary hit** names nothing: the report is the single line
  `private-identifier hit, request blocked`, with no file, line, field, commit or count (C-1, Joshua
  2026-12-02). The courier then **freezes**: it refuses every run, dry runs included, until a human
  reads `FROZEN` and `alerts.log` and deletes `FROZEN`. Otherwise an agent could find out which of
  many candidates is on the list by trying again and again.

Only then, once per run before the first publish:

- `gh` must be the root-owned `/usr/local/bin/gh`, logged in as `plotnode-grid-bot` (checked with
  `GET /user`);
- **FLYNN LIVES must be alive** (W-1): the newest completed run of `.github/workflows/flynn-lives.yml`
  on upstream `main`, at the commit the courier just fetched, must be green and at most 26 hours old.
  Otherwise nothing is published and an alert is raised;
- **GitHub's copy of the log anchor** must match the local log (C-4, below). A mismatch freezes the
  courier.

Then: The courier pushes exactly the scanned commit to
`https://github.com/plotnode-grid-bot/software.git` as `refs/heads/<branch>`, then reads the branch back
and requires the same commit. Then it opens or updates the PR (`POST`/`PATCH /pulls`, body on stdin),
and requires that GitHub reports exactly that commit as the PR's head; or it posts the comment. A PR's
base must be `main` (C-6).

Never: a push to `main` or any protected branch name, a push to any org repository, a PR into any
branch but `main`, a tag, a token in the courier's hands (`gh auth git-credential` gives it to git
directly), or the private list in any output, log, report or test.

## Install (attested main build only)

Follow "Installing flynn" in `tools/flynn/README.md`: the same root-owned `gh` (2.97.0 or newer, from
GitHub's signed `.pkg`, at `/usr/local/bin/gh`) and the same attested artifact `flynn-macos-arm64`.
That artifact also carries `courier-aarch64-macos`. Verify it with the same pins, then install it
root-owned:

```bash
gh() { /usr/local/bin/gh "$@"; }   # the root-owned gh, never one found on PATH
R=PlotNode-Field-Robotics/software
read -r RUN SHA < <(gh run list -R "$R" --workflow attest.yml --branch main --event push \
  --status success -L 1 --json databaseId,headSha --jq '.[0] | "\(.databaseId) \(.headSha)"')
D=$(mktemp -d) && gh run download "$RUN" -R "$R" -n flynn-macos-arm64 -D "$D"
gh attestation verify "$D/courier-aarch64-macos" --repo "$R" \
  --cert-identity "https://github.com/$R/.github/workflows/attest.yml@refs/heads/main" \
  --source-ref refs/heads/main --source-digest "$SHA" \
  --predicate-type https://slsa.dev/provenance/v1 --deny-self-hosted-runners || exit 1
sudo install -d -o root -g wheel -m 0755 /opt/grid /opt/grid/bin
sudo install -o root -g wheel -m 0555 "$D/courier-aarch64-macos" /opt/grid/bin/courier
ls -ld /opt/grid/bin /opt/grid/bin/courier   # root wheel, not writable by you
```

Never install a courier from a branch or PR run. `.github/workflows/courier.yml` uploads nothing.

## Setup: the `courier` user (once, with sudo)

Before this, the bot login and the private list live in Joshua's home (stage 0):
`~/.config/gh-grid-bot` (made with `GH_CONFIG_DIR=~/.config/gh-grid-bot /usr/local/bin/gh auth login
--web --scopes public_repo,workflow --insecure-storage`, signed in as the bot; the courier user has no
login keychain, so the token must be in `hosts.yml`) and `~/.config/grid/private-identifiers.txt`.
Then run, from a clone of the repository:

```bash
sudo tools/courier/setup-macos-user.sh
```

It never prints the list or the token. It:

1. creates the hidden user `courier` (no login shell, no password, home `/private/var/courier`, 0700);
2. **moves** `~/.config/grid/private-identifiers.txt` and `~/.config/gh-grid-bot` into
   `/private/var/courier/.config/`, owned by `courier`, 0600 files and 0700 folders (and an existing
   `published.log` with its anchor, if any). Joshua's copies are gone afterwards;
3. creates `/Users/Shared/grid-courier/` (0755) with `inbox/` (1730, group staff) and an empty
   `status.txt`;
4. installs `/Library/LaunchDaemons/org.plotnode.grid.courier.plist`: `/opt/grid/bin/courier run` as
   `courier` every 5 minutes, output in `/private/var/courier/.local/share/grid/courier/launchd.log`.

It stops at the first error and changes nothing it has already found in place. Check with
`sudo -u courier /opt/grid/bin/courier verify-log` and `cat /Users/Shared/grid-courier/status.txt`.

### Teardown (undo the setup)

```bash
sudo launchctl bootout system/org.plotnode.grid.courier
sudo rm /Library/LaunchDaemons/org.plotnode.grid.courier.plist
# Bring the list and the bot login back to your own user (as before C-2):
sudo mv /private/var/courier/.config/grid/private-identifiers.txt ~/.config/grid/
sudo mv /private/var/courier/.config/gh-grid-bot ~/.config/
sudo chown -R "$USER":staff ~/.config/grid/private-identifiers.txt ~/.config/gh-grid-bot
# Keep the log: copy /private/var/courier/.local/share/grid/courier/published.{log,head} somewhere first.
U=courier
sudo dscl . -delete "/Users/$U"
sudo rm -rf /private/var/courier /Users/Shared/grid-courier
```

## Use

launchd runs it. By hand (as the courier user):

```bash
sudo -u courier /opt/grid/bin/courier run --dry-run   # check everything, publish nothing, move nothing
sudo -u courier /opt/grid/bin/courier run             # publish what is clean
sudo -u courier /opt/grid/bin/courier verify-log      # check published.log, its chain and its anchor
```

Exit codes: 0 means nothing was blocked or failed; 1 means something was blocked; 2 means an error or
a failed request. The courier re-executes itself with a fixed environment (`PATH=/usr/bin:/bin`,
`HOME`, no git or gh variables), so variables from the calling shell cannot steer it.

The courier's own folders, all owned by `courier`, under `/private/var/courier/.local/share/grid/courier/`:

| Path | Holds |
| --- | --- |
| `done/<id>-<UTC>/` | Published requests, with `result.txt` |
| `blocked/<id>-<UTC>/` | Refused requests, with `report.txt` |
| `failed/<id>-<UTC>/` | Errors, with `error.txt`. Move the two files back into the inbox to retry |
| `published.log`, `published.head` | The hash-chained log and its anchor (see below) |
| `FROZEN` | Present: every run stops. Read it and `alerts.log`, fix the cause, then delete it |
| `alerts.log` | Every alert (freezes, a dead FLYNN LIVES, waivers). ntfy comes later (D-089) |
| `watchdog-waiver` | Optional, see below |

`status.txt` in the shared folder is rewritten after every run: each request's outcome and report
lines (what the agents may see), or that the courier is frozen.

`published.log` holds hashes only: texts, branch names and request files appear as sha256. The plain
values are the action, the time, public repository names, commit ids and PR, issue and comment
numbers. Any edit breaks the chain, and the courier then refuses to run. On macOS the file gets the
append-only flag (`chflags uappend`) when it is created. The head is anchored twice (C-4):
`published.head` (line count and last hash; once it exists, a missing, shorter or different log is an
error) and the last line of every PR body the courier publishes, `<!-- courier-log seq=N head=... -->`,
which the courier reads back from GitHub before it publishes again. If the log cannot be written after
something was published, the request is FAILED with what did go out, and the courier freezes.

**Watchdog waiver (bootstrap only).** FLYNN LIVES cannot pass before its signed settings baseline is
merged, and that merge has to go through the courier. To let it through, write one line,
`until=YYYY-MM-DDTHH:MM:SSZ` (at most 7 days ahead), to `watchdog-waiver` as `courier`, mode 0600:
`echo "until=..." | sudo -u courier tee /private/var/courier/.local/share/grid/courier/watchdog-waiver` then
`sudo -u courier chmod 600` it. Every run that uses it raises an alert. Delete it once FLYNN LIVES is
green.

## For agents: making a request

Commit as `Joshua Bryan <45343084+rafe-walker@users.noreply.github.com>` with `TZ=UTC`. Then:

```bash
git bundle create /tmp/<id>.bundle origin/main..HEAD
sha256sum /tmp/<id>.bundle            # goes into bundle_sha256
```

```toml
version = 1
kind = "pr"                 # "pr": push + open/update the PR; "push": push only; "comment"
repo = "PlotNode-Field-Robotics/software"
branch = "wip/s2-example"   # branch on the bot fork
bundle_sha256 = "<64 lowercase hex>"
base = "main"
title = "One line"
body = """
What changed and why.
"""
# optional: bundle_ref = "HEAD" (when the bundle holds refs at different commits),
#           force = true (replace a fork branch that does not fast-forward), draft = true
```

A comment request has `kind = "comment"`, `repo`, `issue = <number>` and `comment = """..."""` only,
and no bundle. `base` must be `main`. A PR body may hold up to 65,408 characters (the courier appends
its log anchor). The inbox is `/Users/Shared/grid-courier/inbox/`: upload the bundle first. Then upload
the request as `inbox/.<id>.toml.tmp` and rename it to `inbox/<id>.toml`, so the courier never reads a
half-written request. Request ids are `[A-Za-z0-9][A-Za-z0-9._-]{0,79}`. You cannot list the inbox;
the outcome appears in `/Users/Shared/grid-courier/status.txt` after the next run. A private-list hit
shows only `private-identifier hit, request blocked`, and then the courier waits for Joshua.

## Residual risks

- The gate finds what it knows: structural shapes, canaries and the private list, in the forms listed
  under "Known limits" in `crates/privacy-gate/README.md`. A private fact that is in none of these (a
  new address, a paraphrase), or an identifier split across files or hidden by a transformation the
  gate does not decode, passes. The planned local second reader (SP-06) is not built yet.
- Root on the Mac (any `sudo`) can do anything, including rewriting the log and its local anchor.
  GitHub's copy of the anchor catches a log that lost lines it had when the last PR was published,
  but not one rewritten afterwards by root.
- A request's own text is shown back in `status.txt` only as the courier's report lines; the request
  and bundle themselves move into the courier's private folders.
- `gh` and `/usr/bin/git` are trusted. `gh` is checked for root ownership; git is Apple's.
- Publishing a comment is publishing: the courier checks the text, not what it asks for. For example,
  a `merge-request` comment still triggers SAILER.
