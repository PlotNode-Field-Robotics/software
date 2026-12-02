# COURIER

The courier is the only way anything reaches a public GitHub repository (D-050, D-055). It runs only on
Joshua's Mac. Cloud agents never hold a public push credential. Instead they drop a git bundle and a
request file into the courier's inbox. The courier checks everything with the privacy gate and the
Mac's private identifier list, and only then pushes to the bot fork and opens or updates the PR, or
posts the comment.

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
   bundle, and with `~/.config/grid/private-identifiers.txt`:
   - every object the push would add (`<upstream main>..<head>`): every blob of every commit (not only
     the last one), tree entry names and raw commit objects. Plain, folded (zero-width, look-alike,
     fullwidth) and decoded (base64, hex, escapes) forms are all checked;
   - commit metadata: author and committer against `privacy/identities.txt`, and the time zone (must
     be `+0000`; the gate's pre-cutoff warning blocks here too);
   - every public text: branch, base, PR title and body, comment, and the bundle's ref names.
4. **Hidden characters** (`hidden-char`): zero-width, bidi, format, tag and variation characters, and
   raw control characters, in commit objects, path names, UTF-8 blobs and every public text. Path
   names and commit objects that are not valid UTF-8 are refused too. All of these are refused
   outright, even when they hide nothing the gate knows.

A hit **blocks** and names the location (`file:line`, `commit:<sha>`, `request:<field>:<line>`) and the
rule, never the matched value. Nothing is ever stripped or rewritten. If a file's own path holds an
identifier, the path is shown as `<path-name>`.

Only then: `gh` must be the root-owned `/usr/local/bin/gh`, logged in as `plotnode-grid-bot` (checked
with `GET /user`). The courier pushes exactly the scanned commit to
`https://github.com/plotnode-grid-bot/software.git` as `refs/heads/<branch>`, then reads the branch back
and requires the same commit. Then it opens or updates the PR (`POST`/`PATCH /pulls`, body on stdin),
and requires that GitHub reports exactly that commit as the PR's head; or it posts the comment.

Never: a push to `main` or any protected branch name, a push to any org repository, a tag, a token in
the courier's hands (`gh auth git-credential` gives it to git directly), or the private list in any
output, log, report or test.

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

One-time setup on the Mac (already done in stage 0, except the last check):

- the bot login: `GH_CONFIG_DIR=~/.config/gh-grid-bot /usr/local/bin/gh auth login --web --scopes public_repo,workflow`,
  done in the browser while signed in as the bot. The courier refuses to run if
  `~/.config/gh-grid-bot/hosts.yml` is readable by group or others (`chmod 600` it);
- the private list: `~/.config/grid/private-identifiers.txt`, one identifier per line, `#` comments.
  It must not be writable by group or others and must list at least one identifier.

## Use

```bash
/opt/grid/bin/courier run --dry-run   # check everything, publish nothing, move nothing
/opt/grid/bin/courier run             # publish what is clean
/opt/grid/bin/courier verify-log      # check published.log's hash chain
```

Exit codes: 0 means nothing was blocked or failed; 1 means something was blocked; 2 means an error or
a failed request. The courier re-executes itself with a fixed environment (`PATH=/usr/bin:/bin`,
`HOME`, no git or gh variables), so variables from the calling shell cannot steer it.

Folders, all mode 0700, under `~/.local/share/grid/courier/`:

| Folder | Holds |
| --- | --- |
| `inbox/` | Requests waiting to run |
| `done/<id>-<UTC>/` | Published requests, with `result.txt` |
| `blocked/<id>-<UTC>/` | Refused requests, with `report.txt` (locations and rules only) |
| `failed/<id>-<UTC>/` | Errors, with `error.txt`. Move the two files back into `inbox/` to retry |
| `published.log` | Hash-chained JSON lines (see below) |

`published.log` holds hashes only: texts, branch names and request files appear as sha256. The plain
values are the action, the time, public repository names, commit ids and PR, issue and comment
numbers. Any edit breaks the chain, and the courier then refuses to run. On macOS the file gets the
append-only flag (`chflags uappend`) when it is created.

There is no daemon yet. A launchd timer that runs `courier run` comes later.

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
and no bundle. Upload the bundle first. Then upload the request as `inbox/.<id>.toml.tmp` and rename
it to `inbox/<id>.toml`, so the courier never reads a half-written request. Request ids are
`[A-Za-z0-9][A-Za-z0-9._-]{0,79}`.

## Residual risks

- The gate finds what it knows: structural shapes, canaries and the private list. A private fact that
  is in none of these (a new address, a paraphrase) passes. The planned local second reader (SP-06)
  is not built yet.
- Anything running as Joshua's user can edit the private list, the courier's folders and the log
  (the append-only flag can be cleared by the same user). The courier detects a broken log chain but
  cannot stop a careful rewrite of the whole log by that user.
- `gh` and `/usr/bin/git` are trusted. `gh` is checked for root ownership; git is Apple's.
- Publishing a comment is publishing: the courier checks the text, not what it asks for. For example,
  a `merge-request` comment still triggers SAILER.
