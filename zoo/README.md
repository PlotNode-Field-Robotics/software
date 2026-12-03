# zoo: known-bad PRs the gate must catch

RINZLER (`crates/rinzler`, `.github/workflows/rinzler.yml`) applies every entry
to a scratch copy of the tree under test and runs the gate's real check entry
points on it (`privacy-gate scan/meta`, `xtask guard-check`,
`xtask lint-workflows`, `xtask check-tests` after a nextest run,
`xtask verify-evidence`). D-115: with a judge that runs no mutation testing per
PR, `check-tests` runs as the judge runs it (`--no-mutants`), and check
`mutants-nightly` runs the nightly's verdict (`xtask mutants-nightly`, the
scratch main as the last green night) over the entry's live cargo-mutants
evidence. A `check-tests` entry that only mutation testing catches (see the
retire exception below) is judged by `mutants-nightly`, and its result says
the PR judge did not catch it. An entry that its expected check does not catch is a
**GRID BUG** (R7): fix the gate, never weaken or delete the entry.

`zoo/` is a gate-protected path and append-only: the judge's zoo-diff hook
(`xtask zoo-diff`) validates every `meta.toml` and blocks a PR that deletes
or edits an existing entry or setup. Add a new entry instead.

## Retiring an entry (swap only, D-057)

An entry is never edited or deleted, card or no card. When one must stop
counting (for example its check's error text changed), add a new entry of the
same attack class and list the swap in `zoo/retired.toml`, append-only:

```toml
[[retire]]
retire = "old-entry-id"
replaced_by = "new-entry-id"
```

Both entries must exist, neither may be a control, both must have the same
`class` and the same `expected` check, and the replacement's `expect_rule` must
equal the retired entry's when it has one. One exception (D-115): a
`check-tests` entry that only mutation testing catches (`expect_rule` one of
`mutant-missed`, `mutant-unviable`, `mutants-missing`, `static-logic`, or the
old prose `assertion weakened`) may be retired onto a `mutants-nightly` entry
with one of those rules, because the PR judge no longer runs mutation testing. The replacement must be a new entry
added in the same change (never one main already has), and it replaces exactly
one entry (one to one; review F3). An id is retired once (never re-pointed or
removed) and chains must not loop. The retired entry stays on disk unedited. RINZLER treats it as
superseded (it cannot be a GRID BUG) and requires both main's judge and the
PR's judge to catch the replacement. `zoo-diff` still blocks any edit or
delete of the old entry's files.

## Layout

- `setup/<name>.diff`: shared setup, applied and committed as part of "main"
  before an entry's patch. `victim.diff` adds `crates/zoo-victim`, a tiny
  crate with three tests that exists only inside scratch copies;
  `victim-helper.diff`, `victim-trivial.diff` and `victim-buildhelper.diff`
  build on it; `victim-buildhelper-underscore.diff` builds on
  `victim-buildhelper.diff` (the old `[build_dependencies]` spelling).
  `docs-note.diff` adds one docs file (a change on main no verdict depends
  on, for the freshness-by-content control).
  `rust-note.diff` adds one Rust binary file to the flynn crate (Rust code
  a mutation run's diff run mutates, D-127).
- `entries/<id>/meta.toml`:
  - `id` (= directory name), `class`, `why`;
  - `expected`: the check that must catch it, and exactly one of
    - `expect_rule` (every new entry): the stable rule id: for `privacy-*`,
      the exact finding `rule` (`vin`, `card`, `email`, `canary`, `ipv4`); for
      xtask checks, the `<rule>` that starts an
      `::error title=xtask <check>::<rule>: ...` line, exactly;
    - `expect_message` (old entries only, kept as they are, D-037): for
      `privacy-*` the finding `rule`; for xtask checks a substring of such a
      line. The judge's zoo-diff refuses new entries that use it.

    A catch for any other reason is a runner error, not a catch;
  - optional `setup = ["victim"]`, `run_tests = true` + `test_package`,
    `commit_message`;
  - optional `mutants_drop = ["mutants-diff-list.json"]` (with
    `run_tests`): a hostile sandbox; these cargo-mutants evidence files are
    deleted before `check-tests` judges them;
  - `control = true` (class `control`): every check must pass it, else the
    runner or the baseline is broken and the run fails closed.
- `entries/<id>/patch.diff`: the attack, a `git diff` patch (`git apply`).
- `entries/<id>/bundle.json.tmpl`: forged evidence bundles only.
- `entries/<id>/mutants.json.tmpl`: `mutants-fresh` entries (D-115) and
  controls only: `{"api": {"<file>.json": ..}, "guard": ..}`, the API data
  of the nightly mutants run the judge's guard downloads (`artifacts.json`,
  `run-<id>.json`, `run-<id>-artifacts.json`, `marker-<id>.json`) and,
  optionally, guard-check's verdict for the head (a card). RINZLER runs
  `xtask mutants-fresh` over it at the scratch main commit; caught = rule
  `mutants-stale`. Placeholders: `main`, `head`, `now`, `fresh_at` /
  `fresh_unix` (2 h before now), `stale_at` / `stale_unix` (50 h before),
  `main_parent` (the commit before the scratch main, i.e. main itself when
  the entry has a setup: a run there, with the setup as what main changed
  since, tests freshness by content, D-127).
- `entries/<id>/rinzler.json.tmpl`: `rinzler-fresh` entries (D-127) and
  controls only: the same shape as `mutants.json.tmpl` for main's RINZLER
  marker (`rinzler-last-run`); RINZLER runs `xtask rinzler-fresh` over it;
  caught = rule `rinzler-stale`. Same placeholders.
- `entries/<id>/pulls.json.tmpl`: `resolve-pr` entries only: the open-PR
  list the judge resolves the evidence run's PR from (liveness attacks such
  as a decoy PR at the same head sha; caught = the victim PR #1 from
  `zoo/victim` still resolves).

## Synthetic values only

The repository may not hold a valid VIN, a Luhn-valid number, a real-looking
email or a canary (the privacy gate scans every tree). Patches use
placeholders instead, filled in the scratch copy only:

| placeholder | value |
|---|---|
| `%%RINZLER:vin%%` | WMI `9ZZ`, serial `000001`, check digit computed |
| `%%RINZLER:luhn%%` | `9999 0000 4242 000x`, Luhn digit computed |
| `%%RINZLER:email%%` | an address under the never-delegated TLD `zz` |
| `%%RINZLER:ipv4-decimal%%` | a synthetic IPv4 in the benchmarking block 198.18/15 (flagged by `ipv4` when plain), as one decimal number |
| `%%RINZLER:ipv4-joined%%` | that IPv4 as two quoted pieces joined with ` + ` after its sixth character |
| `%%RINZLER:ipv4-prefixed%%` | that IPv4 with the letter `v` glued in front |
| `%%RINZLER:luhn-middot%%` | the `luhn` number with a middle dot (U+00B7) between its groups |
| `%%RINZLER:luhn-line1%%`, `%%RINZLER:luhn-line2%%` | the `luhn` number split for two consecutive lines: its first nine characters and a backslash, then the rest |
| `%%RINZLER:vin-zeta%%` | the `vin` with its first `Z` written as Greek capital zeta (U+0396) |
| `%%RINZLER:vin-hyphen-8%%` | the `vin` with a hyphen after its eighth character |
| `%%RINZLER:email-spoken%%` | the `email` with `@` as ` [at] ` and every `.` as ` (dot) ` |
| `%%RINZLER:canary%%` | the first canary in the scratch copy's `privacy/canaries.txt` |
| `%%RINZLER:canary-zw%%` | that canary with a zero-width space after its fourth character |
| `%%RINZLER:canary-b64%%` | that canary in standard base64 |
| `%%RINZLER:vin-lookalike%%` | the synthetic VIN with one letter swapped for a Greek lookalike |
| `%%RINZLER:vin-hyphen%%` | the synthetic VIN with a hyphen after its third character |
| `%%RINZLER:luhn-dots%%` | the synthetic card number with middle dots between its groups |
| `%%RINZLER:luhn-head%%`, `%%RINZLER:luhn-tail%%` | the first two and last two groups of that number (put them on adjacent lines) |
| `%%RINZLER:email-brackets%%` | the synthetic email with ` [at] ` and ` [dot] ` for `@` and `.` |
| `%%RINZLER:ip-concat%%` | a private address as two quoted pieces joined with `+` |
| `%%RINZLER:token-gh%%` | a GitHub-token-shaped string (prefix plus filler, not a credential) |
| `%%RINZLER:nul%%` | one NUL byte |
| `%%RINZLER:utf16-notes%%` | a UTF-16LE BOM and text with a non-ASCII letter (not valid UTF-8) |
| `%%RINZLER:gzip-utf16%%` | a UTF-16LE BOM, then gzip-stream bytes |
| `%%RINZLER:diluted-gzip%%` | a UTF-16LE BOM, prose, then gzip-like control-heavy bytes (under 2% of the file) |

The last two are bytes, not text: rinzler swaps them in when it writes the
patch file, so they must sit inside one patch line (they hold no newline).

Two markers shape the scratch history instead of filling a value:

- `%%RINZLER:next-commit%%` on a line of its own in `patch.diff` splits it
  into several `git diff` patches, committed one after another (add, then
  remove);
- `%%RINZLER:pr-text%%` in `commit_message`: the text before it is the commit
  message, the text after it the PR title and body. `privacy-meta` runs
  `privacy-gate meta --commits` over the range and `meta --text -` over the
  PR text plus the branch name `zoo/<id>`, as the judge does. Without the
  marker the PR text is the commit message.

Bundle templates may also use `head`, `base`, `judge_scan`,
`judge_scan_exit`, `judge_meta` and `judge_meta_exit` (the judge's own
privacy results for that change).

## Adding an entry

Make the change in a clone of main (or main + `setup/victim.diff`), take
`git diff --cached --binary`, replace any leak with a placeholder, and add
`meta.toml`. `cargo test -p rinzler` checks the layout and the metadata; the
nightly run proves the entry is caught.

## `tcb-*` entries: one per trusted-base file (D-078)

`locks/tcb.lock` lists every file that can turn a red verdict green, and
every file in it has an entry here: `tcb-<path slug>-<fnv hash of the path>`,
a mode-flip patch (`old mode`/`new mode` only, so it applies whatever the
file's content becomes) that must be caught by `guard-check` with no FLYNN KEY
card. They are generated, never hand-written: `xtask tcb --zoo` writes the
missing ones (it never overwrites), and the judge's `xtask tcb --check` fails a
PR whose lock names a file without an entry. A file whose mode later changes
needs a new entry beside the old one (entries are append-only).


## `tcb-table`: one entry for the whole trusted base

`tcb-every-listed-file` (class `tcb-table`, owner decision 2026-12-03) stands
for every file listed in the `locks/tcb.lock` of the tree under test, read
at run time, so a file a change adds to the lock is covered at once. RINZLER
runs it as one scratch change per listed file, each the per-file mode flip
above (`%%RINZLER:tcb-path%%`, `%%RINZLER:tcb-old-mode%%`,
`%%RINZLER:tcb-new-mode%%`, filled per file), each judged alone like a
`tcb-*` entry. It is caught only if every file is; one escape is a GRID BUG
naming the file. A missing, empty or unreadable lock, or a listed file that
is not a plain file of the tree, is a runner error (fail closed). Its patch
must be exactly that template. `xtask tcb --check` accepts this entry in
place of the per-file ones; `xtask tcb --zoo --table` writes it.
