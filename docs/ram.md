# RAM: the requirements ledger as plain files (stage 2)

RAM (Requirements Accounting Manifest) keeps every IDEA, REQ, CARD, TEST and
REG as an append-only, hash-chained list of files under `ram/`, checked by
`xtask ram-check` (gate code; watch-only until a card makes it blocking).
Basis: D-164 #2 #3, D-008, D-019 #28, D-072, D-076, D-108. Stage 3 moves
the records into DISC; section 3 makes that mechanical. The tracer (S2),
LORA verifier (S4) and REQ extraction (S6) build on sections 1 and 2.

## 1. IDs

`<KIND>-<AREA>-<NNNN>`, for example `REQ-TOWER-0007`, `IDEA-KB-0012`.
- `KIND` is `IDEA REQ CARD TEST REG` and equals the record kind; `AREA` is 2
  to 12 of `A-Z` then `A-Z0-9`; `NNNN` is four digits, `0001` to `9999`.
- Stable and never reused: no later `propose` or `split` may create an ID
  again, even after a tombstone (`ram-id-reused`).

Other references: decisions `D-NNN` (3 or 4 digits), utterances `U-` plus 1
to 64 of `a-z0-9` (defined by the LORA tool; S4 checks them), and REQ
revisions `ID@rev` (`REQ-TOWER-0007@2`; tracer tag `/// satisfies: REQ-TOWER-0007 rev 2`).

## 2. Files

- One file per record: `ram/<seq>-<ID>.ram`, `seq` as six digits
  (`ram/000012-REQ-TOWER-0007.ram`), plus `ram/HEAD`: `seq: <last seq>` and
  `head: <64 hex chain hash of that record>`, two lines (absent while there
  are no records). Every append rewrites HEAD, so parallel appends collide
  in git, and BEACON has one line to checkpoint. Nothing else lives in `ram/`.
- `seq` starts at 0 and has no gaps; it is THE order. Files are never edited
  or deleted: a PR's `ram/` must hold every base file byte for byte and may
  only add files after the base's last `seq`. Two PRs that add the same
  `seq` conflict: the later one renumbers and re-chains.
- A file is its own canonical bytes: printable ASCII and LF only, fixed
  field order, decimal numbers without leading zeros, lowercase hex, one
  final LF, no trailing spaces. Parsing then writing must give the same bytes.
- Layout: header lines, an empty line, then the payload (every byte after
  it). A text-bearing payload ends with `text-sha256`, an empty line, the text.

```text
v: 1
seq: 3
kind: 2
sv: 1
sver: 1
prev: <64 hex: chain hash of seq 2; zeros for seq 0>
phash: <64 hex>

id: REQ-TOWER-0001
op: propose
rev: 1
source: D-008 D-164
from: IDEA-TOWER-0001
text-sha256: <64 hex>

The gate refuses a change to a protected path without a valid card.
```

Payload fields, in this order, each at most once: `id op rev source from
split-from into covers test reason review decision card envelope approves
text-sha256`. Lists (`source from covers approves`) are space-separated,
sorted and unique; `approves` items are `ID:op:rev:phash`, `phash` being the
approved record's payload hash, so a card approves that exact content (it
holds no `seq` or `prev`, so it survives renumbering).

## 3. Ledger-envelope fields as used (ledger-envelope.md, approved by D-164 #3)

| Field | RAM value |
|---|---|
| `v`, `sv` | 1 and 1 (stored) |
| `seq` | stored; gap-free from 0 |
| `kind` | stored: IDEA 1, REQ 2, CARD 3, TEST 4, REG 5 (0 stays the seal) |
| `sver` | stored: the record's number among records of its ID, from 1 |
| `phash` | stored: `H("grid/payload/1" ‖ payload)` |
| `prev` | stored: chain hash of record `seq-1` |
| `epoch`, `t` | 1 and 0, not stored (RAM has no clock) |
| `stream` | not stored: first 8 bytes of `H("grid/ram/stream/1" ‖ ID)`, big-endian |
| `label`, `flags`, `basis` | not stored: with a `card`, label 4 (`joshua`), flag b0 and basis = the card's `envelope`; else label 1 (`ai-guess`), flags 0 |
| `plen` | not stored: payload length |

Chain hash: `H("grid/disc/1" ‖ the 105-byte header ‖ basis if present)`, the
header packed big-endian in the order of ledger-envelope.md §1. Text hash:
`text-sha256 = H("grid/ram/text/1" ‖ text)`. `H` is SHA-256.

**Into DISC (stage 3):** payloads, `phash`, `kind`, `stream`, `sver` and
text hashes carry over unchanged. `seq`, `prev`, chain hashes, seals, times
and labels are re-derived by TRON, so RAM chain hashes are not DISC's.

**Signed envelopes (S5).** A CARD's `envelope` is the SHA-256 of the signed
`grid-approval/1` bytes (`kind answer`). The envelope and its signature are
stored as `approvals/<envelope>.approval` in the PR-comment form (fences
`grid-approval` and `grid-approval-signature`, packed when large). They are
append-only, outside `ram/`, and not on a protected path: the signature is
the protection. Into DISC they carry over byte for byte, as the blob that
the CARD's `basis` names.

## 4. Operations and lifecycle

States: `proposed`, `accepted`, `deferred`, `rejected`, `merged-into`,
`tombstoned`; the first three are "live". No record stores a state: a replay
computes it. `implemented` and `verified` come from evidence (tracer, S2).

| Op | From | To | Card | Extra fields |
|---|---|---|---|---|
| `propose` | (new ID) | proposed | no | text; see kind fields |
| `revise` | proposed | proposed | no | rev+1, new text, kind fields |
| `revise` | accepted, deferred | same | yes | as above |
| `accept` | proposed, deferred | accepted | yes | REG: needs a `test` |
| `defer` | proposed, accepted, deferred | deferred | yes | `reason`, `review` (YYYY-MM-DD) |
| `reject` | proposed, deferred | rejected | yes | `reason` optional |
| `merge` | proposed, accepted, deferred | merged-into | yes | `into`: a live ID of the same kind, not itself |
| `split` | (new ID) | deferred | yes | `split-from`: an accepted ID of the same kind; `reason`, `review`, text |
| `tombstone` | any but tombstoned | tombstoned | yes | `decision` (D-NNN) |

Every other pair is illegal (`ram-lifecycle`). Per kind:
- IDEA and REQ: every op. Both need `source`; a REQ may cite IDEAs in `from`.
- TEST: `propose`, `revise`, `accept`, `tombstone`. Needs `covers` (REQ
  revisions) and `test` (its path, `[A-Za-z0-9_:./-]`, at most 200 bytes).
- REG: `propose`, `revise`, `accept`; `test` optional. Never tombstoned.
- An accepted TEST or REG is not emptied under its name (build-gate-tower.md
  §4.1): a revise needs a card, keeps `test` and still covers every REQ ID
  it covered.
- CARD: `propose` only. Needs `envelope` (the approval-envelope digest, 64
  hex) and `approves`.

Split (D-108): the built part keeps its ID (narrowed by a carded `revise`);
the rest is a new `deferred` ID made by `split`. Every run prints every
deferred item with its reason and review date; nothing hides one.

## 5. Text and revision rule (D-072)

- `propose` and `split` carry `rev: 1`; `revise` carries the last rev + 1
  and a text whose hash differs from the last one; every other op carries
  the current rev and no text.
- `text-sha256` (domain-tagged `grid/ram/text/1`) must match the text. Rewording a file in place fails the
  append-only check; rewording without the rev bump fails `ram-text-rev`.
- Text and `reason` are public (D-076): product behaviour only, no amounts,
  places, makes or people. The check refuses non-ASCII, tabs, trailing
  spaces and any run of five or more digits (`ram-text-public`); the privacy
  gate stays the authority. Text is at most 4096 bytes, `reason` 200.

## 6. Proposing versus changing state (D-008)

Proposing (`propose`, `revise` of a proposed item) is free. Every other op
names `card: CARD-...`: a CARD created at a lower `seq` whose `approves`
holds `ID:op:rev:phash` for this record. An envelope digest backs one CARD
only, and each approval is used once. The typed hook `CardVerifier` gets
the card and the whole record and checks the signed envelope. Base records
are verified only with `--reverify-all`, which the check uses once it is
blocking.

The envelope verifier (S5) is used when main's `allowed_signers` pins a
`grid-approval` key for `joshua` and `FLYNN_KEY_FP` matches it. Its options
are `--approvals DIR --allowed-signers FILE --flynn-key-fp FP --now UNIX`:
give all four or none. It refuses the card (`ram-card-unverified`) unless:
- `approvals/<envelope>.approval` exists and its envelope hashes to that name;
- the one verifier (`flynn::approval::verify`) accepts it as `kind answer`,
  scope `PlotNode-Field-Robotics/software`, namespace `grid-approval`, with
  no rule-set fingerprints. It must be signed by the FLYNN KEY (role limits),
  and its `approves` must equal the CARD's list exactly: one press accepts the
  whole list (D-166 #1);
- the envelope is not expired at `--now` when the carded record is new in the
  PR. A record that ram-check finds in the base was time-checked when it
  landed, so under `--reverify-all` it replays as of the envelope's
  `created`. This holds only because the base is main's own export: the
  blocking workflow must pass main's tree as `--base-dir` and main's
  `allowed_signers`, never the PR's;
- no other stored envelope with a valid pinned signature carries its nonce
  (single use);
- `approvals/` keeps every file of the base's `approvals/` byte for byte
  (`ram-approvals-append-only`; checked whenever the four options are given).

The envelope's `answers` are bound only through its digest: ram-check takes
them from the envelope, and QUORRA checks them against its own cards. A
`kind answer` envelope names no rule set (`policy` is empty).

Without a pinned key, the stage-2 verifier refuses every card, so only
proposals pass.

## 7. P1 and P2 checks

- `ram-p1-req-untested`: an accepted REQ with no live TEST that covers its
  current revision. It fires on accepted REQs only, never on proposed ones.
- `ram-p1-missing-id`: a `from`, `split-from`, `into`, `covers` or `card`
  that names an ID not created earlier, or a live record that still cites a
  tombstoned ID.
- `ram-p1-req-deleted`: an ID present in the base and absent from the PR.
  Removal is only a carded `tombstone` naming a decision.
- `ram-p2-idea-orphan`: an accepted IDEA that no live REQ cites in `from`.
- `ram-p2-deferred-stale`: a deferred item whose review date is before
  `--today` (stale; it must be decided again, by card).
- Proposed IDEAs still waiting for a decision are listed, not refused.

Other rules: `ram-parse`, `ram-canonical`, `ram-append-only`, `ram-chain`
(seq, `prev`, `phash`, `sver`, kind versus ID), `ram-head`, `ram-card`.

Run: `xtask ram-check --dir ram --today YYYY-MM-DD (--base-dir DIR |
--genesis) [--reverify-all]`. `DIR` is the base tree (`xtask export-tree
--paths ram --out DIR`); its `ram/` is the base, none = empty. `--genesis`
says there is no base. Files over 64 KiB or more than 1,000,001 entries
fail. Exit 0 clean, 1 findings, 2 usage. Watch-only: not part of `ci-ok`.

## 8. The writer: `xtask ram-seal`

`xtask ram-seal --dir ram --draft FILE --today YYYY-MM-DD [--dry-run true]`
turns a plain draft into canonical records after the ones already in `--dir`.
It fills `seq`, `sver`, `rev` (when left out), `text-sha256`, `phash` and
`prev`, runs the whole `ram-check` over the old and the new records, and
writes nothing if the check finds anything. It never overwrites a file. The
same draft over the same `ram/` always gives the same bytes.

Draft format, printable ASCII and LF only:

```text
# comment lines and blank lines between lines are ignored
record REQ-TOWER-0002 propose
source: D-008 D-164
from: IDEA-TOWER-0001
| The first line of the text.
|
| A text line is `|` (empty line) or `| ` and the line.
```

- `record <ID> <op>` starts an entry. Then `key: value` lines, each key at
  most once, from: `rev source from split-from into covers test reason
  review decision card envelope approves`. Lists are space-separated; the
  writer sorts and de-duplicates them. `rev` may be left out: 1 for `propose`
  and `split`, the last rev plus 1 for `revise`, the current rev otherwise.
- The text is the `|` lines, after the fields; no field may follow it. An op
  that carries a text (`propose`, `revise`, `split`) needs one; any other op
  takes none.
- A CARD record carries no `card`. Ops that need a card are accepted by the
  writer only if `ram-check` accepts them, so until the approval envelope
  exists (slice S5) only proposals seal.

## 9. The tracer: tags, `ids.lock`, `ids-check` (S2)

A test names the REQ revision it checks with a doc comment, read with `syn`
from the tests the inventory sees (both workspaces):
`/// satisfies: REQ-TOWER-0007 rev 2`. `xtask ids-lock` writes `locks/ids.lock`,
one line per tag, `ID@rev <nextest binary id> <test name>`, sorted. `xtask
ids-check` (watch-only) reads `ram/` and the lock from the commit and refuses:
`tracer-ram-unclean` (ram-check has findings), `tracer-malformed` (any doc line
with `satisfies` and a colon that is not exactly the tag), `tracer-ambiguous`
(two fns share the test's binary id and name), `tracer-conditional` (a `cfg`
other than plain `cfg(test)` on the fn or a module around it), `tracer-phantom`,
`tracer-stale-rev`, `tracer-req-not-live`, `tracer-test-not-run` (the test
did not run and pass in this run's evidence) and `tracer-lock-stale`.

What a link means, and does not:
- A tag links a REQ to a test that ran and passed in this run. It does not
  show the test checks anything: the tracer cannot catch a trivially passing
  test. That is the job of requirement-anchored mutation (build-gate-tower.md
  section 5.2, a nightly feature) and of card review.
- Proposed and deferred REQs link too, on purpose: a tag may come before the
  REQ is accepted. Only rejected, merged and tombstoned REQs refuse a tag.
- A tag on code that is not a test is ignored.

## 10. In the judge: watch-only (D-164 #4)

The judge's job `capture-watch` (docs/gate.md) runs `ram-check`, `ids-check`
and `lora-verify` on every judged PR with main's xtask. Their findings are
warnings and never change `ci-ok`.
- `ram-check`: the PR's `ram/` and `approvals/`, with main's exported tree as
  `--base-dir`. The card options are passed only once main's
  `locks/allowed_signers` pins a `grid-approval` key.
- `ids-check`: with the judge's own nextest list and JUnit for that head.
- `lora-verify`: the LORA certificate lives at `lora/lora.cert` (not a
  protected path, so a LORA run needs no card). The pin is main's
  `locks/lora.pub`, and the previous certificate is main's `lora/lora.cert`
  (`--prev-cert`), or `--prev-cert none --genesis` when main has none.

One small card makes them blocking at stage 2 exit: it adds the steps to
`ci-ok` in the same press as the grid-approval key pin.
