# Migrating approvals to `grid-approval/1` (D-067)

One envelope for every approval: guard cards, the MIRACLE, merge requests and
rotations of the FLYNN KEY. The code lives in `crates/flynn/src/approval/`
(envelope, the one verifier, code phrase, enrolment) and in
`crates/xtask/src/approval.rs` (merge requests).
Word list: `locks/approval-words.txt` (BIP-39 English, MIT, byte-exact).

## Step 1: this change (bootstrap card, old format)

- Lands with one guard card signed in the **old** `flynn-guard/1` format
  (`flynn approve <PR> --key ...`, the default format).
- After it merges, the judge accepts **both** formats:
  - `flynn-guard/1`: as before, namespace `grid-guard`.
  - `grid-approval/1`: fences `grid-approval` / `grid-approval-signature`,
    namespace `grid-approval`, verified by `flynn::approval::verify::verify`.
- A `grid-approval/1` card can pass only once `locks/allowed_signers` has a
  `grid-approval` key with principal `joshua` (step 2). Until then it fails
  closed ("exactly one joshua key").
- Every accepted card, in either format, gets a D-045 code phrase.
  `xtask guard-check` prints it, and its output goes to the summary of the
  judge's guard job and of SAILER's `guard-approve` job (both use
  `.github/actions/judge-guard`). `flynn approve` shows the same phrase in the
  card's SUMMARY. No workflow changed for this.
- `xtask check-merge-envelope` exists, but `merge.yml` still uses
  `check-merge-request` (`merge-request: <sha>`).

## Step 2: the migration card (one press, batched with D-043 and D-047)

This is the **last old-format card**. The judge checks it against main's
`allowed_signers`, which has no `grid-approval` key yet. From the next merge
on, cards are made with `flynn approve <PR> --format grid-approval/1 --key ...`.
It changes:

1. `locks/allowed_signers`:
   - The FLYNN KEY line becomes
     `joshua namespaces="grid-approval,grid-miracle" <key>`.
     Dropping `grid-guard` makes the judge refuse old-format cards, so there
     is no flag to flip. The key stays on this one line: a key listed twice
     with different namespace sets is refused (one key, one set).
   - New: `recovery namespaces="grid-approval" <key>`. That is the second
     Mac's key; `flynn recovery-enrolment` prints the steps and the line.
   - New: one `reviewer namespaces="grid-approval" <key>` per reviewer key
     (plain P-256).
2. `locks/miracle.toml` and its `.sig`: re-signed, because `allowed_signers`
   changed. Batch this with the new SAILER baseline (D-047).
3. `.github/workflows/merge.yml`:
   - Trigger on the envelope comment, not on `merge-request: `.
   - Call `xtask check-merge-envelope` instead of `check-merge-request`.
   - Swap the in-lock re-check for the same command.
   - The author comes from the head commit's authorship trailer (D-048),
     as the builder key's fingerprint.
   - **Advisory until SAILER verifies signatures (review-final F10).** The
     trailer is commit-message text the PR author writes, so "author is
     not the signer" (D-048) can be met with any other fingerprint. It
     stays advisory until SAILER takes `--author` from the **verified**
     signature on the head commit (`git verify-commit` against the builder
     keys), never from trailer text. Until then a merge request is only as
     strong as the reviewer's own check of who built the change.
4. `flynn approve`: default `--format` becomes `grid-approval/1`.
5. Docs: `tools/flynn/README.md` (FLYNN KEY rules, namespaces) and
   `docs/gate.md`.

**The D-045 code phrase is 33 bits.** It is for checking by eye that the
approval on the phone is the one on the card. It is not a defence against
someone who chooses the envelope bytes: finding a second envelope with the
same phrase takes about 2^33 tries, which is cheap.

## Step 3: MIRACLE as `kind miracle` (later)

The MIRACLE file is still signed in `grid-miracle`. Re-signing it as a stored
envelope needs a rule for checking a stored approval after it has expired. The
verifier checks `now` at the time of use, and an envelope lives at most
7 days. Once that is settled, drop `grid-miracle` from the FLYNN KEY line.

## `kind answer`: one press per QUORRA round (S5, D-166 #1)

- `what` = `answers` (one per question card: `card`, `situation` as
  `sha256:<hex>`, `choice`; sorted by card) and `approves` (RAM approvals
  `ID:op:rev:phash`, sorted, accepted as one list), then `digest`. At least
  one of the two lists is non-empty. Only the FLYNN KEY signs it (D-066).
- `approval::answer::render` draws the card text from the envelope alone,
  ending in the D-045 code phrase.
- A RAM CARD names the envelope by the SHA-256 of its signed bytes. The
  signed envelope is stored as `approvals/<digest>.approval`. `xtask
  ram-check` verifies it with `approval::answer::verify_ram_card` once a
  `grid-approval` key is pinned (docs/ram.md §3 and §6). Until step 2 of
  this page, no such key exists, so no RAM card is trusted.
- Signing one needs no workflow or guard change: the envelope file and the
  CARD record are on unprotected paths. The question-card tool that makes
  the envelope on the Mac comes with QUORRA (S7).

**Stored approvals after expiry, for RAM cards [design, S5; Joshua can
veto].** The rule left open in step 3 is settled for RAM only. An answer
envelope is time-checked once, when the record it approves is judged against
main. After that the record is in main's tree, and a replay under
`--reverify-all` checks it as of the envelope's `created`. Everything else is
checked again: signature, pinned key, role, scope, the exact list and the
nonce. "In the base" comes from ram-check's own comparison with the base tree,
never from the record. The base must be main's export (`--base-dir`), with
main's `allowed_signers`. The MIRACLE keeps its own rule (step 3).

## Rotating the FLYNN KEY (D-043, D-044)

- A `rotate` envelope is signed by `recovery` or `joshua`.
  - `what` = the fingerprint it replaces, plus the new key line.
  - `not_before` must be at least 24 h after `created`, and before `expires`.
  - The verifier refuses it until `not_before`.
  - `created` is the signer's word, so the hold does not rest on it alone
    (review-final F5). The caller passes `Want::first_seen`: the time its
    own judge or ledger first recorded the envelope, from its own clock,
    appended to its log when the envelope is posted. The verifier refuses
    a `rotate` without one (`first-seen-missing`), one whose `created` is
    more than 10 minutes before it or 5 minutes after it
    (`created-not-when-seen`: a backdated envelope is refused, not held
    for less), and one checked less than 24 h after it (`not-yet-valid`).
    The caller that applies rotations (PORTAL/ALAN, not built yet) must
    keep that first-seen log.
- `approval::enrol::rotate_notice` writes the phone notice that goes through
  ntfy when the envelope is made.
- Applying a rotation (new `allowed_signers` line, new `FLYNN_KEY_FP`) is
  PORTAL/ALAN work. It is not built yet.

## Not done here

- **Kani:** the repo does not use Kani yet (only experiment E8), so the
  harnesses are still to do. Until then, property tests in
  `crates/flynn/tests/approval.rs` cover the same ground:
  - canonical round-trip;
  - one-byte changes never pass as the original;
  - the time boundaries;
  - the role limits;
  - the phrase bit split.
- **Kinds `override`, `install`, `redact`:** reserved in the format, but
  their `what` is not built, so they are refused.
- **`ci-ok`:** the check-run itself does not carry the phrase. The guard job
  in the same judge run shows it.
