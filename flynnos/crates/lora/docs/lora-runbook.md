# LORA runbook (Mac, v0)

LORA checks that nothing the owner said is lost (D-014) and signs a text-free
certificate (D-164, D-167). This page is the owner's checklist. Private words
never leave the Mac: only ids, counts and hashes are in the certificate, and
the certificate is the only thing that is committed.

## One-time steps (owner)

1. Make a private folder that is not inside any git clone, for example
   `mkdir -m 700 ~/lora-private`. Everything LORA keeps secret lives here:
   the signing key, the hex utterance key, the state file.
2. Make the LORA signing key. It must be an ecdsa-sha2-nistp256 key, and it
   must have no passphrase (D-167: no Touch ID per run):

   ```text
   ssh-keygen -t ecdsa -b 256 -N "" -C lora -f ~/lora-private/lora-sign
   chmod 600 ~/lora-private/lora-sign
   ```

   `ssh-keygen` ships with macOS. The private file `lora-sign` never leaves
   the folder and is never pasted anywhere. `lora-sign.pub` is public.
3. Make the utterance key (a different thing: it keys the utterance ids). Any
   16 or more random bytes, as hex, in a file:

   ```text
   od -An -vN32 -tx1 /dev/urandom | tr -d ' \n' > ~/lora-private/utterance.hex
   chmod 600 ~/lora-private/utterance.hex
   ```

   Back both files up somewhere private. Losing the utterance key means the
   ids change and the history cannot be extended.
4. Pin the public key with ONE FLYNN KEY card (D-167 #1). The pull request
   adds exactly one file, `locks/lora.pub`, in `software`:

   ```text
   # LORA signing key (D-167). One ecdsa-sha2-nistp256 public key line.
   ecdsa-sha2-nistp256 <the base64 text of lora-sign.pub> lora
   ```

   Take the line from `~/lora-private/lora-sign.pub` (it is one line:
   type, base64 blob, comment). Check that the file in the PR has `#` lines
   and exactly one key line, nothing else. The pull request title can be
   "locks: pin the LORA signing key (D-167)". It needs the card because
   `locks/` is protected; after the merge no card is needed per LORA run.

## How a run works

Inputs, all on the Mac:

- the source folder: `docs/source` in the private `everything-app` clone (the
  owner's saved words, `*.md`, append-only);
- the IDEA quotes file and the dispositions file (the same ones LORA v0
  already reads);
- the state file (kept in `~/lora-private`, sealed with the utterance key; it
  refuses any edit, truncation or removal of an already recorded source file);
- the two keys from the folder above.

Command (from a build of this crate, `cargo build --release -p lora` inside
`flynnos/`; the binary is `target/release/lora`):

```text
lora run \
  --source-dir  <private everything-app clone>/docs/source \
  --ideas       <ideas file> \
  --dispositions <dispositions file> \
  --state       ~/lora-private/state \
  --key-file    ~/lora-private/utterance.hex \
  --signer ssh-keygen --sign-key-file ~/lora-private/lora-sign \
  --out         <software clone>/lora/lora.cert
```

It prints ids and counts only and exits 0 when every quote is exact and
nothing is undisposed, 1 when something needs attention, 2 on a refusal.
Without `--signer` it writes the bare, unsigned body (a dry run; the gate
rejects it as `lora-unsigned`).

The certificate is signed with `ssh-keygen -Y sign` in the SSHSIG namespace
`lora-cert/1`, over `lora-cert/1`, a zero byte, and the body. The `sig` line is
the hex of the armored signature. The gate checks it against `locks/lora.pub`.

Then commit `lora/lora.cert` (it holds no source text and no file names) to a
branch of `software`. `lora/` is outside the protected paths, so it needs no
card. Never commit the state file, either key, or anything from `docs/source`.

## When it runs

- whenever new words are saved to `docs/source`;
- before any pull request that touches RAM (the gate checks that every
  utterance a RAM IDEA or REQ cites is a leaf of the signed root).

The root only grows: each run extends the last certificate, and the gate
checks the new one against the previous.

## ARCADE move plan (#102, D-167 #1)

When LORA moves to ARCADE (stage 5): make a new LORA key on ARCADE in the same
way (steps 2 and 3, utterance key copied over, never re-made), then ONE FLYNN
KEY card replaces `locks/lora.pub` with the new public key, which retires the
Mac key in the same card. The certificate root carries over unchanged
(append-only), so history stays provable. Nothing in the crate changes: the
signer sits behind the one `KeyStore` and `Signer` interfaces, and
`ssh-keygen` exists on aarch64 linux too.

## Safety notes

- Private words never leave the Mac. `lora` has no network code.
- The signing key is only ever passed to `ssh-keygen` as a file path; LORA
  does not read it, print it or log it.
- If a run reports a refusal (edited, removed or merged source), fix the
  source (append after a blank line), do not delete the state.
