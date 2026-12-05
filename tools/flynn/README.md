# FLYNN KEY experiment E5

Question: is the user-verified (UV, 0x04) bit set in SSHSIG signatures made natively by a
Secure Enclave key protected with Touch ID? If yes, the judge also checks the bit.

## What Joshua runs

Requirements (all must hold):
- Apple-silicon (or T2) Mac with Touch ID enrolled, logged in at the console (not over plain SSH: the Touch ID prompt must be able to appear).
- macOS 26 (Tahoe) is the documented-working version [1][2]. A commenter reports it also works on macOS 15 (Sequoia) [1]; older versions are not documented. Check that `/usr/lib/ssh-keychain.dylib` exists and `sc_auth help` lists `create-ctk-identity`.
- Use Apple's own `/usr/bin/ssh-keygen` (the script does). Homebrew OpenSSH ignores `SSH_SK_PROVIDER` [3].
- Install `flynn` and `sshsig` from the attested main build (see "Installing flynn" below), then `mkdir -p ~/grid-e5 && cp /opt/grid/bin/sshsig ~/grid-e5/sshsig`. No Rust toolchain needed.
- Run `bash tools/flynn/e5.sh`. It creates a throwaway identity labelled `grid-e5-test` (not the FLYNN KEY), prompts Touch ID once, writes `~/grid-e5/e5.sig`, `e5.pub`, `e5.msg`, and prints UP/UV/counter. It touches no network.

Interpreting the result: `UV (0x04): true` means the native path asserts user verification. `UP true, UV false` means the judge must not require UV for native signatures (E5 answer: no). E5 result (real Secure Enclave key, macOS 26.5.2): signature flags were 0x21, so UP is set and UV (0x04) is NOT set; the 0x20 bit is Apple-specific and unused here. The judge must not require UV for native signatures.

## Installing flynn (attested main build only)

`flynn` draws the card you read before Touch ID, so it is installed only from the build
that PERMANENCE CODE (`.github/workflows/attest.yml`, push to `main`) makes and attests:
artifact `flynn-macos-arm64`, files `flynn-aarch64-macos` and `sshsig-aarch64-macos`.
Never install a binary from the `flynn` workflow: pull requests upload nothing, and branch
pushes upload `flynn-macos-arm64-UNTRUSTED-test-build`, which is untrusted by name.

Before you start, two tools must be ones nobody else can change:

- **`gh` must be a trusted, root-owned install, version 2.97.0 or newer.** Homebrew's
  `gh` is not good enough: Homebrew's folder is writable by your user, so any program
  running as you (an agent included) could replace it with one that says "verified" for
  anything. Use GitHub's signed `.pkg` installer from https://github.com/cli/cli/releases
  (it installs to `/usr/local/bin/gh`, owned by root), check with
  `ls -l /usr/local/bin/gh` (owner `root`) and `/usr/local/bin/gh --version`, and run it by
  that full path below.
- **git:** flynn only ever runs `/usr/bin/git` (Apple's), with a cleared environment. If
  `/usr/bin/git --version` asks you to install the Command Line Tools, do that once.

```bash
gh() { /usr/local/bin/gh "$@"; }   # the root-owned gh, never one found on PATH
R=PlotNode-Field-Robotics/software
# 1. The newest successful attest run on main, and its commit.
read -r RUN SHA < <(gh run list -R "$R" --workflow attest.yml --branch main --event push \
  --status success -L 1 --json databaseId,headSha --jq '.[0] | "\(.databaseId) \(.headSha)"')
D=$(mktemp -d) && gh run download "$RUN" -R "$R" -n flynn-macos-arm64 -D "$D"
# 2. Verify each file: this repository, exactly attest.yml on refs/heads/main (the
#    certificate identity), that commit, GitHub-hosted runners, SLSA provenance.
for f in flynn sshsig; do
  gh attestation verify "$D/$f-aarch64-macos" --repo "$R" \
    --cert-identity "https://github.com/$R/.github/workflows/attest.yml@refs/heads/main" \
    --source-ref refs/heads/main --source-digest "$SHA" \
    --predicate-type https://slsa.dev/provenance/v1 --deny-self-hosted-runners || exit 1
done
# 3. Install root-owned (needs your admin password), so no process running as you can
#    replace it. Run it by full path, never via PATH.
sudo install -d -o root -g wheel -m 0755 /opt/grid /opt/grid/bin
sudo install -o root -g wheel -m 0555 "$D/flynn-aarch64-macos" /opt/grid/bin/flynn
sudo install -o root -g wheel -m 0555 "$D/sshsig-aarch64-macos" /opt/grid/bin/sshsig
ls -ld /opt /opt/grid /opt/grid/bin /opt/grid/bin/flynn   # every line: root wheel, not writable by you
```

`gh attestation verify` takes the file's sha256 and accepts it only if that digest is a
subject of a provenance statement signed for exactly that workflow, ref and commit (the same
pins as `.github/actions/judge-tools/verify-attested.sh`). The artifact is kept 3 days;
after that, wait for the next push to main or re-run that attest run.

## Guard cards (FLYNN KEY)

The real key is created like the E5 key, with label `grid-flynn-key` and per-use
biometry (`sc_auth create-ctk-identity -l grid-flynn-key -k p-256-ne -t bio`): every
signature needs a fresh Touch ID. Guard cards and the MIRACLE are made with the attested
`flynn` (above). For a PR, run `/opt/grid/bin/flynn approve <PR number> --key <FLYNN key>.pub`:
it fetches `main` and the PR from GitHub into a fresh repository itself, computes the
manifest, shows the card (every control, bidi and invisible character escaped; header,
WEAKENING line and verdict computed from git; a SUMMARY of the whole decision right before
the verdict), asks you to type the PR number at your terminal, and only then asks for
Touch ID, signing exactly the bytes the card was drawn from. It never takes a manifest file
from anyone. `flynn sign` signs only the MIRACLE, and `flynn card` is for inspection
(NOT FOR APPROVAL). See `docs/gate.md`, "FLYNN KEY guard cards", for the commands
and what the judge checks.

A QUORRA round is answered with `flynn quorra answer <round file> --key <FLYNN key>.pub`
(issue #121). It checks the round file against the corpus beside it (every card and
approval must re-hash to what the file names), shows one screen: one letter per card,
Batch A already accepted, Batch B accepted unless you type its numbers. "Neither" asks
for one line. Enter shows the exact text Touch ID signs with its CODE PHRASE; type `sign`
to sign. Only a fingerprint of a "neither" line is signed: its SHA-256 with a random
32-byte secret salt made for that line (the nonce and card are public, so they alone
would not stop a guess at a short line). The line and its salt are saved together, owner-only
(directory 0700, file 0600), in `~/.flynn/lora-notes/` on the Mac, never in a repository.
The signed question text also covers the rule's wording (a `rule-sha256` line). The envelope
is written only after it is signed, never over an existing `--out` or beside an old `.sig`,
and a session left open for more than 30 minutes is refused (its `created` is its start).

Rules for the FLYNN KEY:
- **Never load it into ssh-agent** (`ssh-add -K -S ...`) and never use it for SSH logins.
  `flynn sign` uses the key stub file directly, so each use prompts Touch ID.
- **Never use it for git commit or tag signing** (`gpg.format ssh`, `user.signingkey`).
  It signs only guard cards (namespace `grid-guard`) and the MIRACLE (`grid-miracle`);
  `locks/allowed_signers` restricts it to exactly those two namespaces.
- Its fingerprint (printed by `flynn sign` and `flynn miracle`) must equal the repository
  variable `FLYNN_KEY_FP`; the judge accepts no other key.

## Research: supported ways to get a Secure Enclave SSH key with Touch ID

1. **Native, current (recommended): `sc_auth` CryptoTokenKit identity + `ssh-keychain.dylib` as security-key provider.**
   - Create: `sc_auth create-ctk-identity -l <label> -k p-256-ne -t bio` (`-k p-256-ne` = non-exportable P-256 in the Secure Enclave; `-t bio` = biometric required; `-t none` = no prompt; p-384 is not usable by OpenSSH) [1].
   - Surface to ssh: `ssh-keygen -w /usr/lib/ssh-keychain.dylib -K -N ""` writes `id_ecdsa_sk_rk` (a stub, not secret) and `.pub`; or `ssh-add -K -S /usr/lib/ssh-keychain.dylib` for the agent. Set `SSH_SK_PROVIDER=/usr/lib/ssh-keychain.dylib` or `-o SecurityKeyProvider=...` [1][2][3].
   - Keys appear as `sk-ecdsa-sha2-nistp256@openssh.com`, application `ssh:`. Sign files with `ssh-keygen -w <provider> -Y sign -f <stub> -n <namespace> <file>`.
   - Caveats: OpenSSH asks for a PIN even though Touch ID is used; enter empty [1]. Apple's provider supports P-256 only and no key generation through `ssh-keygen -t ecdsa-sk` [3]. No attestation, so the enclave backing cannot be proven from the key alone [1]. `ssh-keygen -K` writes into the current directory and older betas overwrote one filename for all keys [1][2]. The script isolates it in a scratch directory and picks the key by fingerprint.
2. **`ssh-keygen -t ecdsa-sk -O verify-required`**: needs a FIDO2 hardware token (YubiKey etc.), not the Secure Enclave; the Apple provider cannot generate keys [3]. Useful only as a hardware-token fallback, where UV is set after PIN/biometric on the token.
3. **Fallback: Secretive** (Secure Enclave agent app; keys cannot be exported; Touch ID/Watch optional per key) [4][5]. Signs as plain `ecdsa-sha2-nistp256` through `SSH_AUTH_SOCK`, so signatures carry **no UP/UV flags**; the judge can then rely only on "key held in the enclave and Touch ID required at creation", not on the bit. `ssh-keygen -Y sign -f key.pub` uses the agent. The `sshsig` tool verifies these (reports flags: none).
4. Others (SeKey, sshenc) are older/third-party agents with the same no-flags property [6].

I could not run any of this: the research environment has no macOS, so command details come from the cited sources and are unverified until Joshua runs E5.

## Sources
1. https://gist.github.com/arianvp/5f59f1783e3eaf1a2d4cd8e952bb4acf (sc_auth + ssh-keychain.dylib walkthrough, Tahoe, Sequoia comment)
2. https://engineered.at/articles/authenticating-ssh-sessions-with-secure-enclave
3. https://lists.mindrot.org/pipermail/openssh-unix-dev/2024-July/041451.html (Apple ssh vs CTK / security-key types, flags debug output)
4. https://github.com/maxgoedjen/secretive
5. https://github.com/maxgoedjen/secretive/blob/main/FAQ.md
6. https://github.com/sekey/sekey , https://github.com/godaddy/sshenc

## sshsig crate notes
`crates/sshsig` hand-parses PROTOCOL.sshsig and the sk signature layout and uses `p256` + `sha2` (RustCrypto) for ECDSA/SHA-2, `base64` for armor. The `ssh-key` crate was not used because it does not surface sk flags/counter or verify sk-wrapped signatures. Tests use synthetic fixtures: a software P-256 key signs `sha256(app)||flags||counter||sha256(sshsig-blob)` and the result is wrapped per the sk format, since real sk signatures need hardware. Plain-ecdsa interop with a real `ssh-keygen -Y sign` was not checked locally (no OpenSSH in the build sandbox).
