# FLYNN KEY experiment E5

Question: is the user-verified (UV, 0x04) bit set in SSHSIG signatures made natively by a
Secure Enclave key protected with Touch ID? If yes, the judge also checks the bit.

## What Joshua runs

Requirements (all must hold):
- Apple-silicon (or T2) Mac with Touch ID enrolled, logged in at the console (not over plain SSH: the Touch ID prompt must be able to appear).
- macOS 26 (Tahoe) is the documented-working version [1][2]. A commenter reports it also works on macOS 15 (Sequoia) [1]; older versions are not documented. Check that `/usr/lib/ssh-keychain.dylib` exists and `sc_auth help` lists `create-ctk-identity`.
- Use Apple's own `/usr/bin/ssh-keygen` (the script does). Homebrew OpenSSH ignores `SSH_SK_PROVIDER` [3].
- Download the `flynn-macos-arm64` artifact (contains `sshsig` and `flynn`) from the `flynn` workflow run, put `sshsig` at `~/grid-e5/sshsig`, then `chmod +x ~/grid-e5/sshsig && xattr -d com.apple.quarantine ~/grid-e5/sshsig`. No Rust toolchain needed.
- Run `bash tools/flynn/e5.sh`. It creates a throwaway identity labelled `grid-e5-test` (not the FLYNN KEY), prompts Touch ID once, writes `~/grid-e5/e5.sig`, `e5.pub`, `e5.msg`, and prints UP/UV/counter. It touches no network.

Interpreting the result: `UV (0x04): true` means the native path asserts user verification. `UP true, UV false` means the judge must not require UV for native signatures (E5 answer: no). E5 result (real Secure Enclave key, macOS 26.5.2): signature flags were 0x21, so UP is set and UV (0x04) is NOT set; the 0x20 bit is Apple-specific and unused here. The judge must not require UV for native signatures.

## Guard cards (FLYNN KEY)

The real key is created like the E5 key, with label `grid-flynn-key` and per-use
biometry (`sc_auth create-ctk-identity -l grid-flynn-key -k p-256-ne -t bio`): every
signature needs a fresh Touch ID. Guard cards and the MIRACLE are made with the `flynn`
binary (same artifact). See `docs/gate.md`, "FLYNN KEY guard cards", for the commands and
what the judge checks.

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
