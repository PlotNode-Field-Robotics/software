#!/bin/bash
# E5: does native Secure Enclave SSHSIG set the UV bit (0x04)? Uses a THROWAWAY
# key, never the real FLYNN KEY. Needs macOS + Touch ID + /usr/bin/ssh-keygen. No network.
# Shell (not Rust) because it only drives macOS built-ins (sc_auth, ssh-keygen).
set -euo pipefail
[ "$(uname)" = Darwin ] || { echo "macOS only"; exit 1; }
LABEL="grid-e5-test"; DIR="$HOME/grid-e5"; PROV=/usr/lib/ssh-keychain.dylib
mkdir -p "$DIR"; cd "$DIR"
echo "macOS $(sw_vers -productVersion) / $(/usr/bin/ssh -V 2>&1)"
[ -e "$PROV" ] || { echo "missing $PROV (needs macOS 26 Tahoe; see README for Secretive fallback)"; exit 1; }

# 1. throwaway Secure Enclave key, Touch ID required (idempotent by label)
if sc_auth list-ctk-identities 2>/dev/null | grep -q "$LABEL"; then
  echo "key '$LABEL' already exists, reusing"
else
  sc_auth create-ctk-identity -l "$LABEL" -k p-256-ne -t bio
fi

# 2. export key stub + pubkey into a scratch dir (-K dumps ALL sk-capable identities)
rm -rf keys && mkdir keys
(cd keys && /usr/bin/ssh-keygen -w "$PROV" -K -N "" >/dev/null)
FP=$(sc_auth list-ctk-identities -t ssh 2>/dev/null | grep "$LABEL" | grep -o 'SHA256:[^ ]*' | head -1 || true)
PUB=""
for p in keys/*.pub; do
  if [ -z "$FP" ] || [ "$(/usr/bin/ssh-keygen -lf "$p" | awk '{print $2}')" = "$FP" ]; then PUB="$p"; break; fi
done
[ -n "$PUB" ] || { echo "could not find the test key's .pub in $DIR/keys"; exit 1; }
cp "$PUB" e5.pub; cp "${PUB%.pub}" e5.key; chmod 600 e5.key

# 3. sign a fixed message (Touch ID prompt expected)
printf 'grid-e5 fixed test message\n' > e5.msg
rm -f e5.msg.sig
echo ">>> Touch ID prompt: approve it now"
/usr/bin/ssh-keygen -w "$PROV" -Y sign -f e5.key -n grid-e5 e5.msg
mv e5.msg.sig e5.sig
echo "wrote $DIR/e5.sig and $DIR/e5.pub"

# 4. report
if command -v sshsig >/dev/null 2>&1 || [ -x ./sshsig ]; then
  S=$(command -v sshsig || echo ./sshsig)
  "$S" inspect e5.sig
  "$S" verify --pubkey e5.pub --msg e5.msg e5.sig && echo "signature verifies"
else
  echo "sshsig not found. Put the CI binary at $DIR/sshsig (chmod +x) and run:"
  echo "  ./sshsig inspect e5.sig"
  echo "Or just send e5.sig and e5.pub (both public, safe to share)."
fi
echo "Cleanup when done: sc_auth delete-ctk-identity -h <hash from: sc_auth list-ctk-identities>"
