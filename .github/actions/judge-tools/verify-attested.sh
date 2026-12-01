#!/usr/bin/env bash
# Verify one binary from attest.yml's `release-binaries` artifact.
# Usage: verify-attested.sh FILE COMMIT_SHA   (env: REPO, GH_TOKEN)
# Exit 0 only if `gh attestation verify` accepts it for exactly this
# repository, the exact signer identity (certificate SAN)
# https://github.com/<repo>/.github/workflows/attest.yml@refs/heads/main,
# source commit COMMIT_SHA and GitHub-hosted runners, AND the file's sha256 is
# a subject of the verified statement.
# (Shell: it is glue around the gh CLI; the checks themselves are gh's.)
set -euo pipefail
f=$1
sha=$2
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "verify-attested: bad commit sha" >&2; exit 2; }
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "verify-attested: bad REPO" >&2; exit 2; }
{ [ -f "$f" ] && [ ! -L "$f" ]; } || { echo "verify-attested: $f is not a regular file" >&2; exit 1; }
out=$(mktemp)
ok=0
for attempt in 1 2; do
  if gh attestation verify "$f" --repo "$REPO" \
      --cert-identity "https://github.com/$REPO/.github/workflows/attest.yml@refs/heads/main" \
      --source-ref refs/heads/main --source-digest "$sha" \
      --predicate-type https://slsa.dev/provenance/v1 \
      --deny-self-hosted-runners --format json > "$out" 2>/dev/null; then
    ok=1
    break
  fi
  [ "$attempt" = 2 ] || sleep 5
done
[ "$ok" = 1 ] || { echo "verify-attested: gh attestation verify rejected $(basename "$f")" >&2; exit 1; }
want=$(sha256sum -- "$f" | cut -d' ' -f1)
jq -e --arg d "$want" '[.[].verificationResult.statement.subject[]?.digest.sha256] | index($d) != null' "$out" > /dev/null \
  || { echo "verify-attested: sha256 of $(basename "$f") is not an attested subject" >&2; exit 1; }
echo "verify-attested: $(basename "$f") sha256 $want, attest.yml@refs/heads/main, commit $sha"
