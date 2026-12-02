#!/usr/bin/env bash
# Refuse a `gh` older than 2.97.0 (PF-10): `gh attestation verify` before 2.97.0 can be
# bypassed through regex metacharacters in the signer identity (CVE-2026-64655).
# Run by verify-attested.sh before any verification. Exit 0 only if `gh --version` reports
# MAJOR.MINOR.PATCH >= 2.97.0 (numeric compare, not lexical). Unparsable output, a missing
# `gh` and a pre-release suffix all fail closed.
# (Shell: it is glue around the gh CLI; the version rule is the only logic.)
set -euo pipefail
min_major=2 min_minor=97 min_patch=0
first=$(gh --version 2>/dev/null | head -n 1) || first=""
if [[ "$first" =~ ^gh\ version\ ([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(\ |$) ]]; then
  maj=$((10#${BASH_REMATCH[1]})) min=$((10#${BASH_REMATCH[2]})) pat=$((10#${BASH_REMATCH[3]}))
else
  echo "require-gh: cannot parse 'gh --version' output; refusing" >&2
  exit 1
fi
if (( maj > min_major || (maj == min_major && (min > min_minor || (min == min_minor && pat >= min_patch))) )); then
  echo "require-gh: gh $maj.$min.$pat >= $min_major.$min_minor.$min_patch"
else
  echo "require-gh: gh $maj.$min.$pat is older than $min_major.$min_minor.$min_patch (CVE-2026-64655); refusing" >&2
  exit 1
fi
