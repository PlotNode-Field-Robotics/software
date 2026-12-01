#!/usr/bin/env bash
# Fixture-mode gate, shared by judge-guard, judge-rectifier and
# judge-tests-run (defence in depth behind `xtask lint-workflows`).
# Usage: fixture-gate.sh WORKFLOW_REF FIXTURE   (pass "$GITHUB_WORKFLOW_REF")
# An empty FIXTURE always passes. A non-empty one passes only when the
# running workflow is this repository's .github/workflows/judge-selftest.yml.
# (Shell: a single comparison, run before any xtask exists in the job.)
set -euo pipefail
ref=${1-}
fixture=${2-}
[ -z "$fixture" ] && exit 0
if [[ "$ref" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/\.github/workflows/judge-selftest\.yml@ ]]; then
  exit 0
fi
echo "::error title=fixture mode refused::selftest-fixture is set, but this run is not judge-selftest.yml"
exit 1
