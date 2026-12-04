#!/usr/bin/env bash
# Fixture-mode gate, shared by judge-guard, judge-rectifier and
# judge-tests-run (defence in depth behind `xtask lint-workflows`), and by
# judge-tools for its self-test-only prebuilt tools (D-169).
# Usage: fixture-gate.sh WORKFLOW_REF FIXTURE REPO
#   (pass "$GITHUB_WORKFLOW_REF" "$FIXTURE" "$GITHUB_REPOSITORY")
# An empty FIXTURE always passes. A non-empty one passes only when the
# running workflow is exactly REPO's .github/workflows/judge-selftest.yml;
# an empty REPO fails.
# (Shell: a single comparison, run before any xtask exists in the job.)
set -euo pipefail
ref=${1-}
fixture=${2-}
repo=${3-}
[ -z "$fixture" ] && exit 0
if [[ -n "$repo" && "$ref" == "$repo/.github/workflows/judge-selftest.yml@"* ]]; then
  exit 0
fi
echo "::error title=fixture mode refused::selftest-fixture is set, but this run is not this repository's judge-selftest.yml"
exit 1
