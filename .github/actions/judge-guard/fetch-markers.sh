#!/usr/bin/env bash
# Download the API data for one marker artifact name into DIR, as data only:
# the artifact list (artifacts.json), and for the newest 20 candidates (not
# expired, branch main, not from a fork) the run (run-<id>.json), the run's
# artifact list (run-<id>-artifacts.json) and the marker file
# (marker-<artifact id>.json, at most 64 KiB). Nothing here decides:
# crates/flynn/src/rinzler.rs checks provenance and the marker.
# Used by judge-guard (RINZLER and nightly mutants markers) and by
# mutants-nightly.yml (its anchor, D-115), so the two read the same data.
# With WORKFLOW (a file name under .github/workflows/), also that workflow's
# completed runs on main (runs.json): for a nightly the newest completed RUN
# decides, so a night that uploaded no marker blocks instead of being
# invisible (S1 of the part-C review). D-146 review S3: one query per result
# (the API filters by conclusion), so a burst of cancelled runs cannot push
# the real ones out: the newest 100 completed, 100 success, 100 failure and
# 100 cancelled, and 30 each of the other conclusions, merged by run id.
# For the newest 30 cancelled runs also the jobs (run-<id>-jobs.json): a
# cancelled run in which a job had begun counts as red (S1).
# Needs GH_TOKEN (actions: read) and REPO in the environment.
# (Shell: glue around the gh CLI, jq and unzip.)
# Usage: fetch-markers.sh NAME DIR [WORKFLOW]
set -euo pipefail
name=$1 dir=$2 workflow=${3:-}
[[ "$name" =~ ^[a-z0-9-]+$ ]] || { echo "fetch-markers: bad artifact name" >&2; exit 1; }
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "fetch-markers: bad REPO" >&2; exit 1; }
[[ -z "$workflow" || "$workflow" =~ ^[a-z0-9-]+\.yml$ ]] || { echo "fetch-markers: bad workflow" >&2; exit 1; }
mkdir -p "$dir"
if [ -n "$workflow" ]; then
  q="repos/$REPO/actions/workflows/$workflow/runs?branch=main&exclude_pull_requests=true"
  : > "$dir/runs-parts.jsonl"
  for st in completed:100 success:100 failure:100 cancelled:100 timed_out:30 action_required:30 neutral:30 skipped:30 stale:30; do
    gh api "$q&status=${st%%:*}&per_page=${st##*:}" --jq '.workflow_runs[]' >> "$dir/runs-parts.jsonl"
  done
  jq -s '{workflow_runs: (unique_by(.id) | sort_by(.id) | reverse)}' "$dir/runs-parts.jsonl" > "$dir/runs.json"
  jq -r '[.workflow_runs[] | select(.conclusion == "cancelled") | .id] | .[0:30][]' "$dir/runs.json" |
    while read -r rid; do
      [[ "$rid" =~ ^[0-9]+$ ]] || continue
      gh api "repos/$REPO/actions/runs/$rid/jobs?per_page=100" > "$dir/run-$rid-jobs.json"
    done
fi
gh api "repos/$REPO/actions/artifacts?name=$name&per_page=100" > "$dir/artifacts.json"
jq -r '[.artifacts[] | select(.expired == false and .workflow_run.head_branch == "main"
        and .workflow_run.head_repository_id == .workflow_run.repository_id)]
       | sort_by(.workflow_run.id) | reverse | .[0:20][] | "\(.id) \(.workflow_run.id)"' "$dir/artifacts.json" |
  while read -r aid rid; do
    [[ "$aid" =~ ^[0-9]+$ && "$rid" =~ ^[0-9]+$ ]] || continue
    gh api "repos/$REPO/actions/runs/$rid" > "$dir/run-$rid.json"
    gh api "repos/$REPO/actions/runs/$rid/artifacts?per_page=100" > "$dir/run-$rid-artifacts.json"
    gh api "repos/$REPO/actions/artifacts/$aid/zip" > "$dir/a-$aid.zip"
    { unzip -p "$dir/a-$aid.zip" last-run.json || true; } | head -c 65536 > "$dir/marker-$aid.json"
  done
