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
# invisible (S1 of the part-C review). D-146: one query per state, so a
# burst of one kind cannot push the others out: the newest 100 completed,
# success, failure and cancelled runs, 30 of each other documented
# conclusion (timed_out, action_required, neutral, skipped, stale), 30 of
# each not-yet-completed state (in_progress, queued, waiting, requested,
# pending: a re-run in progress is red), and for mutants-nightly.yml 100
# cancelled scheduled runs (event filter); startup_failure is not a
# documented filter value, so it is asked for but may fail (then it is
# only seen through the 100 completed). Merged by run id (rinzler.rs keeps
# the later attempt of a run listed twice). Job data (run-<id>-jobs.json)
# for the newest 30 cancelled runs that can count (for mutants-nightly.yml:
# scheduled ones): a cancelled run in which a job began is red, and a
# counted cancelled run without job data is red (fail closed).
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
  # The not-yet-completed states FIRST: a re-run (attempt 2) that finishes
  # while this script runs then shows up in a later completed list instead
  # of falling between the two fetches; rinzler.rs keeps the later attempt
  # of a run listed twice. A full list of them fails closed: 30 runs of one
  # such state means more may be hidden.
  for st in in_progress queued waiting requested pending; do
    gh api "$q&status=$st&per_page=30" --jq '.workflow_runs[]' > "$dir/runs-$st.jsonl"
    if [ "$(jq -s length "$dir/runs-$st.jsonl")" -ge 30 ]; then
      echo "fetch-markers: 30 or more $workflow runs are $st; more may be hidden; failing closed" >&2
      exit 1
    fi
    cat "$dir/runs-$st.jsonl" >> "$dir/runs-parts.jsonl"
  done
  for st in completed:100 success:100 failure:100 cancelled:100 timed_out:30 action_required:30 \
    neutral:30 skipped:30 stale:30; do
    gh api "$q&status=${st%%:*}&per_page=${st##*:}" --jq '.workflow_runs[]' >> "$dir/runs-parts.jsonl"
  done
  { gh api "$q&status=startup_failure&per_page=30" --jq '.workflow_runs[]' || true; } >> "$dir/runs-parts.jsonl"
  if [ "$workflow" = mutants-nightly.yml ]; then
    gh api "$q&status=cancelled&event=schedule&per_page=100" --jq '.workflow_runs[]' >> "$dir/runs-parts.jsonl"
  fi
  jq -s '{workflow_runs: (sort_by(.id) | reverse)}' "$dir/runs-parts.jsonl" > "$dir/runs.json"
  jq -r --arg wf "$workflow" '[.workflow_runs[] | select(.conclusion == "cancelled")
        | select($wf != "mutants-nightly.yml" or .event == "schedule") | .id] | unique | reverse | .[0:30][]' \
    "$dir/runs.json" |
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
