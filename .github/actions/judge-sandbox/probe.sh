#!/usr/bin/env bash
# Runs inside the toolbox container on the judge-sandbox network (trusted
# script, before any untrusted code). Each blocked address must time out: a
# refusal would mean the packet reached it. crates.io must be reachable.
# The probes run in parallel, so the whole check takes about one timeout.
# (Shell: bash's /dev/tcp is the smallest probe the image already has.)
set -uo pipefail
# BLOCKED (from action.yml): metadata, Azure host endpoint, docker0, gateway.
[ -n "${BLOCKED:-}" ] || { echo "probe: nothing to check"; exit 1; }
probe() {
  timeout 4 bash -c "exec 3<>/dev/tcp/$1/80" 2> /dev/null
  local rc=$?
  if [ "$rc" -eq 124 ]; then
    echo "probe: $1 dropped"
  else
    echo "probe: $1 ANSWERED (rc=$rc): not dropped"
    return 1
  fi
}
pids=()
for target in $BLOCKED; do
  probe "$target" &
  pids+=("$!")
done
curl -sS -o /dev/null --max-time 20 https://index.crates.io/config.json
web=$?
fail=0
for p in "${pids[@]}"; do wait "$p" || fail=1; done
if [ "$web" -eq 0 ]; then
  echo "probe: index.crates.io reachable"
else
  echo "probe: index.crates.io NOT reachable (DNS or egress broken)"
  fail=1
fi
exit "$fail"
