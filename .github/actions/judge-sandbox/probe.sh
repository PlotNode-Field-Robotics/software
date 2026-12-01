#!/usr/bin/env bash
# Runs inside the toolbox container on the judge-sandbox network (trusted
# script, before any untrusted code). Each blocked address must time out: a
# refusal would mean the packet reached it. crates.io must be reachable.
# (Shell: bash's /dev/tcp is the smallest probe the image already has.)
set -uo pipefail
fail=0
# BLOCKED (from action.yml): metadata, Azure host endpoint, docker0, gateway.
[ -n "${BLOCKED:-}" ] || { echo "probe: nothing to check"; exit 1; }
for target in $BLOCKED; do
  timeout 4 bash -c "exec 3<>/dev/tcp/$target/80" 2> /dev/null
  rc=$?
  if [ "$rc" -eq 124 ]; then
    echo "probe: $target dropped"
  else
    echo "probe: $target ANSWERED (rc=$rc): not dropped"
    fail=1
  fi
done
if curl -sS -o /dev/null --max-time 20 https://index.crates.io/config.json; then
  echo "probe: index.crates.io reachable"
else
  echo "probe: index.crates.io NOT reachable (DNS or egress broken)"
  fail=1
fi
exit "$fail"
