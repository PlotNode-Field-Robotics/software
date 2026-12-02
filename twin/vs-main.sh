#!/bin/bash
# Twin (e): binaries built from origin/main next to binaries built from this commit (on main itself both are the same commit, so there it only checks determinism). Same inputs must give the
# same exit codes and byte-identical stdout. Seed of PORTAL's "old verifies new" update test.
set -u
/twin/smoke.sh /opt/old old- --no-cap-control
/twin/smoke.sh /opt/bin new- --no-cap-control
for f in /out/old-*.out; do
  n=${f#/out/old-}
  if cmp -s "$f" "/out/new-$n"; then echo "same: $n"; else echo "FAIL main-vs-head stdout differs: $n" | tee -a /out/FAIL; fi
done
for f in /out/old-*.res; do
  n=${f#/out/old-}
  o=$(awk '{print $2}' "$f")
  w=$(awk '{print $2}' "/out/new-$n")
  [ "$o" = "$w" ] || echo "FAIL main-vs-head exit code differs: $n ($o vs $w)" | tee -a /out/FAIL
done
exit 0
