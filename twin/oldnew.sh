#!/bin/bash
# Twin (e): old binaries (main before this change) next to new ones. Same inputs must give the
# same exit codes and byte-identical stdout. Seed of PORTAL's "old verifies new" update test.
set -u
/twin/smoke.sh /opt/old old- --no-cap-control
/twin/smoke.sh /opt/bin new- --no-cap-control
for f in /out/old-*.out; do
  n=${f#/out/old-}
  if cmp -s "$f" "/out/new-$n"; then echo "same: $n"; else echo "FAIL old/new stdout differs: $n" | tee -a /out/FAIL; fi
done
for f in /out/old-*.res; do
  n=${f#/out/old-}
  o=$(awk '{print $2}' "$f")
  w=$(awk '{print $2}' "/out/new-$n")
  [ "$o" = "$w" ] || echo "FAIL old/new exit code differs: $n ($o vs $w)" | tee -a /out/FAIL
done
exit 0
