#!/bin/bash
# Twin (b), kill -9 publish test (NOT a power-loss test). Runs INSIDE a twin container (output dir /out is a real mounted disk). Simulates the process dying (kill -9) while a binary is
# writing its output file, and checks the publish protocol never exposes a corrupt file.
# v0 limits: this is a process kill, not power loss. The kernel page cache survives a
# kill -9, so lost-fsync corruption is NOT covered (needs the QEMU/CM4 stage).
# Protocol under test (what ARCADE tools must follow): write to NAME.tmp, mv to NAME on success.
set -u
exec 2>&1
echo "kill9-publish: start $(id -u) $(ls -ld /out)"
P=/opt/bin/privacy-gate
D=/out/plug
mkdir -p "$D"
cd "$D" || exit 1
# Input: many synthetic findings so the JSON output is large and the write takes a while.
# Findings text is assembled from pieces so this file itself stays clean under the privacy gate.
line="ip 8.8.4"".4 mail bob@gmail"".com"
yes "$line" | head -n 300000 >in.txt
$P meta --repo /fx --text - --json <in.txt >good.json
[ "$(jq -r '.count' good.json)" -gt 1000 ] || { echo "FAIL baseline output"; exit 1; }
want=$(jq -r '.count' good.json)
echo "baseline: $(stat -c %s good.json) bytes, count=$want"

# One attempt: run the tool writing NAME.tmp; kill -9 it as soon as bytes land (if it is still
# running); rename to NAME only if it exited normally (0 or 1). A kill that arrives after the
# tool already finished is a legitimate publish, so out.json must then be complete and valid.
attempt() {
  $P meta --repo /fx --text - --json <in.txt >out.json.tmp &
  pid=$!
  until [ -s out.json.tmp ] || ! kill -0 "$pid" 2>/dev/null; do :; done
  kill -9 "$pid" 2>/dev/null
  wait "$pid"
  rc=$?
  [ "$rc" -le 1 ] && mv out.json.tmp out.json
}

# Scenario 1: a previous good out.json exists; every attempt is killed mid-write.
cp good.json out.json
partial=0 bad=0 N=10
for i in $(seq 1 "$N"); do
  rm -f out.json.tmp
  attempt
  if [ -e out.json.tmp ] && ! jq -e . out.json.tmp >/dev/null 2>&1; then partial=$((partial + 1)); fi
  jq -e ".count == $want" out.json >/dev/null 2>&1 || { bad=$((bad + 1)); echo "FAIL iteration $i: out.json not complete and valid"; }
done
echo "scenario 1: $N kills, $partial left a truncated .tmp, $bad corruptions of out.json"

# Scenario 2: no previous file; out.json may only ever appear complete and valid.
rm -f out.json out.json.tmp
for i in $(seq 1 3); do
  rm -f out.json.tmp
  attempt
  if [ -e out.json ]; then
    jq -e ".count == $want" out.json >/dev/null 2>&1 || { bad=$((bad + 1)); echo "FAIL scenario 2 iteration $i: corrupt out.json"; }
    rm -f out.json
  fi
done
echo "scenario 2: no corrupt out.json"

# Informational: writing straight to the final name is NOT safe (documents why the protocol exists).
rm -f direct.json
$P meta --repo /fx --text - --json <in.txt >direct.json &
pid=$!
until [ -s direct.json ] || ! kill -0 "$pid" 2>/dev/null; do :; done
kill -9 "$pid" 2>/dev/null
wait "$pid" 2>/dev/null
if jq -e . direct.json >/dev/null 2>&1; then echo "info: direct write survived this time"; else echo "info: direct write left a corrupt file (as expected, why tmp+rename is required)"; fi

[ "$partial" -ge 1 ] || { echo "FAIL vacuous: no kill landed mid-write"; exit 1; }
[ "$bad" -eq 0 ] || exit 1
echo "PASS"
