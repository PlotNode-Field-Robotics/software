#!/bin/bash
# ARCADE twin pack driver (arm64 runner): starts several twin containers IN PARALLEL on one runner,
# each with its own job, each capped like ARCADE (2 GB, no swap beyond it) with the runner's CPUs
# split fairly. Shell, not Rust: it only orchestrates `docker run`.
# Env: TWINS (space list of a b c d e), BASE (trixie|bookworm: base for a,b,c,e), IMG_trixie,
#      IMG_bookworm (built images), BIN_DIR (new binaries), OLD_DIR (old binaries), PRIVACY (dir),
#      FIXTURES (dir), OUT (result dir), BUDGET_KB (per-binary RSS budget), CPUS_EACH (default 4/N),
#      LEG (label for the summary).
set -u
: "${TWINS:?}" "${BASE:?}" "${IMG_trixie:?}" "${IMG_bookworm:?}" "${BIN_DIR:?}" "${OLD_DIR:?}"
: "${PRIVACY:?}" "${FIXTURES:?}" "${OUT:?}" "${BUDGET_KB:=262144}" "${LEG:=leg}"
here=$(cd "$(dirname "$0")" && pwd)
n=$(wc -w <<<"$TWINS")
CPUS_EACH=${CPUS_EACH:-$(awk -v n="$n" 'BEGIN{printf "%.2f", 4/n}')}
mkdir -p "$OUT" "$OUT/fx"
# Synthetic inputs only. The findings text is assembled from pieces so no real-looking value sits in source.
# big-clean.txt: about 2 MiB of random lowercase words (2 to 9 letters), each line ending in a
# full stop, that the privacy gate must pass. Not base64 letters: the gate decodes base64-like
# runs (random bytes then read as container magic), and joins a line's last word to the next
# line's first (two words of up to 9 letters can read as a VIN). Not 16 MiB: every byte of a
# text costs the gate about 5 units of its 16 MiB decode-work budget per text (scan-budget).
awk -v seed="$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')" 'BEGIN {
  srand(seed); a = "abcdefghijklmnopqrstuvwxyz"; total = 0; line = ""
  while (total < 2097152) {
    len = 2 + int(rand() * 8); w = ""
    for (i = 0; i < len; i++) w = w substr(a, 1 + int(rand() * 26), 1)
    if (length(line) + len + 2 > 72) { print line "."; total += length(line) + 2; line = w }
    else line = (line == "" ? w : line " " w)
  }
  if (line != "") print line "."
}' >"$OUT/fx/big-clean.txt"
cp "$FIXTURES"/e5.* "$OUT/fx/"
cp -r "$PRIVACY" "$OUT/fx/privacy"
printf 'hello world\n' >"$OUT/fx/clean.txt"
printf 'ip 8.8.4%s.4 mail bob@gmail%s.com\n' "" "" >"$OUT/fx/dirty.txt"

. "$here/parse-res.sh"

img() { [ "$1" = bookworm ] && echo "$IMG_bookworm" || echo "$IMG_trixie"; }
job_of() { case $1 in a) echo "smoke.sh";; b) echo "kill9-publish.sh";; c) echo "pressure.sh";; d) echo "smoke.sh";; e) echo "vs-main.sh";; esac; }
base_of() { [ "$1" = d ] && echo bookworm || echo "$BASE"; }

run_twin() { # twin letter
  local t=$1 d="$OUT/twin-$1" base
  base=$(base_of "$t")
  mkdir -p "$d"
  local s
  s=$(date +%s.%N)
  # Fair CPU split; memory identical to ARCADE; no network; read-only root.
  docker run --rm -i --name "twin-$t" --memory 2g --memory-swap 2g --cpus "$CPUS_EACH" \
    --network none --pids-limit 256 --read-only --tmpfs /tmp:rw,size=256m \
    -v "$BIN_DIR:/opt/bin:ro" -v "$OLD_DIR:/opt/old:ro" -v "$OUT/fx:/fx:ro" \
    -v "$here:/twin:ro" -v "$d:/out" "$(img "$base")" "/twin/$(job_of "$t")" \
    >"$d/job.log" 2>&1
  echo $? >"$d/job.rc"
  echo "base=$base cpus=$CPUS_EACH wall=$(awk -v s="$s" -v e="$(date +%s.%N)" 'BEGIN{printf "%.1f", e-s}')s" >"$d/meta"
}
start=$(date +%s)
for t in $TWINS; do run_twin "$t" & done
wait
total=$(( $(date +%s) - start ))

fail=0
{
  echo "## ARCADE twins: $LEG (${n} twins in parallel, ${total}s wall, 2 GB each, ${CPUS_EACH} cpus each, RSS budget ${BUDGET_KB} KB)"
  echo '| twin | job | base | case | rc (want) | peak RSS KB | elapsed | verdict |'
  echo '|---|---|---|---|---|---|---|---|'
} >"$OUT/summary.md"
for t in $TWINS; do
  d="$OUT/twin-$t"
  . "$d/meta"
  [ "$(cat "$d/job.rc" 2>/dev/null)" = 0 ] || { echo "| $t | $(job_of "$t") | $base | (container) | | | | FAIL container rc $(cat "$d/job.rc") |" >>"$OUT/summary.md"; fail=1; }
  [ -e "$d/FAIL" ] && { echo "| $t | | | FAIL file | | | | $(tr '\n' ';' <"$d/FAIL") |" >>"$OUT/summary.md"; fail=1; }
  for f in "$d"/*.res; do
    [ -e "$f" ] || continue
    # The .res is written by code under test: parse it as data, never eval it (J-17.a).
    if ! parse_res "$f"; then
      fail=1
      echo "| $t | $(job_of "$t") | $base | $(basename "$f" | tr -c 'A-Za-z0-9._-' '?') | | | | FAIL malformed .res |" >>"$OUT/summary.md"
      continue
    fi
    v=ok
    [ "$rc" = "$expect" ] || v="FAIL rc"
    case $name in *cap-control) ;; *) [ "$rss_kb" -le "$BUDGET_KB" ] || v="FAIL over budget"; [ "$rss_kb" -gt 0 ] || v="FAIL no measurement";; esac
    [ "$v" = ok ] && : || { fail=1; echo "--- $t $name stderr:"; head -n 5 "$d/$name.err" 2>/dev/null; } >&2
    echo "| $t | $(job_of "$t") | $base | $name | $rc ($expect) | $rss_kb | $elapsed | $v |" >>"$OUT/summary.md"
  done
  if [ "$t" = b ]; then
    grep -q '^PASS$' "$d/job.log" || { echo "| b | kill9-publish | | | | | | FAIL no PASS |" >>"$OUT/summary.md"; fail=1; }
  fi
  echo "| $t | wall | $base | twin total | | | $(sed 's/.*wall=//' "$d/meta") | |" >>"$OUT/summary.md"
done
# Expected case counts: a/d 10, c 9 (no cap-control), e 18 (2 x 9), b none.
for t in $TWINS; do
  want=0; case $t in a|d) want=10;; c) want=9;; e) want=18;; esac
  got=$(ls "$OUT/twin-$t"/*.res 2>/dev/null | wc -l)
  [ "$got" -eq "$want" ] || { echo "twin $t: expected $want cases, got $got" >>"$OUT/summary.md"; fail=1; }
done
if [ -f "$OUT/twin-b/job.log" ]; then
  { echo; echo '### Kill -9 publish (twin b; a process kill, NOT power loss)'; echo '```'; tail -n 12 "$OUT/twin-b/job.log"; echo '```'; } >>"$OUT/summary.md"
fi
[ -f "$OUT/twin-c/job.log" ] && { echo; echo '### Pressure (twin c)'; echo '```'; cat "$OUT/twin-c/job.log"; echo '```'; } >>"$OUT/summary.md"
cat "$OUT/summary.md"
exit "$fail"
