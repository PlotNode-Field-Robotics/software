#!/bin/bash
# ARCADE twin driver (runs on the arm64 runner). Inputs (env): BIN_DIR (release binaries),
# FIXTURES (synthetic sshsig fixtures), OUT (result dir), IMAGE, BUDGET_KB (per binary RSS).
# Shell, not Rust: it only orchestrates `docker run` with cgroup caps.
set -u
: "${PRIVACY:?}" "${BIN_DIR:?}" "${FIXTURES:?}" "${OUT:?}" "${IMAGE:?}" "${BUDGET_KB:=262144}"
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT" "$OUT/fx"
# Synthetic inputs only (R1): clean text, and text with synthetic findings (public DNS IP, free-mail address).
head -c 16777216 /dev/urandom | base64 -w 76 | tr -d '0-9+/=' >"$OUT/fx/big-clean.txt" || true
cp "$FIXTURES"/e5.* "$OUT/fx/"
cp -r "$PRIVACY" "$OUT/fx/privacy"
printf 'hello world\n' >"$OUT/fx/clean.txt"
printf 'ip 8.8.4.4 mail bob@gmail.com\n' >"$OUT/fx/dirty.txt"

# CAP is the ARCADE profile: CM4 with 2 GB RAM, 4 cores, no swap beyond the cap.
CAP=(--memory 2g --memory-swap 2g --cpus 4 --network none --pids-limit 256 \
  --read-only --tmpfs /tmp:rw,size=256m)
dock() { docker run --rm -i "${CAP[@]}" -v "$BIN_DIR:/opt/bin:ro" -v "$OUT/fx:/fx:ro" \
  -v "$here:/twin:ro" -v "$OUT:/out" "$IMAGE" "$@"; }
runcase() { # name expect_rc stdin_file cmd...
  local n=$1 e=$2 in=$3
  shift 3
  dock /twin/case.sh "$n" "$e" "$@" <"$in" >/dev/null 2>"$OUT/$n.err" || true
}
P=/opt/bin/privacy-gate F=/opt/bin/flynn S=/opt/bin/sshsig
runcase privacy-gate-clean 0 "$OUT/fx/clean.txt" $P meta --repo /fx --text -
runcase privacy-gate-dirty 1 "$OUT/fx/dirty.txt" $P meta --repo /fx --text - --json
runcase privacy-gate-big 0 "$OUT/fx/big-clean.txt" $P meta --repo /fx --text -
runcase flynn-usage 2 /dev/null $F
runcase flynn-bad-option 2 /dev/null $F manifest --nope
runcase flynn-missing-file 1 /dev/null $F verify --allowed-signers /fx/none /fx/none /fx/none
runcase sshsig-verify 0 /dev/null $S verify --pubkey /fx/e5.pub --msg /fx/e5.msg /fx/e5.sig
runcase sshsig-inspect 0 /dev/null $S inspect /fx/e5.sig
runcase sshsig-bad-usage 1 /dev/null $S verify
# Control: prove the 2 GB cap bites (a ~3 GB shell variable must be OOM-killed, rc 137).
runcase cap-control 137 /dev/null bash -c 'x=$(head -c 3000000000 /dev/zero | tr "\0" a); echo ${#x}'

# Pull-the-plug test (separate container so its output dir is the real mounted disk).
dock /twin/pull-the-plug.sh >"$OUT/pull-the-plug.log" 2>&1
echo "pull-the-plug rc=$?" >>"$OUT/pull-the-plug.log"

fail=0
{
  echo "## ARCADE twin (2 GB / 4 cpu cap, budget ${BUDGET_KB} KB RSS per binary)"
  echo '| case | rc (want) | peak RSS KB | elapsed | cgroup peak KB | verdict |'
  echo '|---|---|---|---|---|---|'
} >"$OUT/summary.md"
for f in "$OUT"/*.res; do
  [ -e "$f" ] || { echo "no results" >&2; fail=1; break; }
  eval "$(tr ' ' '\n' <"$f" | sed 's/=/="/;s/$/"/' | tr '\n' ';')"
  v=ok
  [ "$rc" = "$expect" ] || v="FAIL rc"
  if [ "$name" != cap-control ] && [ "$rss_kb" -gt "$BUDGET_KB" ]; then v="FAIL over budget"; fi
  [ "$rss_kb" -gt 0 ] || [ "$name" = cap-control ] || v="FAIL no measurement"
  [ "$v" = ok ] || fail=1
  echo "| $name | $rc ($expect) | $rss_kb | $elapsed | $cg_peak_kb | $v |" >>"$OUT/summary.md"
done
n=$(ls "$OUT"/*.res 2>/dev/null | wc -l)
[ "$n" -eq 10 ] || { echo "expected 10 cases, got $n" >&2; fail=1; }
grep -q 'pull-the-plug rc=0' "$OUT/pull-the-plug.log" || fail=1
{
  echo
  echo '### Pull-the-plug'
  echo '```'
  tail -n 40 "$OUT/pull-the-plug.log"
  echo '```'
} >>"$OUT/summary.md"
cat "$OUT/summary.md"
exit "$fail"
