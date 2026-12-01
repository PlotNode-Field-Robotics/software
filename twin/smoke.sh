#!/bin/bash
# Runs INSIDE a twin container. Smoke cases for the three binaries.
# Usage: smoke.sh [BIN_DIR=/opt/bin] [PREFIX=] [--no-cap-control]
# Env: none. Inputs: /fx (synthetic fixtures). Results: /out/PREFIX<case>.res
set -u
B=${1:-/opt/bin}
pre=${2:-}
P=$B/privacy-gate F=$B/flynn S=$B/sshsig
c() { local n=$1 e=$2 in=$3; shift 3; /twin/case.sh "$pre$n" "$e" "$@" <"$in" >"/tmp/$pre$n.out" 2>"/tmp/$pre$n.err"; cp "/tmp/$pre$n.out" "/tmp/$pre$n.err" /out/ 2>/dev/null; }
c privacy-gate-clean 0 /fx/clean.txt $P meta --repo /fx --text -
c privacy-gate-dirty 1 /fx/dirty.txt $P meta --repo /fx --text - --json
c privacy-gate-big 0 /fx/big-clean.txt $P meta --repo /fx --text -
c flynn-usage 2 /dev/null $F
c flynn-bad-option 2 /dev/null $F manifest --nope
c flynn-missing-file 1 /dev/null $F verify --allowed-signers /fx/none /fx/none /fx/none
c sshsig-verify 0 /dev/null $S verify --pubkey /fx/e5.pub --msg /fx/e5.msg /fx/e5.sig
c sshsig-inspect 0 /dev/null $S inspect /fx/e5.sig
c sshsig-bad-usage 1 /dev/null $S verify
if [ "${3:-}" != --no-cap-control ]; then
  # Control (oom_score_adj 1000 so the OOM killer picks this child, not the harness): prove the 2 GB cap bites (a ~3 GB shell variable must be OOM-killed, rc 137).
  c cap-control 137 /dev/null bash -c 'echo 1000 >/proc/self/oom_score_adj; x=$(head -c 3000000000 /dev/zero | tr "\0" a); echo ${#x}'
fi
exit 0
