#!/usr/bin/env bash
# Runs inside the toolbox container as uid 10001 (see action.yml).
# /src: the target's files (read-only, no .cargo/ or toolchain files);
# /policy: main's deny.toml and, if present, supply-chain/ (read-only).
# (Shell: two tool invocations; the policy logic is cargo-deny's and cargo-vet's.)
set -uo pipefail
cd /src
[ -f /src/Cargo.lock ] || { echo "RECTIFIER: no Cargo.lock in the target"; exit 1; }
rc=0
cargo deny --manifest-path /src/Cargo.toml --locked check --config /policy/deny.toml || rc=1
if [ -d /policy/supply-chain ]; then
  if command -v cargo-vet > /dev/null; then
    cargo vet --manifest-path /src/Cargo.toml --store-path /policy/supply-chain --locked || rc=1
  else
    echo "RECTIFIER: main has supply-chain/ but cargo-vet is not in the toolbox image"
    rc=1
  fi
fi
exit "$rc"
