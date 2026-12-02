#!/usr/bin/env bash
# Runs inside the toolbox container as uid 10001 (see action.yml).
# /src: the target's files (read-only, no .cargo/ or toolchain files);
# /policy: main's deny.toml and, in production, main's supply-chain/ (read-only).
# (Shell: one tool invocation; the policy logic is cargo-deny's.)
set -uo pipefail
cd /src
[ -f /src/Cargo.lock ] || { echo "RECTIFIER: no Cargo.lock in the target"; exit 1; }
cargo deny --manifest-path /src/Cargo.toml --config /policy/deny.toml --locked check || exit 1
# cargo vet with main's store (never the PR's): exemptions the PR adds to itself do not count.
# --locked: no imports are fetched or written; imports.lock must already match.
if [ -d /policy/supply-chain ]; then
  cargo vet --version >/dev/null 2>&1 \
    || { echo "RECTIFIER: the toolbox image has no cargo-vet yet; repin locks/toolbox.lock to the image toolbox.yml built from main"; exit 1; }
  cargo vet --manifest-path /src/Cargo.toml --store-path /policy/supply-chain --locked || exit 1
fi
