#!/usr/bin/env bash
# Runs inside the toolbox container as uid 10001 (see action.yml).
# /src: the target's files (read-only, no .cargo/ or toolchain files);
# /policy: main's deny.toml (read-only).
# (Shell: one tool invocation; the policy logic is cargo-deny's.)
set -uo pipefail
cd /src
[ -f /src/Cargo.lock ] || { echo "RECTIFIER: no Cargo.lock in the target"; exit 1; }
cargo deny --manifest-path /src/Cargo.toml --config /policy/deny.toml --locked check
