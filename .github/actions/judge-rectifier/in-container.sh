#!/usr/bin/env bash
# Runs inside the toolbox container as uid 10001 (see action.yml).
# /src: the target's files (read-only, no .cargo/ or toolchain files);
# /policy: main's deny.toml and main's supply-chain/ (the fixture's in the self-test; read-only).
# (Shell: one tool invocation; the policy logic is cargo-deny's.)
set -uo pipefail
cd /src
[ -f /src/Cargo.lock ] || { echo "RECTIFIER: no Cargo.lock in the target"; exit 1; }
cargo deny --manifest-path /src/Cargo.toml --config /policy/deny.toml --locked check || exit 1
# cargo vet with main's store (never the PR's): exemptions the PR adds to itself do not count.
# --locked: no imports are fetched or written; imports.lock must already match.
[ -f /policy/supply-chain/config.toml ] || { echo "RECTIFIER: no cargo vet store in /policy"; exit 1; }
cargo vet --version >/dev/null 2>&1 \
  || { echo "RECTIFIER: the toolbox image has no cargo-vet yet; repin locks/toolbox.lock to the image toolbox.yml built from main"; exit 1; }
# cargo vet opens <store>/config.toml read-write to lock it, even with --locked, so it gets a
# private copy of main's store on the container's tmpfs; /policy stays read-only and the
# copy is thrown away with the container.
store=$(mktemp -d /tmp/vet-store.XXXXXX) && cp -R -- /policy/supply-chain/. "$store/" || exit 1
cargo vet --manifest-path /src/Cargo.toml --store-path "$store" --locked || exit 1
