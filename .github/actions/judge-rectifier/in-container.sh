#!/usr/bin/env bash
# Runs inside the toolbox container as uid 10001 (see action.yml), once per pass.
# Usage: in-container.sh gate|product PRODUCT_ROOT
# /src: the target's files (read-only, no .cargo/ or toolchain files);
# /policy: main's policy (the fixture's in the self-test; read-only):
#   gate     /policy/deny.toml and /policy/supply-chain/ for /src/Cargo.toml;
#   product  /policy/product/deny.toml and /policy/product/store/ (built by main's
#            `xtask vet-store`: main's locks/product/vet/ plus the PR's exemptions) for the
#            manifest in the product root. Both arguments come from action.yml, never from
#            the target: the product manifest's path is fixed.
# Exit codes (action.yml reads them): 20 no lockfile, 21 cargo deny, 22 no store,
# 23 no cargo-vet in the image, 24 store copy, 25 cargo vet, 2 usage.
# (Shell: one tool invocation each; the policy logic is cargo-deny's and cargo-vet's.)
set -uo pipefail
pass=${1-}
root=${2-}
case "$pass" in
  gate)
    dir=/src
    deny=/policy/deny.toml
    main_store=/policy/supply-chain
    ;;
  product)
    [[ "$root" =~ ^[a-z0-9]+$ ]] || { echo "RECTIFIER: bad product root"; exit 2; }
    dir="/src/$root"
    deny=/policy/product/deny.toml
    main_store=/policy/product/store
    ;;
  *)
    echo "RECTIFIER: unknown pass"
    exit 2
    ;;
esac
# Always from the repository root, with the manifest by path (design note S4).
cd /src || exit 2
{ [ -f "$dir/Cargo.lock" ] && [ ! -L "$dir/Cargo.lock" ] && [ ! -L "$dir" ]; } \
  || { echo "RECTIFIER ($pass): no Cargo.lock in the target"; exit 20; }
cargo deny --manifest-path "$dir/Cargo.toml" --config "$deny" --locked check \
  || { echo "RECTIFIER ($pass): cargo deny failed"; exit 21; }
# cargo vet with main's store (never the PR's): exemptions the PR adds to itself do not count
# for the gate; for the product only those xtask accepted and listed do.
# --locked: no imports are fetched or written; imports.lock must already match.
[ -f "$main_store/config.toml" ] || { echo "RECTIFIER ($pass): no cargo vet store in /policy"; exit 22; }
cargo vet --version >/dev/null 2>&1 \
  || { echo "RECTIFIER: the toolbox image has no cargo-vet yet; repin locks/toolbox.lock to the image toolbox.yml built from main"; exit 23; }
# cargo vet opens <store>/config.toml read-write to lock it, even with --locked, so it gets a
# private copy of the store on the container's tmpfs; /policy stays read-only and the
# copy is thrown away with the container. --store-path wins over a store path in the
# manifest's metadata (cargo-vet 0.10.3, MetaConfig::store_path: the last config counts).
store=$(mktemp -d /tmp/vet-store.XXXXXX) && cp -R -- "$main_store/." "$store/" || exit 24
cargo vet --manifest-path "$dir/Cargo.toml" --store-path "$store" --locked \
  || { echo "RECTIFIER ($pass): cargo vet failed"; exit 25; }
echo "RECTIFIER ($pass): cargo deny and cargo vet --locked passed"
