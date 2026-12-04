#!/usr/bin/env bash
# Runs inside the toolbox container as uid 10001 (see action.yml).
# /src is the target commit (read-only). Phases:
#   fetch  download the locked dependencies (judge-sandbox network)
#   build  build the test binaries offline (`--network none`) into
#          $SEALED_TARGET and write nextest's binaries metadata and `cargo
#          metadata` to $SEALED_META (the only writable mounts). No test runs
#          here: the host-side reader runs them in the sealed room (D-053,
#          docs/sealed-test-room.md). Source and target sit at their host
#          paths ($SEALED_SRC, $SEALED_TARGET), so compile-time paths hold in
#          the room.
#   product-fetch, product-build
#          D-147: the same two for the product workspace (its own Cargo
#          workspace under $SEALED_PRODUCT), run from the repository root
#          with `--manifest-path`: cargo then reads no config, and rustup no
#          toolchain file, below the product root. The container has the
#          product's own cargo caches, target and metadata directory and none
#          of the gate's (action.yml). product-fetch also writes the
#          product's `cargo metadata` with resolve data to $SEALED_META
#          (its own directory, which no later container mounts).
#   baseline
#          D-156: build main's probe crate ($SEALED_SRC, written by the
#          action) from the product's tree ($SEALED_TREE), as product-build
#          does, so the same cargo configuration applies, and copy its test
#          program to $SEALED_TARGET/judge-baseline. No PR code, no network,
#          no cache.
#   (mutants: no phase here; the host runs cargo-mutants and starts one
#    container per cargo call, `xtask mutants-run`, D-053.)
#   zoo      rinzler-pr.yml only: build the target's judge (xtask,
#            privacy-gate) and run main's rinzler (/judge/rinzler) over main's
#            zoo (/judge/zoo) with it, offline; results to /out.
# Cargo's target dir lives in the container's own writable layer.
set -uo pipefail
export CARGO_TARGET_DIR=/work/target CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0
case "${1:-}" in
  build | product-build | baseline) ;; # the tree is at its host path ($SEALED_SRC), not /src
  *) cd /src ;;
esac
case "${1:-}" in
  fetch)
    cargo fetch --locked
    echo "cargo fetch exit: $?"
    ;;
  build)
    cd "$SEALED_SRC" || exit 2
    export CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$SEALED_TARGET"
    # Builds every test binary (as `nextest run` would) and lists them; the
    # list is untrusted data that main's xtask checks before the reader uses it.
    cargo nextest list --workspace --locked --list-type binaries-only \
      --message-format json > "$SEALED_META/binaries.json"
    echo "nextest build exit: $?"
    cargo metadata --format-version 1 --all-features --no-deps --locked --offline \
      > "$SEALED_META/cargo-metadata.json"
    echo "cargo metadata exit: $?"
    ;;
  product-fetch)
    cargo fetch --locked --manifest-path "$SEALED_PRODUCT/Cargo.toml"
    echo "cargo fetch (product) exit: $?"
    # The product's metadata WITH resolve data (no --no-deps): the name
    # each product crate sees each dependency under, bound by main's xtask
    # to a crates.io package (check-tests --product-metadata). Made here,
    # where no PR build code runs, into a directory no later container
    # mounts.
    cargo metadata --manifest-path "$SEALED_PRODUCT/Cargo.toml" --format-version 1 \
      --all-features --locked --offline > "$SEALED_META/metadata.json"
    echo "cargo metadata (product, resolve) exit: $?"
    ;;
  product-build)
    cd "$SEALED_SRC" || exit 2
    export CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$SEALED_TARGET"
    # As build, for the product workspace's manifest; the lists are untrusted
    # data that main's xtask checks (`sealed-run --product`).
    cargo nextest list --manifest-path "$SEALED_PRODUCT/Cargo.toml" --workspace --locked \
      --list-type binaries-only --message-format json > "$SEALED_META/binaries.json"
    echo "nextest build (product) exit: $?"
    cargo metadata --manifest-path "$SEALED_PRODUCT/Cargo.toml" --format-version 1 \
      --all-features --no-deps --locked --offline > "$SEALED_META/cargo-metadata.json"
    echo "cargo metadata (product) exit: $?"
    ;;
  baseline)
    cd "$SEALED_TREE" || exit 2
    export CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$SEALED_TARGET"
    exe=$(cargo test --manifest-path "$SEALED_SRC/Cargo.toml" --locked --no-run --message-format json |
      jq -r 'select(.executable != null and .profile.test == true) | .executable')
    [ -n "$exe" ] && cp -- "$exe" "$SEALED_TARGET/judge-baseline"
    echo "baseline build exit: $?"
    ;;
  zoo)
    # The PR's judge is PR code: it is built and run only here (no network,
    # no token). Main's rinzler and main's zoo are read-only mounts; what
    # lands in /out is untrusted data for the trusted verdict job.
    export CARGO_NET_OFFLINE=true TMPDIR=/work/tmp
    mkdir -p "$TMPDIR" /work/bin
    cargo build --release --locked -p xtask -p privacy-gate
    echo "judge build exit: $?"
    cp /work/target/release/xtask /work/target/release/privacy-gate /work/bin/
    /judge/rinzler run --repo /src --zoo /judge/zoo --bin-dir /work/bin --work /work/zoo \
      --target-dir /work/zoo-target --out /out/results-head.jsonl \
      --scoreboard /out/scoreboard-head.md --inapplicable-ok false > /dev/null
    echo "rinzler exit: $?"
    ;;
  *)
    echo "usage: in-container.sh fetch|build|product-fetch|product-build|baseline|zoo" >&2
    exit 2
    ;;
esac
exit 0
