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
#   (mutants: no phase here; the host runs cargo-mutants and starts one
#    container per cargo call, `xtask mutants-run`, D-053.)
#   zoo      rinzler-pr.yml only: build the target's judge (xtask,
#            privacy-gate) and run main's rinzler (/judge/rinzler) over main's
#            zoo (/judge/zoo) with it, offline; results to /out.
# Cargo's target dir lives in the container's own writable layer.
set -uo pipefail
export CARGO_TARGET_DIR=/work/target CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0
[ "${1:-}" = build ] || cd /src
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
  zoo)
    # The PR's judge is PR code: it is built and run only here (no network,
    # no token). Main's rinzler and main's zoo are read-only mounts; what
    # lands in /out is untrusted data for the trusted verdict job.
    export CARGO_NET_OFFLINE=true TMPDIR=/work/tmp
    mkdir -p "$TMPDIR" /work/bin
    cargo build --release --locked -p xtask -p privacy-gate
    echo "judge build exit: $?"
    cp /work/target/release/xtask /work/target/release/privacy-gate /work/bin/
    # Every package the zoo's cargo calls need, unpacked before rinzler
    # records the registry: during the run it must not change.
    cargo metadata --format-version 1 --locked > /dev/null
    # No cgroup can be written here (read-only, all capabilities dropped)
    # and no other uid can be reached: the process sweep by uid.
    /judge/rinzler run --repo /src --zoo /judge/zoo --bin-dir /work/bin --work /work/zoo \
      --isolation sweep --target-dir /work/zoo-target --out /out/results-head.jsonl \
      --scoreboard /out/scoreboard-head.md --inapplicable-ok false > /dev/null
    echo "rinzler exit: $?"
    ;;
  *)
    echo "usage: in-container.sh fetch|build|zoo" >&2
    exit 2
    ;;
esac
exit 0
