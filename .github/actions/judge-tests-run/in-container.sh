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
#   mutants  one shard (/judge/plan/shard) of the planned cargo-mutants runs,
#            offline (/judge/plan read-only).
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
  mutants)
    # Planned by main's xtask (mutants-plan); /judge/plan is read-only.
    # --cap-lints=true: the PR's #![deny(..)]/[lints] cannot make surviving
    # mutants "unviable"; endless mutants hit --build-timeout (a timeout).
    # --no-config: the PR's .cargo/mutants.toml is not obeyed. Each run's
    # exit code, mutants list and outcomes go to /out for tests-check.
    # Each scratch copy builds in its own target dir (a shared one would mix mutants).
    unset CARGO_TARGET_DIR
    export CARGO_NET_OFFLINE=true TMPDIR=/work/tmp
    mkdir -p "$TMPDIR"
    jobs=$(( $(nproc) / 2 )); [ "$jobs" -ge 1 ] || jobs=1
    shard=$(cat /judge/plan/shard)
    [[ "$shard" =~ ^[0-9]+/[1-9][0-9]*$ ]] || { echo "bad shard" >&2; exit 2; }
    run() {
      local name=$1; shift
      cargo mutants --no-config --no-shuffle --jobs "$jobs" --cap-lints=true --copy-vcs=true --build-timeout=600 \
        --shard "$shard" --output "/work/m-$name" "$@"
      echo "$?" > "/out/mutants-$name.exit"
      cp "/work/m-$name/mutants.out/mutants.json" "/out/mutants-$name-list.json" 2>/dev/null
      cp "/work/m-$name/mutants.out/outcomes.json" "/out/mutants-$name.json" 2>/dev/null
      # cargo-mutants exits 0 without an output directory when the diff holds
      # no mutants: say so with an empty list (the judge requires the list
      # even when it is empty; its rule 1 still demands a mutant for every
      # changed fn).
      if [ "$(cat "/out/mutants-$name.exit")" = 0 ] && [ ! -e "/work/m-$name/mutants.out" ]; then
        echo '[]' > "/out/mutants-$name-list.json"
      fi
      echo "cargo mutants ($name) exit: $(cat "/out/mutants-$name.exit")"
    }
    if [ -s /judge/plan/in.diff ]; then
      run diff --in-diff /judge/plan/in.diff
    fi
    if [ -s /judge/plan/packages.txt ]; then
      args=()
      while read -r p; do [ -n "$p" ] && args+=(--package "$p"); done < /judge/plan/packages.txt
      run packages "${args[@]}"
    fi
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
    echo "usage: in-container.sh fetch|build|mutants|zoo" >&2
    exit 2
    ;;
esac
exit 0
