#!/usr/bin/env bash
# Runs inside the toolbox container as uid 10001 (see action.yml).
# /src is the target commit (read-only). Phases:
#   fetch  download the locked dependencies (judge-sandbox network)
#   test   build and run the tests offline (`--network none`); /out is the
#          only extra writable mount.
#   mutants  one shard (/judge/plan/shard) of the planned cargo-mutants runs,
#            offline (/judge/plan read-only).
# Cargo's target dir lives in the container's own writable layer.
set -uo pipefail
export CARGO_TARGET_DIR=/work/target CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0
cd /src
case "${1:-}" in
  fetch)
    cargo fetch --locked
    echo "cargo fetch exit: $?"
    ;;
  test)
    export CARGO_NET_OFFLINE=true
    # nextest's store dir defaults to <workspace>/target/nextest, which is on the
    # read-only /src mount; keep it in the container's writable layer.
    printf '[store]\ndir = "/work/nextest"\n[profile.gate]\nretries = 0\nfail-fast = false\n[profile.gate.junit]\npath = "junit.xml"\n' > /tmp/nextest-gate.toml
    cargo nextest list --workspace --locked --message-format json --run-ignored all > /out/list.json
    cargo nextest run --workspace --locked \
      --tool-config-file gate:/tmp/nextest-gate.toml \
      --profile gate --retries 0 --no-tests fail
    echo "nextest exit: $?"
    cp /work/nextest/gate/junit.xml /out/junit.xml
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
  *)
    echo "usage: in-container.sh fetch|test|mutants" >&2
    exit 2
    ;;
esac
exit 0
