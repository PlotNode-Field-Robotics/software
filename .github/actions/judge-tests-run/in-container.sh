#!/usr/bin/env bash
# Runs inside the toolbox container as uid 10001 (see action.yml).
# /src is the target commit (read-only). Phases:
#   fetch  download the locked dependencies (judge-sandbox network)
#   test   build and run the tests offline (`--network none`); /out is the
#          only extra writable mount.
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
  *)
    echo "usage: in-container.sh fetch|test" >&2
    exit 2
    ;;
esac
exit 0
