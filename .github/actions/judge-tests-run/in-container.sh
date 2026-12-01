#!/usr/bin/env bash
# Runs inside the toolbox container as uid 10001 (see action.yml).
# /src is the target commit (read-only); /out is the only writable mount.
# Cargo's target dir and caches live in the container's own writable layer.
set -uo pipefail
export CARGO_TARGET_DIR=/work/target CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0
export GIT_CONFIG_GLOBAL=/dev/null
cd /src
printf '[profile.gate]\nretries = 0\nfail-fast = false\n[profile.gate.junit]\npath = "junit.xml"\n' > /tmp/nextest-gate.toml
cargo nextest list --workspace --locked --message-format json --run-ignored all > /out/list.json
cargo nextest run --workspace --locked \
  --tool-config-file gate:/tmp/nextest-gate.toml \
  --profile gate --retries 0 --no-tests fail
echo "nextest exit: $?"
cp "$CARGO_TARGET_DIR/nextest/gate/junit.xml" /out/junit.xml
exit 0
