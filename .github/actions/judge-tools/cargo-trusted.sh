#!/usr/bin/env bash
# Run cargo for a trusted job (WP-1, J-01.3/J-01.5). Usage:
#   cargo-trusted.sh TREE cargo-subcommand [args...]
# 1. Pre-cargo tree check: `.cargo`, `.config` and `zoo` in TREE's HEAD must
#    be absent or plain tracked directories (mode 040000), and not symlinks
#    on disk: a symlinked `.cargo` would put a config (rustc-wrapper, ...)
#    from anywhere in force.
# 2. cargo runs from an empty directory with `--manifest-path`, a fresh
#    CARGO_HOME and the toolchain named in TREE/rust-toolchain.toml, so no
#    config is picked up from the working directory, its parents or the
#    runner's ~/.cargo.
# The CARGO_HOME is fresh per job and tree (D-169): made empty under
# RUNNER_TEMP (wiped by the runner for every job) by the first call for
# TREE's commit (its tracked files must be unchanged against that commit),
# and reused only by later trusted calls for that same commit in the same
# job, so the second build of a job does not download
# every crate again. Never restored from or saved to a cache. Without
# RUNNER_TEMP (a local run), every call gets its own as before.
# Shell: a few git and cargo calls; the gate logic lives in crates/xtask.
set -euo pipefail
T=$(cd "$1" && pwd -P); shift
[ "$#" -ge 1 ] || { echo "usage: cargo-trusted.sh TREE SUBCOMMAND [ARGS...]" >&2; exit 2; }
for p in .cargo .config zoo; do
  if [ -L "$T/$p" ]; then
    echo "::error title=pre-cargo check::$p is a symlink in the trusted checkout; refusing to run cargo"; exit 1
  fi
  mode=$(git -C "$T" ls-tree HEAD -- "$p" | awk '{print $1}')
  if [ -n "$mode" ] && [ "$mode" != "040000" ]; then
    echo "::error title=pre-cargo check::$p is tracked with mode $mode, not a plain directory; refusing to run cargo"; exit 1
  fi
done
toolchain=$(sed -n 's/^channel *= *"\([0-9A-Za-z.-]*\)".*/\1/p' "$T/rust-toolchain.toml" | head -1)
[[ "$toolchain" =~ ^[0-9A-Za-z.-]+$ ]] || { echo "::error::cannot read the toolchain from rust-toolchain.toml"; exit 1; }
rustup toolchain list | grep -q "^$toolchain" || rustup toolchain install --profile minimal "$toolchain" > /dev/null
sub=$1; shift
head=$(git -C "$T" rev-parse HEAD)
[[ "$head" =~ ^[0-9a-f]{40}$ ]] || { echo "::error::cannot read the trusted checkout's commit"; exit 1; }
if [ -n "${RUNNER_TEMP:-}" ]; then
  # The home is keyed by commit, so the tracked tree must be exactly that
  # commit. Untracked files are allowed: attest.yml copies its first binary
  # into dist/ before the second build, and cargo reads no config from the
  # tree (it runs from an empty directory with --manifest-path).
  [ -z "$(git -C "$T" status --porcelain --untracked-files=no)" ] \
    || { echo "::error title=pre-cargo check::the trusted checkout has changes; refusing to share a CARGO_HOME"; exit 1; }
  CARGO_HOME="$RUNNER_TEMP/cargo-trusted-home/$head"
  if [ ! -d "$CARGO_HOME" ]; then
    mkdir -p -m 0700 "$RUNNER_TEMP/cargo-trusted-home"
    mkdir -m 0700 "$CARGO_HOME"
  fi
  [ ! -L "$RUNNER_TEMP/cargo-trusted-home" ] && [ ! -L "$CARGO_HOME" ] && [ -O "$CARGO_HOME" ] \
    || { echo "::error::$CARGO_HOME is not this job's own directory"; exit 1; }
else
  CARGO_HOME=$(mktemp -d)
fi
export CARGO_HOME RUSTUP_TOOLCHAIN="$toolchain" CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0
cd "$(mktemp -d)"
cargo "$sub" --manifest-path "$T/Cargo.toml" "$@"
