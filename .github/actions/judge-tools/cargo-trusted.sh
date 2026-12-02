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
CARGO_HOME=$(mktemp -d)
export CARGO_HOME RUSTUP_TOOLCHAIN="$toolchain" CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0
cd "$(mktemp -d)"
cargo "$sub" --manifest-path "$T/Cargo.toml" "$@"
