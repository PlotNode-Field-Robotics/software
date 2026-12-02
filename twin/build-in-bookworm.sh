#!/bin/bash
# Runs INSIDE the pinned bookworm arm64 container: builds the release binaries against glibc 2.36
# (Debian 12), the oldest base the twins use, so one build runs on bookworm and trixie alike.
# Usage: build-in-bookworm.sh SRC_DIR OUT_DIR   (SRC_DIR is a source checkout, mounted writable).
# Rustup is pinned by sha256 (same version and hash as toolbox/Dockerfile).
set -eux
src=$1 out=$2
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates curl build-essential >/dev/null
curl -fsSL -o /tmp/rustup-init https://static.rust-lang.org/rustup/archive/1.29.3/aarch64-unknown-linux-gnu/rustup-init
echo "9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282  /tmp/rustup-init" | sha256sum -c -
chmod +x /tmp/rustup-init
/tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain 1.97.0 >/dev/null
export PATH=/root/.cargo/bin:$PATH
cd "$src"
CARGO_TARGET_DIR=/tmp/target cargo build --release --locked -p privacy-gate -p flynn -p sshsig
mkdir -p "$out"
for b in privacy-gate flynn sshsig; do cp "/tmp/target/release/$b" "$out/$b"; done
ldd --version | head -n 1
