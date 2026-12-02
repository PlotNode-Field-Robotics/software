# syntax=docker/dockerfile:1
# Pinned toolbox image: every gate job runs inside this image.
# (Dockerfile is the right tool here: it is the image definition itself; the
# only shell is glue for verified downloads. Rust first still applies to code.)

# debian:trixie-slim, multi-arch index digest (pinned).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG TARGETARCH
ARG RUST_VERSION=1.97.0
ARG RUSTUP_VERSION=1.29.3
ARG NEXTEST_VERSION=0.9.152
ARG DENY_VERSION=0.22.2
ARG AUDIT_VERSION=0.23.0
ARG MUTANTS_VERSION=27.1.0
ARG GITLEAKS_VERSION=8.30.1
ARG VET_VERSION=0.10.3

ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo \
    PATH=/opt/cargo/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Toolchain deps. The cross gcc for the *other* arch lets one image build both
# linux targets; wasm32-wasip2 needs no C toolchain.
RUN set -eux; \
    apt-get update; \
    case "${TARGETARCH}" in \
      amd64) cross=gcc-aarch64-linux-gnu ;; \
      arm64) cross=gcc-x86-64-linux-gnu ;; \
      *) echo "unsupported arch ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    apt-get install -y --no-install-recommends \
      ca-certificates curl git build-essential pkg-config jq xz-utils "${cross}"; \
    rm -rf /var/lib/apt/lists/*

# Rust via rustup-init (sha256 pinned per arch), exact toolchain, three targets.
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) triple=x86_64-unknown-linux-gnu; sha=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;; \
      arm64) triple=aarch64-unknown-linux-gnu; sha=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;; \
    esac; \
    curl -fsSL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${triple}/rustup-init"; \
    echo "${sha}  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --profile minimal \
      --default-toolchain "${RUST_VERSION}" \
      -c rustfmt -c clippy \
      -t x86_64-unknown-linux-gnu -t aarch64-unknown-linux-gnu -t wasm32-wasip2; \
    rm /tmp/rustup-init; \
    rustup set auto-self-update disable; \
    chmod -R a+rX /opt/rustup /opt/cargo

# Cross-linker for the foreign linux target only (native uses plain gcc).
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) printf '[target.aarch64-unknown-linux-gnu]\nlinker = "aarch64-linux-gnu-gcc"\n' > /opt/cargo/config.toml ;; \
      arm64) printf '[target.x86_64-unknown-linux-gnu]\nlinker = "x86_64-linux-gnu-gcc"\n' > /opt/cargo/config.toml ;; \
    esac; \
    cat /opt/cargo/config.toml

# Prebuilt release binaries, sha256 verified. get(): url sha binary-name
RUN set -eux; \
    get() { \
      curl -fsSL -o /tmp/dl.tgz "$1"; \
      echo "$2  /tmp/dl.tgz" | sha256sum -c -; \
      rm -rf /tmp/x; mkdir /tmp/x; tar -xzf /tmp/dl.tgz -C /tmp/x; \
      install -m 0755 "$(find /tmp/x -type f -name "$3" | head -1)" /usr/local/bin/"$3"; \
      rm -rf /tmp/x /tmp/dl.tgz; \
    }; \
    case "${TARGETARCH}" in \
      amd64) \
        get "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}/cargo-nextest-${NEXTEST_VERSION}-x86_64-unknown-linux-gnu.tar.gz" d039b43c3e0958441b6ad0a39c8884d018b3d2e8fb9928f209074b1100b5e17a cargo-nextest; \
        get "https://github.com/EmbarkStudios/cargo-deny/releases/download/${DENY_VERSION}/cargo-deny-${DENY_VERSION}-x86_64-unknown-linux-musl.tar.gz" 9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf cargo-deny; \
        get "https://github.com/rustsec/rustsec/releases/download/cargo-audit%2Fv${AUDIT_VERSION}/cargo-audit-x86_64-unknown-linux-musl-v${AUDIT_VERSION}.tgz" 4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811 cargo-audit; \
        get "https://github.com/sourcefrog/cargo-mutants/releases/download/v${MUTANTS_VERSION}/cargo-mutants-x86_64-unknown-linux-gnu.tar.gz" dfe6dc37d0342c891d2829b5a695aa57c2d0edecef7e7d0399a30cc6e206411e cargo-mutants; \
        get "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks; \
        ;; \
      arm64) \
        get "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}/cargo-nextest-${NEXTEST_VERSION}-aarch64-unknown-linux-gnu.tar.gz" ca1f81a5b86533eb45ab97e0064aa88e925e53aab9a698ca6331a7cad1f85f07 cargo-nextest; \
        get "https://github.com/EmbarkStudios/cargo-deny/releases/download/${DENY_VERSION}/cargo-deny-${DENY_VERSION}-aarch64-unknown-linux-musl.tar.gz" e35a08517fd126a360361b316af76fbbbb55e608ce765010a9b5a537851b80fd cargo-deny; \
        get "https://github.com/rustsec/rustsec/releases/download/cargo-audit%2Fv${AUDIT_VERSION}/cargo-audit-aarch64-unknown-linux-gnu-v${AUDIT_VERSION}.tgz" 00eff3158429b9629abe8748e971f29f99ee53d4cff54a25072cbb15167bdda8 cargo-audit; \
        get "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz" e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 gitleaks; \
        # cargo-mutants publishes no aarch64 binary: build the exact version, locked.
        cargo install --locked --version "${MUTANTS_VERSION}" --root /usr/local cargo-mutants; \
        rm -rf /opt/cargo/registry /opt/cargo/git; \
        ;; \
    esac

# cargo-vet (J-18): Mozilla ships no release binaries, so build the exact version from crates.io.
# --locked uses the crate's own Cargo.lock; cargo checks every crate against the registry
# checksums. judge-rectifier runs `cargo vet --locked` with it.
RUN set -eux; \
    cargo install --locked --version "${VET_VERSION}" --root /usr/local cargo-vet; \
    rm -rf /opt/cargo/registry /opt/cargo/git

# Non-root user. Per-user CARGO_HOME so registry/git caches are writable while
# the toolchain in /opt stays read-only.
RUN useradd --create-home --uid 10001 --shell /bin/bash toolbox \
    && mkdir /work && chown toolbox:toolbox /work
USER toolbox
WORKDIR /work
ENV CARGO_HOME=/home/toolbox/.cargo \
    PATH=/home/toolbox/.cargo/bin:/opt/cargo/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN mkdir -p /home/toolbox/.cargo && cp /opt/cargo/config.toml /home/toolbox/.cargo/config.toml
