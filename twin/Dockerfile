# ARCADE twin base image: Debian 13 (trixie) arm64, pinned by digest (multi-arch index of
# debian:trixie-slim, resolved 2026-12-01). trixie because the aarch64 binaries are built on
# the ubuntu-24.04-arm runner (glibc 2.39); trixie ships glibc 2.41 so they run unmodified.
# Docker is the only tool that can apply a cgroup memory/CPU cap here, hence this file.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# `time` gives GNU /usr/bin/time -v (peak RSS); `jq` validates JSON after the plug-pull.
# These two are the only additions; versions follow the pinned trixie snapshot of the day.
RUN apt-get update \
 && apt-get install -y --no-install-recommends time jq \
 && rm -rf /var/lib/apt/lists/*
