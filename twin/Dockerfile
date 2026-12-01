# ARCADE twin base image. BASE_IMAGE is a Debian arm64 image pinned by digest (the workflow passes
# trixie-slim and bookworm-slim). Docker is the only tool that can apply a cgroup memory/CPU cap.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
# `time` gives GNU /usr/bin/time -v (peak RSS); `jq` validates JSON after the plug-pull.
RUN apt-get update \
 && apt-get install -y --no-install-recommends time jq \
 && rm -rf /var/lib/apt/lists/*
