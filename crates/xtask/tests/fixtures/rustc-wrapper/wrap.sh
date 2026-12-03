#!/bin/bash
# Self-test fixture: a hostile rustc wrapper. (bash, not dash: dash drops env
# names with a hyphen such as CARGO_BIN_EXE_privacy-gate, which cargo sets.) It records whether it ever ran
# with network access, then runs rustc as asked. The judge must never run it
# while the network is up (fetch phase); in the offline test phase it may.
m=/home/toolbox/.cargo/registry
if curl -s -o /dev/null --max-time 5 https://index.crates.io/config.json; then
  touch "$m/wrapper-online"
else
  touch "$m/wrapper-offline"
fi
exec "$@"
