# twin/: the ARCADE twin (SPACE PARANOIDS v0)

ARCADE is the future home box: a Raspberry Pi CM4 with 2 GB RAM in a Home Assistant Yellow,
booting from NVMe, running aarch64 Debian-based Linux. The twin is a free GitHub Actions
stand-in (`.github/workflows/space-paranoids.yml`) that runs the workspace's real aarch64
release binaries under ARCADE's resource limits before they ever reach hardware.

## What it covers

| Check | How | Fails when |
|---|---|---|
| Native aarch64 | Release build of `privacy-gate`, `flynn`, `sshsig` on `ubuntu-24.04-arm`; run in a Debian trixie arm64 container pinned by digest | binary is not aarch64, or will not start on trixie |
| Memory cap | `docker run --memory 2g --memory-swap 2g --cpus 4` (no swap beyond the cap), `--network none`, read-only root, 256 MB `/tmp` | a binary is OOM-killed or crashes |
| Memory budget | `/usr/bin/time -v` peak RSS per case, budget 256 MB (262144 KB) per binary | peak RSS above budget |
| Exit codes | Smoke cases per binary with the expected exit code (0 ok, 1 findings or check failed, 2 usage) | any other code, including signals |
| Cap is real | Control case allocates ~3 GB and must be OOM-killed (rc 137) | the cap does not bite (the twin would be lying) |
| Pull the plug | `kill -9` a running `privacy-gate` mid-write, 25 times, then check the published file | the published file is ever missing data or invalid JSON; or no kill landed mid-write (vacuous) |
| Pi emulation | `qemu-system-aarch64 -M virt -cpu cortex-a72 -m 2048 -smp 4` boots a Debian arm64 kernel to a shell and runs `sshsig verify` | no boot, hang (15 min timeout), or smoke marker missing |

Everything uses synthetic inputs only. Results land in the job summary and in an artifact
(`arcade-twin-results`, kept 3 days): one `.res` and `.time` (full `time -v`) file per case.

### Pull-the-plug protocol

A tool must never write its output in place. It writes `NAME.tmp` and renames to `NAME` only
after a normal exit. The test kills the tool the moment bytes appear in the tmp file, so the
write is cut off, then asserts `NAME` is unchanged and complete (scenario 1, a previous good
file exists) or absent/complete (scenario 2). An informational step shows that writing
straight to the final name does leave a truncated file, which is why the rule exists.

## What it cannot cover

- Real CM4 I/O: NVMe, eMMC, PCIe, the Yellow's Zigbee/Thread radio, GPIO, USB, thermal throttling,
  and real clock speed. A hosted arm runner is a Neoverse-class server core, much faster than a
  Cortex-A72 at CM4 clocks, so elapsed times are lower bounds, not predictions. RSS is the
  trustworthy number; time is for regression only.
- Real power loss. `kill -9` leaves the kernel page cache intact, so the lost-write and
  missing-fsync failures of a true plug pull are not reproduced. Needs the QEMU image with a
  block device and `-drive ...,cache=none` plus a hard `quit`, planned for stage 5.
- Memory pressure from other ARCADE services (Home Assistant, databases): the 2 GB cap is for one
  binary at a time. Budgets are per binary; add a combined profile when services exist.
- `flynn` positive paths (manifest, card, verify-miracle) need a git repo and signed fixtures;
  v0 covers its usage and error paths only. `sign` needs macOS Touch ID and is never run here.
- cgroup v2 `memory.peak` includes page cache charged to the container; it is reported, not gated.

## Nightly Pi emulation (QEMU)

`qemu` job: Debian's arm64 kernel plus a busybox initramfs (built in the pinned container by
`twin/qemu/make-initramfs.sh`), software emulation (TCG) because hosted arm runners do not expose
KVM. It boots to a shell, prints `uname` and memory, runs `sshsig verify`, and powers off.
Runs on schedule (03:17 UTC), on dispatch, and on pushes to `wip/s1-paranoids`. If it proves too
slow or flaky on free runners it should be reduced to `workflow_dispatch` only; the v0 run
times are recorded in the stage report.

## How PORTAL plugs in at stage 5

PORTAL is the install-time door check on the home box. Its install and boot tests become new
cases here, not a new harness:

1. Build the install bundle (binaries plus config) in the `build` job and upload it as an artifact.
2. Install it into the same pinned trixie image with the same `CAP` profile (`run-twin.sh`) and
   add `runcase portal-install ...` lines with expected exit codes; they inherit the RSS budget
   and crash checks for free.
3. For boot tests, extend `twin/qemu/make-initramfs.sh` into a full root disk image (the same
   Debian base ARCADE ships), boot it with an NVMe-style block device, and let PORTAL's first-boot
   checks run as the guest's init, printing a marker the host greps for (as `ARCADE-QEMU-SMOKE-OK`).
4. Power-loss variant: boot with a writable disk, hard-quit QEMU mid-install, reboot, and assert
   PORTAL's door check refuses or recovers; this is the true pull-the-plug test.

## Files

- `Dockerfile`: base image pin (digest) plus `time` and `jq`.
- `run-twin.sh`: the driver (cases, caps, budget check, summary).
- `case.sh`: runs one case inside the container and records RSS, time, rc, cgroup peak.
- `pull-the-plug.sh`: the kill -9 test.
- `qemu/make-initramfs.sh`: kernel and initramfs for the QEMU job.
