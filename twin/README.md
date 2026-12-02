# twin/: the ARCADE twin (SPACE PARANOIDS v0)

ARCADE is the future home box: a Raspberry Pi CM4 with 2 GB RAM in a Home Assistant Yellow,
booting from NVMe, running aarch64 Debian-based Linux. The twin is a free GitHub Actions
stand-in (`.github/workflows/space-paranoids.yml`) that runs the workspace's real aarch64
release binaries under ARCADE's resource limits before they ever reach hardware.

## Layout: several twins in parallel

One runner (`ubuntu-24.04-arm`, 4 vCPU, 16 GB) hosts up to five twin containers at once. Every
twin gets `--memory 2g --memory-swap 2g` (ARCADE's RAM, no swap beyond it), `--network none`, a
read-only root, and `--cpus` = 4 / (number of twins) (0.8 each for five). Total memory stays under
the runner's 16 GB. Each twin runs one job, so total wall-clock is the slowest twin, not the sum.

| Twin | Job (script) | Base | What it proves |
|---|---|---|---|
| a | `smoke.sh` | leg base | smoke cases per binary, RSS budget, exit codes, the cap-control (3 GB must be OOM-killed) |
| b | `kill9-publish.sh` | leg base | `kill -9` mid-write (13 kills): the tmp+rename publish protocol never exposes a corrupt file. A process kill, not power loss |
| c | `pressure.sh` | leg base | an awk hog holds ~1.65 GB in the same container (about 300 MB free), then the smoke cases run beside it; none may be OOM-killed (`memory.events` oom_kill 0) and RSS stays in budget |
| d | `smoke.sh` | bookworm (always) | same smoke on a different Debian digest |
| e | `vs-main.sh` | leg base | binaries built from `origin/main` and from this commit side by side: same exit codes and byte-identical stdout for the same inputs. On `main` both are the same commit, so there it only checks determinism; seed of PORTAL's "old verifies new" update test |

Job matrix (2 runners): `pack1-trixie` runs a, b, c, d, e on trixie; `pack2-bookworm` runs a, b,
c, e on bookworm (d is already bookworm). Add legs (more cases, tighter caps, other digests) as
`matrix.include` entries. Binaries are built by the `build` job (`new` and `old`) inside a pinned
bookworm container, so they link against glibc 2.36 and run on both bases.

Per-twin results (peak RSS, elapsed, rc, cgroup peak, twin wall time) go to the job summary table
and the artifact `arcade-twin-results-<leg>` (3 days).

## What it covers

| Check | How | Fails when |
|---|---|---|
| Native aarch64 | Release build inside a pinned bookworm arm64 container on an arm runner; run on bookworm and trixie arm64 | binary is not aarch64, or will not start |
| Memory cap | 2 GB cap with no extra swap, no network, read-only root, 256 MB `/tmp` | a binary is OOM-killed or crashes |
| Memory budget | `/usr/bin/time -v` peak RSS per case, budget 256 MB (262144 KB) per binary | peak RSS above budget |
| Exit codes | Smoke cases with expected exit codes (0 ok, 1 findings or check failed, 2 usage) | any other code, including signals |
| Cap is real | Control case allocates ~3 GB and must be OOM-killed (rc 137) | the cap does not bite |
| Pressure | twin c | OOM kill, hog dies, or budget exceeded under pressure |
| Kill -9 publish | twin b | published file invalid, or no kill landed mid-write (vacuous). Not a power-loss test |
| Main vs head | twin e | any exit code or stdout difference between main's and this commit's binaries |
| QEMU boot smoke | `qemu-system-aarch64 -M virt -cpu cortex-a72 -m 2048 -smp 4` boots a Debian arm64 kernel to a shell and runs one check (`sshsig verify`). Boots and runs one binary; it is not a hardware, I/O or CM4 timing test | no boot, hang (15 min timeout), or smoke marker missing |

Main vs head (twin e) compares main with itself on main's nightly run; it is meaningful on branches and dispatch.

Pressure (twin c) also fails when `memory.events` cannot be read: an unreadable measurement is a failure, never a pass. The driver parses each `.res` as data (`parse-res.sh`: known keys, conservative values, no `eval`); a malformed one fails the leg.

Everything uses synthetic inputs only. Each twin writes one `.res` and `.time` (full `time -v`) file per case.

### Kill -9 publish protocol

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

## Nightly QEMU boot smoke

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
2. Install it into the same pinned images with the same per-twin cap (`run-twins.sh`) and add
   cases with expected exit codes; they inherit the RSS budget and crash checks for free.
   Update test: twin e already runs old and new side by side; PORTAL swaps in "old PORTAL verifies
   a new bundle's signature" there, and a failed verify must leave the old install untouched.
3. For boot tests, extend `twin/qemu/make-initramfs.sh` into a full root disk image (the same
   Debian base ARCADE ships), boot it with an NVMe-style block device, and let PORTAL's first-boot
   checks run as the guest's init, printing a marker the host greps for (as `ARCADE-QEMU-SMOKE-OK`).
4. Power-loss variant: boot with a writable disk, hard-quit QEMU mid-install, reboot, and assert
   PORTAL's door check refuses or recovers; this is the true power-loss test (RT-09); nothing here tests it yet.

## Files

- `Dockerfile`: base image (digest passed as build arg) plus `time` and `jq`.
- `build-in-bookworm.sh`: builds the release binaries inside the pinned bookworm container.
- `run-twins.sh`: the parallel driver (starts twins, budget check, summary).
- `case.sh`: runs one case inside a container and records RSS, time, rc, cgroup peak.
- `smoke.sh`, `pressure.sh`, `vs-main.sh`, `kill9-publish.sh`: the twin jobs.
- `parse-res.sh`: parses a case `.res` as data (tested by `crates/xtask/tests/twin_res.rs`).
- `qemu/make-initramfs.sh`: kernel and initramfs for the QEMU job.
