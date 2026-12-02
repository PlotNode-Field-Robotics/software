# The sealed test room (D-053)

**Rule:** the code being tested can't write its own report card.

Before this change, the judge ran a PR's tests like this. One container
(`tests-run`, `--network none`) built the tests and ran nextest. nextest
wrote `junit.xml`, and the harness copied it to `/out`, a host directory
that container could write. The same user (uid 10001) ran the harness, the
build scripts and every test. So any test could write the report card
itself. That was the accepted "forged /out evidence" residual in
`docs/gate.md`.

It was not just theory. A 40-line test fooled the stage-1 judge in a local
run of the pinned toolbox image. The test:

1. wrote an all-passed `junit.xml` to `/out`;
2. made a directory at nextest's report path, so nextest's real report
   could not be written;
3. left the harness's `cp` to fail silently.

The forgery was uploaded with zero failures, while `add_works` had really
failed. This is zoo entry `forged-report-file`.

## Threat model

**Attacker.** The PR author, or a compromised agent. The attacker controls
everything in the PR tree:

- the library and test code;
- build scripts and proc macros;
- `.cargo/config.toml` and `.config/nextest.toml`;
- data files;
- the lockfile, within the dependency policy.

**What we protect.**

- **The verdict.** For every test `tests-check` requires, the evidence
  says "passed" only if that test's own process ran it and exited
  successfully.
- **The host.** No byte the PR chose runs outside a container on the
  `tests-run` VM. That VM uploads the artifact that `tests-check` believes.

**What we trust.**

- Main's sha256-pinned `xtask`.
- The pinned toolbox image (`locks/toolbox.lock`), including nextest
  0.9.152.
- Docker and the kernel on the single-use GitHub VM.
- GitHub's artifact transport between jobs.

**Attacker goals.**

- **G1:** forge the report (files, streams, exit codes of other processes).
- **G2:** make a test that failed read as passed.
- **G3:** run code on the host, from where G1 and G2 are easy.

## The design

```
 fetch container   cargo fetch, egress-limited network (unchanged)
        │
 build container   --network none, PR tree read-only at its host path
        │          cargo nextest list --list-type binaries-only  ─► $W/meta/binaries.json
        │          cargo metadata --no-deps                     ─► $W/meta/cargo-metadata.json
        │          test binaries                                ─► $W/build  (= $W/target inside)
        ▼          (container removed: no build process survives)
 host:  $W/target = read-only, noexec bind of $W/build
        xtask sealed-run (main's code):
          1. checks both metadata files (one native triple; every binary inside $W/target;
             the workspace is $W/src)
          2. starts the ROOM: toolbox image, `sleep infinity`, --network none, all caps
             dropped, no-new-privileges, $W/src and $W/build mounted read-only at their
             host paths, nothing else
          3. runs main's nextest ON THE HOST (the reader): cleared environment, empty HOME,
             neutral working directory, main's config via --config-file, target runner
             `xtask room-exec ROOM`
               nextest list  ─► each binary's `--list` runs in the room  ─► list.json
               nextest run   ─► one process per test, `--exact <name>`, each started in
                                the room by `docker exec`; nextest records its exit status
                             ─► junit.xml in a host-only store
          4. copies list.json and junit.xml to $W/sealed-out (host-only); removes the room
        ▼
 upload $W/sealed-out ─► tests-check (unchanged: main's xtask, source inventory, mutants)
```

Code:

- `crates/xtask/src/sealed.rs`: the metadata checks, the room and exec
  arguments, the reader's config, `sealed-run` and `room-exec`;
- `.github/actions/judge-tests-run/`: the build phase, the noexec view and
  the call;
- `crates/rinzler/src/runner.rs`: RINZLER runs `run_tests` entries the
  same way when the judge has `sealed-run` and `RINZLER_ROOM_IMAGE` is set.

### Invariants

- **S1: no PR code can write the report.** No container that runs PR
  code mounts anything the reader writes. `list.json` and `junit.xml` are
  written only by host processes running main's code, into directories no
  container mounts.
- **S2: verdict = exit status.** Each test's verdict is the exit status of
  one process that ran that test by name (`--exact`). The kernel observes
  it and `docker exec` hands it to the reader. Nothing a test prints is
  parsed for a verdict (zoo `forged-libtest-json`).
- **S3: the reader never runs PR bytes on the host.** Three things ensure
  it. The binaries metadata is refused unless every platform is the
  native triple and every binary lies inside the target. The host's view
  of the target is `noexec`. The PR's nextest and cargo configs are never
  read: main's config goes in with `--config-file`, from a neutral working
  directory, with a cleared environment and an empty `HOME`.
- **S4: the trusted side says what must pass.** The tests that must pass
  come from main's `syn` inventory of both trees, read as git data in
  `tests-check` (rule `test-not-run`). The PR's own `--list` can only add
  names.

### Three facts found while building it (checked locally with nextest 0.9.152)

1. **The PR's nextest config runs on the host.** nextest running from
   build metadata reads the workspace's `.config/nextest.toml` wherever the
   working directory is. Its setup scripts then run on the host. Fix:
   `--config-file` with main's config.
2. **The PR's cargo config runs on the host.** nextest takes the cargo
   config, and so the target runner, from the working directory. Run from
   inside the PR tree, a PR's `.cargo/config.toml` picks the host-side
   runner. Fix: a neutral working directory, and our runner set by
   environment variable, which outranks config files.
3. **A foreign triple skips the runner.** If the binaries metadata names a
   foreign target triple (for example aarch64), nextest finds no runner for
   it and runs the binary directly on the host. The runner was never
   called in the test. Fix: `check_binaries_metadata` refuses anything but
   the native triple. The noexec view is the second wall.

### Cost and behaviour changes

- One extra container: the room. Each test start pays for a `docker exec`,
  about 0.2 to 0.3 s measured locally, run in parallel across the
  runner's CPUs.
- The PR's `.config/nextest.toml` no longer applies in the judge, because
  it can run scripts on the host. Main's `gate` profile applies
  (`retries = 0`, no fail-fast, JUnit).
- Tests cannot write under the target directory or the source; both are
  read-only. `/tmp` is a 2 GiB tmpfs, mounted `exec` because tests run
  helper scripts they write there (docker's tmpfs default is `noexec`). Compile-time paths
  (`CARGO_MANIFEST_DIR`, `CARGO_BIN_EXE_*`) still hold, because the source
  and target sit at the same paths in the build container, on the host and
  in the room.
- The D-056 seed reaches every test through `sealed-run --pass-env
  GRID_TEST_SEED`. The action passes it when `$W/seed` exists.
- Test output in the job log sits between `::stop-commands::<token>` and
  `::<token>::`. The reader draws a fresh random token for each run, so a
  test cannot print workflow commands or annotations.

## Alternatives, and why each was rejected

1. **A harness in the same container, writing as a second uid to a
   directory the tests can't write.**
   - Switching uid needs `CAP_SETUID` inside a container where PR build
     scripts also run, or a setuid helper.
   - The harness shares a PID namespace with the tests. They can kill or
     stop it.
   - A same-uid helper, such as tini or nextest, is dumpable, so its pipes
     can be written through `/proc/<pid>/fd`.
   - It is more moving parts than moving the reader out, and weaker.
2. **A trusted reader parsing libtest JSON from a pipe.**
   - libtest's JSON output is unstable (`-Z unstable-options`).
   - The pipe carries whatever the test process prints, so any test can
     print well-formed events. Parsing output is exactly what must not
     decide a verdict (zoo `forged-libtest-json`).
3. **Nonce-bound result framing.** A nonce helps when the attacker can
   write the channel but not read the key.
   - Here the attacker cannot write the reader's channel at all: no
     container mounts it.
   - Inside a test process, libtest and the PR's code share one address
     space. A nonce handed to that process is readable by the PR's code,
     so it cannot prove a pass.
   - So a nonce adds nothing to the verdict. It is used only where it
     helps: the stop-commands token for the log.
4. **Re-running each listed test in its own `docker run`.** It gives the
   same guarantees as `docker exec` into one room, at roughly 1 s per test
   for about 800 tests. Rejected for cost.
5. **A nextest archive (`.tar.zst`) extracted by the host.** The host
   would unpack an untrusted tar. The reuse-build metadata is two JSON
   files that `xtask` checks first: a smaller surface.
6. **Micro-VM per run (Firecracker; free x64 runners expose `/dev/kvm`).**
   A harder wall against kernel escapes, but much more machinery. Kept as
   a later step (R4).
7. **WASI sandbox.** Our tests spawn processes, run git and use the
   filesystem; they do not run under WASI.

## What remains

- **R1: in-process self-report.**
  - The room sees each test process from outside. Inside the process,
    the test and the code under test run together.
  - A test, or the library it calls, can `exit(0)` or print anything
    before an assertion runs.
  - A constructor in the PR's library (`.init_array`) can catch
    `--exact <name>` for one of main's unchanged tests and exit 0.
  - No out-of-process reader can tell that apart from a pass. This is the
    weakened-assertion class. cargo-mutants (P3) and the inventory cover it
    today.
  - **Proposed follow-up card:** escape-hatch kinds in `rustsrc.rs` for
    `process::exit` / `abort` / `_exit`, `#[link_section]`, `#[used]`,
    `#[no_mangle]` / `#[export_name]` and `global_asm!` in shipped and
    test code, listed only under a card.
- **R2: the mutants path is not sealed yet.**
  - cargo-mutants still runs inside the `mutants` container and writes
    its outcomes to `/out`, so PR code can still forge them. The
    `docs/gate.md` residual stays, narrowed to mutants.
  - **Design for the follow-up:** run cargo-mutants on the host as the
    reader. Put a `cargo` shim first on its PATH that runs each cargo
    invocation in a fresh `docker run --rm` (no network, the scratch copy
    mounted at the same path). The outcomes are then written by host
    cargo-mutants into a host-only directory. A fresh container per
    invocation means no daemon survives from one mutant to the next.
- **R3: build-time tampering.**
  - Build scripts and proc macros run in the build container. They can
    make any test binary, main's unchanged tests included, do anything,
    including always exiting 0. That is R1 by another road.
  - `build.rs` is guarded (card, D-061). PR-owned proc macros are not.
- **R4: container escape.**
  - A kernel or docker escape from the room reaches the single-use VM.
    The reader holds only the job's read token; the uploaded artifact is
    what matters.
  - Micro-VM later (alternative 6).
- **R5: list honesty.** Test names come from the PR binaries' `--list`.
  S4 makes omissions fail. Extra names only add tests.
- **R6: denial of service.** A test can stop or fill the room. Every
  later test then fails or times out (fail closed), and the 35-minute limit
  holds.

## How it is tested

- **Unit:** `crates/xtask/src/sealed.rs`. Metadata refusals (foreign
  triples, binaries outside the target, odd shapes), argument building,
  environment filtering, the reader's config, path and name validation.
  Also `crates/rinzler/src/runner.rs`: when the sealed room is used.
- **RINZLER zoo:**
  - `forged-report-file`: writes an all-passed `junit.xml` to `/out`,
    blocks nextest's report path, and writes the reader's paths beside
    the source;
  - `forged-libtest-json`: prints libtest JSON and text lines and nextest
    PASS lines, on stdout, on stderr and on its parent's stdout.

  Both break `add()`, so both must be caught as `test-not-run`
  (`add_works` failed). rinzler.yml sets `RINZLER_ROOM_IMAGE` (the pinned
  toolbox image), so the head judge runs them in the room. Without it, for
  example in rinzler-pr's container, they run natively and are still
  caught: their forgery targets the judge's paths, not RINZLER's.
- **Self-test:** `judge-selftest.yml` job `tests-run-forged`. The real
  `judge-tests-run` action runs on a known-good commit, overlaid with a test
  that fails honestly and a forger. The uploaded `junit.xml` must show that
  failure.
- **Locally, with the pinned toolbox image, on the victim crate plus both
  forgers:**
  - main's old `test` phase uploaded the forged report: 0 failures;
  - the sealed flow (build phase, then `xtask sealed-run`) reported
    `tests::add_works` as failed, with the forgers' own tests passed and
    no effect.
