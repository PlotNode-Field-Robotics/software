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
 upload $W/sealed-out ─► tests-check (main's xtask, source inventory; no mutants per PR, D-115)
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
  parsed for a verdict (zoo `forged-libtest-json`). This assumes libtest is
  the program: a target with `harness = false` and its own `main` answers
  `--list` and `--exact` however it likes (review-final F1). So any change
  to a crate's target tables, and every file of a package with a custom
  harness, needs a FLYNN card (zoo `harness-false-fake-main`).
- **S3: the reader never runs PR bytes on the host.** Three things ensure
  it. The binaries metadata is refused unless every platform is the
  native triple and every binary lies inside the target. The host's view
  of the target is `noexec`. The PR's nextest and cargo configs are never
  read: main's config goes in with `--config-file`, from a neutral working
  directory, with a cleared environment and an empty `HOME`.
  Review-final F4 found a fourth road: nextest builds the host-side
  runner's `LD_LIBRARY_PATH` (and sets build scripts' `rustc-env` values)
  from the metadata, so a forged `libdir`, `linked-paths` or
  `build-directory` loaded a PR library into `room-exec` on the host. Now
  those fields are checked (inside the target, no loader variables), the
  reader passes nextest a copy it rebuilt itself (libdirs at the target,
  no build-script environment), every library directory must resolve
  inside the `noexec` target with symlinks followed, the PR tree is
  `noexec` on the host as well, and `room-exec` refuses to start a test
  with a loader variable set or a library path outside the target (a
  tripwire). The build phase's output is printed under
  `::stop-commands::` with a fresh random token.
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

## The mutants path

The same rule holds for cargo-mutants (P3, weakened assertions): the code
under test can't write its own mutation verdict.

**Before.** cargo-mutants ran inside the `mutants` container, as the same
uid as every build script and test it started. It wrote `outcomes.json`
into that container, and the harness copied it to `/out`. Reproduced
locally with the pinned toolbox image on the victim crate:

1. **`forged-mutants-outcomes`.** A test starts a helper that waits for the
   cargo-mutants process, stops its parent (the harness that copies the
   evidence) until cargo-mutants has exited, rewrites every `MissedMutant`
   as `CaughtMutant`, and lets the harness go on. cargo-mutants printed
   "2 missed"; the uploaded `outcomes.json` said every mutant was caught.
2. **`mutants-marker-file`.** A test passes the first time it runs in a
   scratch copy (the unmutated baseline) and leaves a marker. Every later
   run finds it and fails, so all 18 mutants read as caught, two of them
   falsely.

**Now.**

```
 fetch container   unchanged
 host:  xtask mutants-run (main's code)
          1. refuses a source tree that holds a symlink or special file (the
             host reads and copies it)
          2. runs main's cargo-mutants (copied out of the pinned image) ON THE
             HOST: cleared environment, TMPDIR = a host scratch dir, --output in
             a host-only dir, main's flags (--no-config, --cap-lints, --shard)
          3. cargo-mutants' $CARGO is `xtask mutants-cargo` (a symlink named
             cargo). Each cargo call is one fresh `docker run --rm`:
               metadata / locate-project  source read-only
               test --no-run (build)       scratch copy read-only, its target writable
               test (tests run)            scratch copy and target read-only, fresh
                                           empty cargo lock files, fresh tmpfs at
                                           target/tmp
             build and test calls never mount the pristine source; the
             scratch copies hold no .git (--copy-vcs=false, review-final F3)
             always: --network none, all caps dropped, no-new-privileges, pids,
             memory, cpus, a fresh /tmp; caches read-only; main's toolchain
             pinned (RUSTUP_TOOLCHAIN) and every rustc wrapper cleared; only
             cargo-mutants' own variables and --pass-env names enter
          4. copies mutants.json / outcomes.json / the exit code to /out (host
             only); removes every container of the run and the scratch copies
        ▼
 upload /out ─► tests-check (unchanged)
```

D-115: the judge's action no longer has a mutants branch (no mutation
testing per PR); `mutants-nightly.yml` runs the same `mutants-run` on main
every night.

Code: `crates/xtask/src/mutrun.rs`; `mutants-nightly.yml`; RINZLER
(`crates/rinzler/src/runner.rs`) and `mutants-baseline.yml` call the same
`mutants-run`, so the baseline locks come from the same execution.

### Invariants

- **M1: no PR code can write the verdict.** `outcomes.json`, `mutants.json`
  and the exit code are written by host processes running main's code into
  directories no container mounts.
- **M2: verdict = exit status, time = host clock.** A mutant is caught only
  if its test container exited non-zero. Timeouts are cargo-mutants' own
  clock on the host; a timed-out call's container is removed before the
  next call in that scratch copy starts (fixed name per copy), so a hang
  stays a miss (D-058).
- **M3: tests leave nothing behind.** In the test phase every path a test
  can write is fresh per container: `/tmp`, `target/tmp`, the cargo lock
  files, the container layer. So a test cannot tell the baseline from a
  mutant by what an earlier run left.
- **M4: the host never runs or follows PR bytes.** Only cargo-mutants (main's
  pinned binary) and xtask run on the host. The tree may hold no symlink.
  cargo's output that the host parses (`metadata`, `locate-project`) comes
  from main's toolchain with no wrapper.
- **M5: fail closed.** A refused call or a docker failure (exit 125 to 127)
  is recorded in a host-only state file; `mutants-run` then writes no
  evidence for that run (`mutants-missing`).

### Kept

- D-058: a timeout is a miss; "nothing to test" fails (judge unchanged).
- Sharding (`--shard k/N`, the plan), and the differential lock check
  (`locks/mutants-missed.lock`, now built by the same sealed run).

### Cost

Two containers per mutant (build, then test), about 0.5 s each, in
parallel across `--jobs` scratch copies (each container capped at 6 GiB).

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
  - **Narrowed by D-099:** early exits (`process::exit`, `abort`,
    `_exit`, `atexit`, `exec`, `syscall`), linker hooks (`#[no_mangle]`,
    `#[export_name]`, `#[link_section]`, `#[used]`, `#[link_name]`) and
    assembly in shipped and test code are escape hatches listed only under
    a FLYNN card (`early-exit-needs-card`); renames and value uses are
    refused (`early-exit-alias`). Zoo `early-exit-before-assert` and
    `early-exit-alias`.
  - **Review-final F2:** glob imports of `std::process`, `libc`, `nix`
    and `unistd` and imports of an exit function by its bare name are
    refused (`early-exit-alias`), so a bare `exit` can no longer name the
    function; a foreign `extern` block that declares one (or `kill`,
    `raise`, `pthread_exit`) and dynamic symbol lookups (`dlsym`,
    `dlvsym`, `dlopen`, `dlmopen`, `libloading`) are early-exit hatches
    (a card), and an extern-declared name may not be taken as a value.
    Zoo `early-exit-glob-value`, `early-exit-extern-value`,
    `early-exit-dlsym-lookup`. A conditional `return` before an assert is
    just as good as an exit and no rule looks for it: mutation testing is
    the wall for that class. Still open: a name built by a macro
    (`macro_rules!` `$f` paths, `paste!`), an existing listed wrapper
    called from new code, a dependency that exits, and plain wrong
    asserts (mutants).
- **R2: closed.** The mutants path is sealed ("The mutants path" above).
- **R3: build-time tampering.**
  - Build scripts and proc macros run in the build container. They can
    make any test binary, main's unchanged tests included, do anything,
    including always exiting 0. That is R1 by another road.
  - `build.rs` is guarded (card, D-061), and so are new or changed
    proc-macro crates and everything they reach (card, D-101).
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

- **R7: a mutated build can recognise itself.** A test, or the code it
  calls, runs from the mutated source and can read it (or the target's
  timestamps, or cargo's argv, which names fewer packages for a mutant
  than for the baseline) and fail on purpose. M3 removes the cheap road
  (a marker); this one is the in-process class of R1. Rule
  `include-own-source`, the early-exit card rule and review cover part of
  it. The argv road is closed: the shim gives every build and test call of
  a run the baseline's package set (`canonical_args`, recorded in the
  host-only state directory by the run's first call), so cargo's arguments
  are the same for the baseline and every mutant. Review-final F3 closed
  the cheap source roads: build and test calls no longer see the pristine
  PR tree (only their scratch copy), the copies hold no `.git`, and test
  code that reads its own package's `src/` at run time is a hatch
  (`own-source`, rule `test-reads-own-source`, a card; zoo
  `test-diffs-own-source`). What remains is a test that embeds a hash or
  copy of its source and reads it through a path the scan cannot see
  (built from string pieces), and the target's timestamps.
- **R8: build-time state.** The build phase may write the scratch copy's
  target, so a PR build script (carded, D-061) or proc macro (carded when
  new or changed, D-101) can leave state for the next mutant's build. That
  is R3; a card-free PR can no longer bring either.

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
- **RINZLER zoo, mutants:** `forged-mutants-outcomes` and
  `mutants-marker-file` (class forged-evidence, `expect_rule =
  "mutant-missed"`). rinzler.yml's head judge runs them through `xtask
  mutants-run` (`RINZLER_ROOM_IMAGE` set).
- **Unit:** `crates/xtask/src/mutrun.rs` (modes, mounts, environment,
  names, locks, plan, refusals).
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
