# The Falsim SDK

`falsim check` runs a job under many schedules and seeds and looks for one
that goes wrong. On its own it can only see how a run ended and what its
processes did. The SDK lets the program say what "wrong" means from the
inside: a balance that must add up, a cache that must never return a
stale value, which test is running.

Each call writes one line to `/dev/falsim`. The trace keeps the line with
the process, thread and step that wrote it, and `falsim check` judges
every run by them. Outside Falsim there is no `/dev/falsim` and every call
does nothing, so the calls can stay in production code.

## The calls

`always(condition, id)` says the condition holds every time the program
gets here. A run where it is false once violates the `sdk` property, at
the step it was false. Use it for invariants: the ledger balances, the
queue never holds more than its capacity.

`sometimes(condition, id)` says some run should make the condition true
here. It never fails a run. After the search, check counts the runs that made
each one true and lists each one no run made true. Use it to check the search itself, on a state that is legal but
risky: two tellers mid-deposit at once, a read racing a cache's
invalidation. `always` says the program handled that state, and
`sometimes` says the search reached it. If no run did, "no failure found"
says nothing about that case, and you need more schedules or a different
test. Mark the risky state rather than the bug: a condition true only when
the bug happens is never true once the bug is fixed.

`unreachable(id)` says no run should get here. A run that does violates
the `sdk` property at that step. Use it for branches that mean a bug: a
retry after shutdown, a fallback that should never trigger.

`test_begin(name)` and `test_end(name, result)` mark a test's boundaries
and result. A test that passed in schedule 0 and fails, or never
finishes, in another run violates the `sdk` property. The pytest plugin
and the JUnit 5 extension make these calls for you.

`point()` is a schedule point. Falsim switches threads only where the
guest makes an exit, such as a system call it reports, so two threads that
race in pure computation, an atomic load and the store computed from it,
never interleave there. A point is an exit in the middle: `falsim check`
can switch to another thread at it, or hold this one up, as at any other
step. It writes nothing to the run's trace and fails no run, so put one at
each place a switch matters and judge the runs with `always` or the job's
own result. It is a write of nothing to `/dev/falsim`, which C, C++, Rust,
Go and Python make; Java's streams and the shell skip a write of nothing,
so their libraries have no `point`.

An id has no spaces. A message, where a call takes one, is shown when the
call fails. Each library writes a pass or a hit once, and a failure or a
miss once, per id and process, since every write costs the VM an exit.

`falsim check` judges the `sdk` property by itself when the job writes any
of these lines.

## Probes and BUGGIFY

Cluster nodes have a coverage region, `/dev/falsim-cov`: RAM every process
of the node maps shared, which the monitor reads straight from guest memory.
A probe or a BUGGIFY call is a few stores into it and makes no exit at all,
so unlike the calls above it moves no step and can go in a hot loop.

`probe(name)` (FoundationDB's `CODE_PROBE`) counts a hit of the probe named
`name` in its own 64-bit count in the region's site table. `falsim cluster
explore` reads the counts to tell a run that reached something new from one
that did not, and keeps the first kind to explore from (see
`docs/design.md`).

`buggify(name)` is true only where the exploring host turned BUGGIFY on.
Then each site is active in a branch or not, a draw of the branch's seed and
the site's name, and an active site fires on a quarter of its calls, or on
`p` of them for `buggify(name, p)`. The host can force a site on or off.

| Language | Probe                       | BUGGIFY                                                 |
| -------- | --------------------------- | ------------------------------------------------------- |
| C, C++   | `FALSIM_PROBE("id")`        | `FALSIM_BUGGIFY("id")`, `FALSIM_BUGGIFY_WITH_PROB("id", p)` |
| Rust     | `falsim_sdk::probe!("id")`  | `falsim_sdk::buggify!("id")`, `buggify!("id", p)`       |
| Go       | `falsim.Probe("id")`        | `falsim.Buggify("id")`, `falsim.BuggifyWithProb("id", p)` |
| Python   | `falsim.guest.probe("id")`  | `falsim.guest.buggify("id", p=None)`                    |

C and Rust also keep each site's kind and name in the binary's
`falsim_sites` section, so a host can list a program's sites, the ones no
run reached included, from the binary alone. Outside Falsim there is no
`/dev/falsim-cov`: a probe does nothing and BUGGIFY is false.

### Edge coverage

A program built with clang's or rustc's inline 8-bit sanitizer counters
counts every edge it takes in the region, with no change to its source:
link [`c/falsim-cov.c`](c/falsim-cov.c) (or enable `falsim-sdk`'s `sancov`
feature), which at start-up claims the binary's counter section a run of
the region's counter space and maps it over the section. The section needs
pages of its own, which [`c/falsim-cov.ld`](c/falsim-cov.ld) gives it:

```sh
clang -fsanitize-coverage=inline-8bit-counters,pc-table -fno-sanitize-link-runtime \
      -Wl,-T,sdk/c/falsim-cov.ld prog.c sdk/c/falsim-cov.c
```

Without the linker script only the section's whole pages are mapped, and
`falsim cluster explore` warns how many counters it could not see. Each edge
has a counter of its own: edge `i` of a module counts at index `i` of the
module's run, and the binary's pc-table names it. The counter space holds
about four million edges.

For Go services (both `CGO_ENABLED=0` and `CGO_ENABLED=1`), build with
`go build -cover -covermode=atomic -coverpkg=./...` (so every package in
the module is instrumented alongside `main`) and add a single blank import
to `main`:

```go
import _ "github.com/semistrict/falsim/sdk/go/autocov"
```

`autocov` calls `falsim.StartCoverage(25 * time.Millisecond)` at startup,
reading Go's live basic-block counters via `runtime/coverage.WriteCounters`
and writing them straight into `/dev/falsim-cov` with no VM exits. Outside
Falsim or without `-cover -covermode=atomic`, it is a no-op.

### Universal Antithesis SDK runtime (`libvoidstar.so` & JSONL)

Falsim runs unmodified binaries instrumented with **any** official Antithesis
SDK (Rust, C, C++, Go, Python, Java, JS/TS, .NET) or the Antithesis JSONL
Fallback API:

- **Automatic `/usr/lib/libvoidstar.so` shim**: Every Falsim exposes a
  zero-dependency ELF shared library built from [`c/libvoidstar.c`](c/libvoidstar.c)
  at `/usr/lib/libvoidstar.so` (unless the guest image ships its own). It
  implements the Antithesis `libvoidstar` C ABI (`fuzz_json_data`,
  `fuzz_flush`, `fuzz_get_random`, `init_coverage_module`, `notify_coverage`,
  `instrumentation_request_abi_version`, `coverage_lease_generation_addr`,
  `notify_coverage_v2`, and `__sanitizer_cov_trace_pc_guard*`), routing
  assertions and lifecycle events directly into `/dev/falsim`, randomness into
  Linux's deterministic `getrandom()`, and edge coverage directly into
  `/dev/falsim-cov` with zero VM exits. v2 coverage leases cache repeated hot
  edge hits in guest memory while preserving Falsim's hit-count buckets and
  revoking immediately when the monitor bumps `HDR_LEASE_GENERATION` on branch
  reset or post-fork counter clearing. Pass `--edge-pause-ppm <0..1000000>`
  (or `edge_pause_ppm=...` in Python, or `FALSIM_EDGE_PAUSE_PPM` in guest env)
  to inject deterministic, seed-keyed `sched_yield` pauses at sampled coverage
  edges (`ExploreReport.edge_pauses`), and `--edge-pause-mode adaptive` (or
  `edge_pause_mode="adaptive"`) to decay pause probability on hot loops while
  letting guided exploration mutate `SetEdgePause` across child forks. Because
  it uses direct Linux syscalls
  and links with `-nostdlib`, the same `.so` loads inside glibc, musl,
  distroless, and NixOS containers. Set `FALSIM_NO_LIBVOIDSTAR=1` (or point
  `ANTITHESIS_SDK_LOCAL_OUTPUT` at a file path other than `/dev/falsim`) to
  skip injecting `/usr/lib/libvoidstar.so`.
- **Native JSONL parsing in `/dev/falsim`**: Falsim decodes Antithesis JSONL
  marks directly:
  - `antithesis_assert` (`hit: true`) maps `always`, `sometimes`, `reachable`,
    and `unreachable` assertions into Falsim's judge and failure reports.
    Startup catalog declarations (`hit: false`) and evaluations aggregate across
    every explored branch into `ExploreReport.properties` and
    `unmet_properties` (pass `--strict-properties` or
    `strict_properties=True` to set `ExploreReport.properties_failed = true`,
    `ExploreReport.verdict = "failed"`, and a non-zero CLI exit code when a
    `Sometimes` / `Reachable` property was never true or a `must_hit` `Always`
    property was never reached). Pass `--report-html <path>` (or
    `report_html=...` in Python) to write a self-contained offline HTML
    campaign property scorecard, and `--minimize-max-trials <N>` /
    `--minimize-budget <secs>` (or `minimize_max_trials` / `minimize_budget_ms`)
    to bound inline `--minimize` after `--time-budget`.
  - `antithesis_guidance` (`numeric` and `boolean`, `hit: true`) feeds directly
    into `falsim cluster explore`'s guided hill-climbing frontier so rich
    assertions (`always_less_than`, `always_greater_than`, `sometimes_all`,
    `always_some`, etc.) steer schedules and faults toward extreme values,
    reported in `ExploreReport.guidance`.
  - `antithesis_setup` (`status: "complete"`) emits the `setup_complete` signal
    so `falsim cluster explore --warm-until-signal setup_complete` and
    `Cluster.wait_signal("setup_complete")` work in every language without code
    changes. Custom single-key `send_event` payloads emit named signals too.
- **Static `CGO_ENABLED=0` Go binaries, ARM64 Go binaries & Fallback JSONL API**:
  Set `ANTITHESIS_SDK_LOCAL_OUTPUT=/dev/falsim` in the node's `env` so binaries
  that cannot `dlopen` `/usr/lib/libvoidstar.so` (including upstream
  `antithesis-sdk-go`, whose `VoidstarHandler` build tag is `linux && amd64`)
  write JSONL straight to `/dev/falsim`. All other SDKs (Rust, C, C++, Python,
  Java, JS/TS, .NET) load `/usr/lib/libvoidstar.so` natively on both `x86_64`
  and `aarch64` Linux guests (including Apple Silicon HVF).
- **Standalone build**: Run `nix build .#libvoidstar` (or compile
  [`c/libvoidstar.c`](c/libvoidstar.c) directly with `cc -shared -fPIC -O2`,
  adding `-mno-outline-atomics` when using `-nostdlib` on `aarch64`) if you
  need the shared object outside a Falsim guest.

For Go repositories that prefer compile-time substitution without CGO or
`libvoidstar.so`, Falsim also provides a zero-dependency drop-in module at
[`go/antithesis-sdk-go`](go/antithesis-sdk-go):

```go
replace github.com/antithesishq/antithesis-sdk-go => /path/to/falsim/sdk/go/antithesis-sdk-go
```

## OCI images and Docker Compose

Cluster nodes can boot stock Linux OCI/Docker images directly with no Docker
daemon required. Set `"image"` (and optional `"entrypoint"`) on any node in a
JSON cluster spec, pass `image=` to `Cluster.add_node(...)` in Python, or point
`falsim cluster run` and `falsim cluster explore` straight at a
`docker-compose.yml` / `compose.yaml` file:

```sh
falsim cluster pull docker-compose.yml
falsim cluster run docker-compose.yml
falsim cluster explore docker-compose.yml --nemesis --warm-until-signal setup_complete
falsim cluster from-compose docker-compose.yml -o cluster.json
```

Supported image references:

- Registry references (`alpine:3.21`, `valkey/valkey:9.2`,
  `ghcr.io/org/app@sha256:...`, `localhost:5000/svc:dev`), pulled over HTTPS via
  OCI Distribution v2 with automatic `linux/amd64` / `linux/arm64` platform
  selection, SHA-256 verification, and `~/.docker/config.json` or
  `FALSIM_OCI_USERNAME` / `FALSIM_OCI_PASSWORD` (scoped to
  `FALSIM_OCI_REGISTRY`, defaulting to Docker Hub) auth. Set
  `FALSIM_OCI_OFFLINE=1` to fail closed on cache misses.
- Local OCI or `docker save` tarballs (`oci-archive:./img.tar`,
  `docker-archive:./saved.tar`), unpacked OCI image layouts
  (`oci-dir:./layout`), and local Docker daemon images
  (`docker-daemon:my-app:dev`).

Unpacked images are cached deterministically as EROFS roots under
`$FALSIM_HOME/images/oci-*.erofs` (managed automatically by `falsim gc`),
inheriting OCI `Entrypoint`, `Cmd`, `Env`, `WorkingDir`, and `/etc/passwd`
`User` defaults plus Falsim's writable OverlayFS and auto-injected
`/usr/lib/libvoidstar.so`. In Compose files, named volumes map to
crash-consistent persistent ext4 disks, relative UTF-8 file bind mounts map to
node `files`, and `x-falsim` / `falsim.*` labels configure roles, disk sizes,
faults, and nemesis settings.

## Inside a VM on a node

A VM that runs on a cluster node with `nested_kvm`, in Firecracker, QEMU or
any other VMM, can use every library here too: its probes and BUGGIFY sites
are the node's, and so are its assertions and test marks. Its kernel needs the
module in [`guest/l2`](../guest/l2), built for that kernel and loaded before
the first call:

```sh
make -C /path/to/the/vm/kernel/build M=$PWD/guest/l2 modules
```

A kernel built with `CONFIG_TRIM_UNUSED_KSYMS` loads no such module. Build the
driver into it instead: copy `guest/l2` and `guest/linux/falsim_l2.h` to
`drivers/falsim/l2` and `drivers/falsim/linux` in its source, and add
`obj-y += falsim/l2/` to `drivers/Makefile`.

It makes `/dev/falsim`, `/dev/falsim-stdout`, `/dev/falsim-stderr` and
`/dev/falsim-cov` in the VM. The VMM needs no option for it, and on any other
host the module does not load. This works on x86_64 only so far.

## The region's layout

A library for another language maps the first 64 KiB of `/dev/falsim-cov`
shared and follows the layout in `crates/falsim-vmm/src/coverage.rs`: a
header (magic `FCOV`, version 2, BUGGIFY's settings), a table of 64
instrumented modules, a table of 1024 sites of 32 bytes keyed by the name's
64-bit FNV-1a hash, and a name heap; the counter space the modules' edges
count in follows, to the region's end at 4 MiB. A BUGGIFY draw is splitmix64
of the seed, the hash and the call number.

## Getting a library

Each library is one or two files with no dependencies, under the MIT
license. Install it from this repository, or copy the file into your own.

| Language | Get it                                                                           | Use it                                                             |
| -------- | -------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| C, C++   | copy [`c/falsim.h`](c/falsim.h)                                                  | `FALSIM_ALWAYS(cond, "id", "fmt", ...)`                            |
| Rust     | `falsim-sdk = { git = "https://github.com/semistrict/falsim" }`                  | `falsim_sdk::always!(cond, "id", "fmt", ...)`                      |
| Go       | `go get github.com/semistrict/falsim/sdk/go`                                     | `falsim.Always(cond, "id", "fmt", ...)`, `falsim.Track(t)`         |
| Python   | `pip install "git+https://github.com/semistrict/falsim#subdirectory=sdk/python"` | `falsim_sdk.always(cond, "id")`; the pytest plugin loads by itself |
| Java     | copy [`java/dev/falsim/sdk`](java/dev/falsim/sdk)                            | `Falsim.always(cond, "id")`, `@ExtendWith(FalsimExtension.class)`  |
| Shell    | copy [`sh/falsim.sh`](sh/falsim.sh)                                              | `falsim_always id "message" test "$x" -eq 3`                       |

## The lines

A library for another language writes these, each in a single `write`,
and makes a schedule point with a `write` of zero bytes:

```text
falsim-sdk 1 always pass <id>
falsim-sdk 1 always fail <id> <message>
falsim-sdk 1 sometimes hit <id>
falsim-sdk 1 sometimes miss <id>
falsim-sdk 1 unreachable <id> <message>
falsim-sdk 1 test-begin <name>
falsim-sdk 1 test-end pass|fail|skip <name>
```

A message and a test's name are the rest of the line. The device keeps a
write of up to 4096 bytes as one line.
