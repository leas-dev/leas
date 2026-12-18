# leas-netstack foundation — implementation plan (W0 → W1)

- **Status:** Proposed for review — plan only; no code, manifests, or workspace
  changes are authorized by this document.
- **Spec:** `docs/aegis/specs/2026-12-18-netstack-design.md` (reviewer decisions
  1–6 resolved 2026-12-18).
- **Date:** 2026-12-18
- **Scope:** Foundation only — W0 (contract + Lab) then W1 (compio runtime
  adapter, shard scheduler/timer, per-shard pools/backpressure, and the W1
  hardening gate). W2+ protocols, crypto, HTTP, transports, XDrive, and Soar
  are out of scope.
- **Evidence:** spec §1–§4, §3.7, §4.1–4.2, §5.1, §7, §9; repository baseline
  `Cargo.toml:4,55`, `crates/leas-native/src/lib.rs:44-48`,
  `crates/leas-native/Cargo.toml:25,29,71,95`,
  `docs/architecture/architecture.md:124,150`,
  `docs/reference/native-core.md`; `netstack/` is currently absent (checked);
  crates.io `compio 0.19.2` metadata (features include `net`, `time`, runtime
  drivers; default features are `runtime` + `io-uring`; no declared MSRV).

## Aegis Visibility

This plan creates two new owners (`leas-net`, `leas-net-lab`) under a nested
workspace, with a `no_std` core, an optional compio runtime adapter, and a
hardening gate that must pass before any upper layer may start. It preserves
the existing `crates/*` workspace, tokio runtime, ring/TLS policy, and wire
behavior; no existing production file should change.

## Goal and Architecture

Build and prove the bed the future stack rests on:

- **W0 — contract and Lab**
  - nested `netstack/` workspace with independently versioned
    `leas-net` and `leas-net-lab`, both `publish = false`;
  - `no_std`, runtime-free core contract: IDs, injected `now`/deadlines,
    pooled `ConnCtx`/`FlowCtx`, buffer leases, typed actions/errors/events,
    capability markers, and step-result shape;
  - mandatory typed per-layer health counters/events and bounded sink;
  - deterministic Lab driver with virtual clock, seeded RNG, path impairment
    model, typed scenario/trace/verdict in memory;
  - compile-fail, zero-allocation, determinism, and no-std checks.

- **W1 — real compio base transport capability**
  - optional `compio = "=0.19.2"` std adapter feature inside `leas-net`;
    no tokio adapter anywhere in `netstack/`;
  - compio-owned buffer/lease bridge, real stream/datagram adapters, shard
    runtime ownership, and completion/cancellation drain rules;
  - per-shard deadline wheel/scheduler that calls core `step` with explicit
    `now` and actions — no per-connection timer tasks;
  - per-shard fixed-capacity pools, pooled contexts/flow slots with generation
    guards, explicit backpressure/exhaustion, and zero steady-state allocation;
  - W1 hardening gate evidence from real loopback and Lab-emulated impairment/
    fault runs; W2 does not start until this gate passes (D15).

Proposed layout (new files only):

```text
netstack/
  Cargo.toml                    # nested workspace: members = ["net", "lab"]
  Cargo.lock                    # nested lockfile for exact pins
  net/
    Cargo.toml                  # leas-net; explicit version, publish = false
    src/
      lib.rs                    # #![cfg_attr(not(any(test, feature = "std")), no_std)]
                                   # #![forbid(unsafe_code)]
      contract/
        mod.rs
        ids.rs                  # ConnId, FlowId, LayerId, Generation
        time.rs                 # Timestamp, Deadline, checked arithmetic
        buf.rs                  # BufferView, OutputSpan, ranges, credits
        lease.rs                # Lease/source traits and ownership contracts
        ctx.rs                  # ConnCtx<S>, FlowCtx<F>, reset/generation
        event.rs                # typed actions/errors/capability markers
        step.rs                 # Layer/step input-result contract shape
      health/
        mod.rs
        event.rs                # metadata-only HealthEvent vocabulary
        counters.rs             # per-layer counters/deltas
        sink.rs                 # caller-owned bounded event sink
      runtime/                  # std feature
        mod.rs
        timer.rs                # bounded deadline wheel
        shard.rs                # shard driver, no per-connection tasks
        pool.rs                 # fixed-class buffer/flow pools
        slot.rs                 # conn/flow slot storage and generation guards
      adapters/
        mod.rs                  # feature-gated exports; no compio type leak
        compio/
          mod.rs
          runtime.rs            # per-shard compio runtime ownership
          buffer.rs             # internal owned-buffer <-> core lease bridge
          net.rs                # real TCP/UDP adapter operations
  lab/
    Cargo.toml                  # leas-net-lab; std-only; publish = false
    src/
      lib.rs
      clock.rs                  # virtual clock; no wall sleeps
      rng.rs                    # deterministic seeded RNG (local fixed algo)
      path.rs                   # delay/jitter/loss/dup/reorder/rate/truncate
      scenario.rs               # format_version, seed, paths, expectations
      runner.rs                 # deterministic core stepping
      trace.rs                  # bounded test trace, hashes, typed records
      verdict.rs                # Pass/Fail/Inconclusive/Error
    tests/
      fixtures.rs               # test-only layer implementing public contract
      determinism.rs
      impairment.rs
      replay.rs
      allocation.rs
      w1_compio_io.rs           # cfg(feature = "compio-tests")
      w1_datagram_impairment.rs # cfg(feature = "compio-tests")
      w1_stream_faults.rs       # cfg(feature = "compio-tests")
      w1_allocation.rs          # cfg(feature = "compio-tests")
```

Ownership direction is one-way: `leas-net-lab -> leas-net`; `leas-net` never
depends on `leas-net-lab`, even in dev-dependencies. Lab's normal build does
not enable compio; W1 gate tests run with Lab's explicit test feature
`compio-tests = ["leas-net/compio"]`.

## Tech Stack

- Rust 2024 workspace, rustfmt/clippy settings mirrored for the nested
  workspace (pedantic + nursery per repo convention); pinned repo toolchain
  `rust-toolchain.toml` applies. Package versions explicit (`0.1.0` each),
  `publish = false`; no root `Cargo.toml`/`Cargo.lock`/hakari changes.
- `leas-net` core: `#![cfg_attr(not(any(test, feature = "std")), no_std)]`
  and `#![forbid(unsafe_code)]`; default features `[]`, no allocator/std/runtime
  dependency; feature `std` for runtime infrastructure; feature `compio`
  (implies `std`) with `compio = "=0.19.2"`, `default-features = false`,
  minimal features `net` + `time` plus the platform driver feature required by
  the pinned manifest (Linux `io-uring`; do not enable compio `quic`, `h3`,
  `tls`, `ws`, `compat`, or TLS backends).
- `leas-net-lab`: std-only; depends on `leas-net` with
  `default-features = false`; no runtime crate in its normal build; feature
  `compio-tests` (added in Task 5) enables `leas-net/compio` only for W1 gate
  tests.
- No tokio, kanal, flaque, heapless, SIMD crates, crypto crates, or
  `serde`/scenario file codec in this foundation. Add a dependency only in the
  task that proves its need; exact pins and license checks apply per spec D9/
  D14.
- Tests use std integration-test crates; a local counting global allocator
  test-only harness measures core/adapter allocations. No new benchmark crate;
  W1 perf evidence is an ignored/optional perf arm or warmed measurement
  recorded by the gate.

## Baseline / Authority Refs

- `docs/aegis/specs/2026-12-18-netstack-design.md`:
  - D1/D7/D8/D9/D10/D11/D12/D13/D14/D15;
  - §3.1 workspace/layout, §3.2 step/context/buffer contract, §3.5 mandatory
    health and flow lifecycle, §3.6 static opt-in, §3.7 W0/W1 and gate rules;
  - §4.1–4.2 runtime/dependency rules, §5.1 Lab surface, §5.2 deferred Soar,
    §5.3 CircumVolve no-copy/funding only, §7 acceptance gates, §9 resolved
    reviewer decisions;
  - reviewer decisions: compio from day one (`0.19.2`), `no_std` core with
    accepted pure-Rust crypto exception (crypto implementation is **not** in
    W0/W1), W0→W1 first scope, `publish = false`/no CI, Soar fully deferred.
- Root `AGENTS.md`: `mbx` wrapper; narrowest test first; workspace clippy form;
  no full local suite; generated files never hand-edited; existing
  `crates/*` untouched; no live DB changes.
- Repository baseline: root workspace members `["crates/*"]`; existing tokio
  app seam in `crates/leas-native/src/lib.rs:44-48`; existing smoltcp/heapless
  use remains untouched. No `netstack/` directory exists at plan time.

## Requirement Ready Check

- **Requirement source:** user request to create the implementation plan for
  the foundation after resolving spec §9; spec §3.7 W0/W1 and D15 gate.
- **Scope and scenarios:** W0 (contract + deterministic Lab) and W1
  (compio adapter + scheduler/timer + per-shard pools/backpressure + gate).
  No W2+ protocol/layer code and no Soar adoption in this plan.
- **Acceptance evidence:** W0 gate and W1 gate below; spec §7 gates 1, 2,
  3 (W0/W1 paths), 4, 6 (W0/W1 failures), 7, 8, 9, 10; gate 5 remains
  deferred and is not claimed.
- **No unresolved spec decisions:** §9 has no open reviewer decisions.
  Implementation choices fixed for executability:
  - time unit `Timestamp = u64` monotonic nanoseconds from adapter origin;
    arithmetic is checked with explicit overflow/refusal behavior;
  - `ConnCtx<S>`/`FlowCtx<F>` are generic over inline stack state; adapter
    storage owns/reset pooled slots; no dynamic state map/downcast;
  - capacities (shard connections, flows per connection, buffer classes,
    timer entries, event sink) are constructor/config parameters, never
    hidden global defaults or unbounded growth;
  - Lab scenario/trace exist in memory with `format_version`, seed, config
    hash and version fields; file serialization, strategy IR/raw wire
    transforms, censor middlebox DSL, and external oracles are deferred to
    later Lab work, not W0/W1;
  - no crypto primitive or pure-Rust crypto crate is selected in foundation;
    only the contract seam boundary is reserved for W2;
  - W1 adapter tests live in `leas-net-lab` under `compio-tests` (real
    underlying compio adapter + Lab driver); `leas-net` unit tests cover
    adapter-internal ownership and timer/pool invariants.
- **Authorization:** plan approval does not by itself start code; execute only
  after the user starts implementation.

## Change Necessity

No existing code or configuration can provide a `no_std`, runtime-free,
compio-backed stack foundation: `crates/leas-native` is tokio-coupled
(`lib.rs:44-48`) and belongs to the existing app workspace. A docs/config-only
change cannot implement or gate the contract, adapter, timer, or pools.
Minimum code boundary is two new packages under top-level `netstack/`:
`leas-net` (core contract, health, optional compio runtime adapter) and
`leas-net-lab` (deterministic runner/impairments), with no root workspace
edits and no existing crate changes. The nested workspace intentionally keeps
outer workspace members `["crates/*"]` unchanged.

## Ripple Signal Triage

- **New public contract:** `leas-net` gets its first public core API; no
  existing consumers. Its contract is generic/capability-based, consumed only
  by Lab and W1 tests in this plan; upper layers are future consumers.
- **Owner/source-of-truth:** `netstack/` owns only the new contract/runtime/
  Lab surface. Existing tokio/ring/smoltcp/schema/wire ownership remains in
  `crates/*` and is not duplicated or modified.
- **Compatibility boundary:** no root manifest/lockfile/hakari changes; no
  existing binary/config/settings/schema/UI/wire behavior; no `leas-net`
  integrated into `leas` yet.
- **Buffer/context/health contract:** exported types and generics must avoid
  runtime/compio type leakage; zero-alloc steady state and context generation
  rules are verified before W1 integration; any contract change after W1
  starts re-runs the affected W0/W1 gate per D15.
- **Retirement:** no compatibility shim or second runtime owner. W0 scaffold
  code is replaced in place by W1 feature modules; `leas-net` never gains a
  tokio fallback. No generated files.

## Plan Pressure Test

- **Owner fit:** new top-level `netstack/` with exactly two crates is the
  minimum spec-approved owner split; a third adapter crate is deferred unless
  feature coupling later demands it.
- **Architecture integrity:** runtime-independent core, one-way dependency
  `lab -> net`, compio only behind the `compio` feature, contexts pooled and
  generation-guarded, timers/pools adapter-owned, no hidden channel or
  per-connection task.
- **Verification economy:** W0 gate is small and deterministic; W1 tests use
  existing loopback/compio and a seeded impairment pump, not external VPS/
  OpenGFW or full app suites. Each fault class maps to a test or explicit
  typed outcome.
- **Executability:** Task 0–4 are sequential enough to keep the contract
  stable; Tasks 5–7 share the W0 contract and can be done in order/inline;
  Task 8 is the integration/gate join. No worktree needed.
- **Result:** proceed to implementation only after plan approval; no W2+ work
  is pulled into the foundation.

## Compatibility Boundary

- No change to root `Cargo.toml`, root `Cargo.lock`, `crates/*` sources,
  `thirdparty/`, ADRs, schema, settings, UI, allocator, or existing wire
  behavior.
- `netstack/` packages: explicit version `0.1.0`, `publish = false`; no CI,
  tags, release workflow, or publication steps.
- `leas-net` default build has no std/runtime dependency; `compio` is
  optional and its owned-buffer/runtime types never appear in public core
  signatures. Existing app remains tokio 1.54.1.
- `leas-net-lab` stays std-only in its default build; `compio-tests` is an
  explicit test feature, not a normal dependency path.
- W0/W1 implement no proxy protocol, codec, TLS/QUIC/crypto primitive, XDrive,
  Soar, scenario file format, or strategy DSL. No Soar code/SPEC/vectors/
  fixtures/oracle bindings. No unlicensed CircumVolve material copied;
  funding acknowledgement remains disclosure only.
- Core `#![forbid(unsafe_code)]`; test-only allocation harness may use the
  standard global-allocator trait in a test crate, never in library code.
- No hard throughput targets are declared before a baseline exists; zero
  steady-state allocation, bounded capacity, explicit backpressure, and
  deterministic timers are mandatory.

## TDD Route

- **Mode:** `off`; **Decision:** `skipped`; **Authority:** no explicit
  user/project strict TDD request in this task; spec D15 still requires
  capability/fault tests and gate evidence.
- **Test posture:** every task adds focused contract/fault tests that would
  catch the plausible consumer-visible bug (wrong deadline order, reuse during
  in-flight completion, leaked compio type, lost backpressure, generation
  aliasing, wrong event attribution, silent allocation), plus compile-fail
  doctests and zero-allocation/determinism tests. No tautological/source-text
  tests; no test-only backdoor in production features.
- **Verification consequence:** W0 gate is a hard stop before Task 5; W1 gate
  is a hard stop before any W2 work. If a test exposes an owner contract
  defect, fix the smallest owner and rerun that layer's gate.

## Measurement and Verification Protocol

Run commands from `netstack/` with the repo `mbx` wrapper (nested workspace
uses its own manifests/lockfile). No root app suite is required for these new
packages.

- W0 build/test:
  - `mbx check -p leas-net --no-default-features`
  - `mbx nextest run -p leas-net --no-default-features`
  - `mbx test -p leas-net --no-default-features --doc` (compile-fail doctests;
    nextest does not run doctests)
  - `mbx nextest run -p leas-net-lab`
  - `mbx tree -p leas-net --no-default-features -e normal` (or equivalent
    dependency inspection) must show no runtime/std/pool crate.
- W1 build/test:
  - `mbx nextest run -p leas-net --features compio`
  - `mbx nextest run -p leas-net-lab --features compio-tests`
  - `mbx nextest run -p leas-net --features compio allocation`
  - (`--features perf-lab` ignored arm when added; record warmed numbers, do
    not gate on an unmeasured throughput constant.)
  - `mbx clippy --workspace --all-targets --all-features -- -D warnings`
  - `mbx fmt --check` (or `mbx fmt` then inspect).
- W0/W1 zero-allocation evidence uses a dedicated single-test integration
  binary with a counting `#[global_allocator]` and setup excluded from the
  counted region (warmup, prewarm pools/runtime, then N iterations +
  `black_box`). Require zero allocations on `step`, buffer lease acquire/
  release, context reset, timer arm/cancel/fire, event emission, and steady
  IO paths. No count assertions on setup storage growth beyond declared caps.
- W1 real-adapter evidence runs actual compio TCP/UDP loopback peers and a
  Lab-controlled seeded impairment pump for delay/jitter/loss/duplication/
  reorder/truncation/rate limits; stream faults cover half-close, reset,
  timeout, backpressure, queue/pool exhaustion, cancellation/drain. All runs
  use short, bounded timeouts; no unbounded wall sleeps.
- Each layer gate records commit/config/seed, exact commands and results,
  pass/fail per capability row, allocation counts/budgets, and known
  unverified limits. A failure in an underlying capability stops the next
  task; no upper-layer workaround is accepted.

## Tasks

### Task 0 — Nested workspace and package baseline (no behavior)

**Files:** `netstack/Cargo.toml`, `netstack/net/Cargo.toml`,
`netstack/net/src/lib.rs`, `netstack/lab/Cargo.toml`,
`netstack/lab/src/lib.rs`, `netstack/Cargo.lock` (generated).

**Purpose:** create the independent W0/W1 workspace without touching the app
workspace or adding runtime dependencies yet.

**Minimum change:**
- Nested workspace with `members = ["net", "lab"]`, resolver 3, edition 2024,
  inherited/declared pedantic+nursery lints, explicit package versions
  `0.1.0`, `publish = false`; nested lockfile checked in.
- `leas-net` skeleton with
  `#![cfg_attr(not(any(test, feature = "std")), no_std)]`,
  `#![forbid(unsafe_code)]`, `default = []`, `std = []`; non-test builds keep
  core code no_std-compatible; no dependencies in
  this task (compio is added only in Task 5). `leas-net-lab` std-only skeleton
  depends on `leas-net = { path = "../net", version = "0.1.0",
  default-features = false }`.
- Do not edit root `Cargo.toml`/`Cargo.lock`, `crates/*`, generated hakari,
  or add README/CI files unless separately requested.

**Verification:** `mbx check -p leas-net --no-default-features`,
`mbx check -p leas-net-lab`, metadata confirms versions/`publish=false`;
`git status` shows only new `netstack/` paths for this task.

**Compatibility/retirement:** no runtime or public behavior; scaffold modules
are populated by Tasks 1–4, not retained as stubs.

---

### Task 1 — Core contract data types, contexts, and capability boundary

**Files:** `netstack/net/src/contract/{mod,ids,time,buf,ctx,event,step}.rs`,
`netstack/net/src/lib.rs`; unit/doctests in those modules.

**Purpose:** define the caller-driven `no_std` contract all W0/W1 paths use.

**Minimum change:**
- Define opaque `ConnId`, `FlowId`, `LayerId`, `StreamId` and
  `Generation` with checked constructors; define `Timestamp(u64)` in
  monotonic nanoseconds and `Deadline` with checked add/compare/overflow;
  no `std::time`, no clock.
- Define borrowed `BufferView`/`OutputSpan`/byte-range/credit types and
  typed step inputs/outputs (consumed/produced counts, actions, events,
  counter deltas, next deadline). No heap, `Box`, `Vec`, `String`, or runtime
  types in core signatures.
- Define generic `ConnCtx<S>`/`FlowCtx<F>` with connection/flow identity,
  generation, inline caller state, deadline/health bookkeeping slots, and
  reset helpers; contexts are exclusively `&mut` per step, never `Arc`/
  `Mutex`/shared maps.
- Define typed action/error classes and minimal sealed static capability
  markers (e.g. stream vs datagram capability); no dynamic dispatch required
  in the hot path. Add at least one `compile_fail` doctest proving an absent
  capability cannot be called.
- Keep `Layer`/step traits generic over layer state/event/action associated
  types with fixed-capacity/slice output; no tracing/formatting types.

**Tests/verification:** unit tests for checked time/deadline edges, ID
generation, buffer bounds/zero-length/split ranges, context reset identity,
capability compile failure; `mbx check -p leas-net --no-default-features`;
`mbx test -p leas-net --no-default-features --doc`.

**Compatibility/retirement:** contract is new; no compatibility shim. No
compio/runtime/std leak; optional `std` feature may expose test helpers only
if clearly cfg-gated and not required by core.

---

### Task 2 — Leases, pooled storage contract, and zero-allocation test harness

**Files:** `netstack/net/src/contract/lease.rs`,
`netstack/net/src/contract/ctx.rs` (reset/slot helpers if needed),
`netstack/lab/src/slots.rs`, `netstack/net/tests/allocation.rs`.

**Purpose:** make buffer/context ownership explicit and measurable before
implementing the runtime pool.

**Minimum change:**
- Define non-blocking `Lease`/`LeaseSource`/output reservation contracts:
  `try_acquire` returns a lease or typed `Exhausted`; lease holds owner/range
  and returns exactly once on drop/release; no async wait in core; no
  global allocator; explicit credit/backpressure representation.
- Define flow/context reset and generation-guard semantics: a context slot is
  reusable only after reset/drain; stale generation tokens are rejected;
  active handlers keep their slot; reset clears counters/state; no implicit
  realloc/expand.
- Implement the Lab-owned fixed-capacity slab/source used by W0 tests
  (preallocated arrays/storage; constructor capacity; no per-op allocation).
  W1 will implement the production per-shard pool behind the same traits.
- Add dedicated `leas-net` allocation integration test (single test, counting
  `#[global_allocator]` in test crate, warmup excluded) covering context
  reset, lease acquire/release, span/event creation, and repeated step calls.

**Tests/verification:** exhaustion/backpressure typed outcome; lease held
during in-flight operation cannot be reissued; double release/generation
mismatch rejected or statically prevented; zero allocations over repeated
warm runs; no allocation in core/default build dependency graph.

**Compatibility/retirement:** pool traits are the only owner; no second
pool implementation in Lab production code; Lab slab is test/tooling-only.

---

### Task 3 — Mandatory typed health/event model

**Files:** `netstack/net/src/health/{mod,event,counters,sink}.rs`; tests in
module.

**Purpose:** make per-layer progress/stall/retransmit/loss/framing/timeout/
failure attribution part of the contract before the adapter exists.

**Minimum change:**
- Define metadata-only `HealthEvent` vocabulary with fixed fields:
  `layer`, `conn_id`, `flow_id`, `seq`, `timestamp`, kind (Progress, Stall,
  Retransmit, Loss, FlowControl, Framing, Auth, Timeout, Reset, LocalLimit,
  PeerError, ProtocolError), code, optional byte/count/rtt values. No
  `String`/payload fields; no formatting.
- Define per-layer fixed-size counters/deltas and an aggregation helper that
  derives connection/flow health from current state + typed events + `now`.
- Define a caller-owned bounded event sink; overflow/full is explicit typed
  outcome (or documented surfaced flag), never silent; core owns no channel
  or queue.
- No `tracing`, logging macros, capture history, or per-packet allocation in
  core; optional capture remains future/out of scope.

**Tests/verification:** event ordering/attribution, counter deltas, deadline
timeout event, sink full/overflow, no payload/secret in event values, zero
alloc on event emission/aggregation; existing contract tests remain green.

**Compatibility/retirement:** mandatory health always compiled in; no
feature can compile it out. No new channel/task owner.

---

### Task 4 — Deterministic Lab W0 runner, clock, seed, impairments, traces

**Files:** `netstack/lab/src/{clock,rng,path,scenario,runner,trace,verdict}.rs`,
`netstack/lab/tests/{fixtures,determinism,impairment,replay}.rs`.

**Purpose:** provide a fast in-process hypothesis/verification loop on the
public contract without wall-clock sleeps or sockets.

**Minimum change:**
- `VirtualClock`: explicit monotonic `now`, deadline queue, `advance_to(next)`
  with fired deadline ordering; no `std::thread::sleep`; no wall clock reads.
- Seeded deterministic RNG implemented locally (no new crate), stable across
  platforms; scenario/seed/config hash recorded in trace/verdict.
- `PathModel`: configurable delay/jitter, loss up/down, duplicate, reorder,
  rate/QPS limit, max payload/truncation; deterministic decision draws from
  seeded RNG; per-path counters/stats. No Soar dependency or copied code.
- Typed in-memory `Scenario` with `format_version`, seed, path configs,
  expectations; `Runner` drives a public `leas-net` layer through
  `step(now, ...)`, fires deadlines in virtual time, records bounded trace
  entries (actions, consumed/produced byte summaries, events, deadlines),
  and returns typed `Verdict` (`Pass`, `Fail`, `Inconclusive`, `Error`).
- Test-only fixture layer in `lab/tests/fixtures.rs` uses only the public
  contract; no private/backdoor APIs. Defer scenario file/serde encoding,
  strategy IR/raw wire transforms, censor rule language, and external
  oracles.

**Tests/verification:** identical seed/config -> byte-identical trace hash and
verdict; changed seed/config changes only expected fields; virtual deadline
hours ahead completes without wall sleep; impairment drops/dups/reorders/rate-
limits deterministically at boundaries; replay from trace reproduces the
verdict; core fixture path allocates zero in the counted region (Lab's own
trace may allocate descriptively).

**Compatibility/retirement:** Lab remains std-only and one-way dependent;
in-memory scenario/trace types are the W0 contract, file serialization is a
later additive task. No predecessor Lab exists to retire.

---

### Gate W0 — Hard stop before any W1 task

Run and record all evidence before Task 5 starts:

- `mbx check -p leas-net --no-default-features` passes; no std/runtime/pool
  dependency in the default core graph.
- `mbx nextest run -p leas-net --no-default-features` passes;
  `mbx test -p leas-net --no-default-features --doc` passes compile-fail tests;
  `mbx nextest run -p leas-net-lab` passes.
- Zero-allocation test proves no allocation on repeated contract/pool/health/
  step operations; context generation/drain rules hold.
- Lab determinism/replay tests prove identical traces with no wall sleeps;
  all impairment boundaries return typed outcomes.
- Evidence record lists commands/results, versions, seeds/configs, known
  limits. Any failure is fixed in W0 owner; do not start W1 to compensate.

## W1 Tasks (start only after Gate W0 passes)

### Task 5 — Pin compio feature and implement runtime/owned-buffer bridge

**Files:** `netstack/net/Cargo.toml`, `netstack/net/src/adapters/mod.rs`,
`netstack/net/src/adapters/compio/{mod,runtime,buffer,net}.rs`,
`netstack/lab/Cargo.toml` (`compio-tests` feature),
`netstack/lab/tests/w1_compio_io.rs`.

**Purpose:** establish compio from day one as the only stack runtime adapter
and prove buffer ownership/cancellation behavior at the OS edge.

**Minimum change:**
- Add optional dependency `compio = "=0.19.2"` with `default-features =
  false`, minimal `net` + `time` and the platform driver feature validated
  against the pinned 0.19.2 manifest; do not enable its `quic`, `h3`, `tls`,
  `ws`, `compat`, or TLS/crypto features. `compio` feature implies `std`;
  `std` alone adds no runtime dependency.
- Implement per-shard runtime ownership in `adapters/compio/runtime.rs`
  (no process-global runtime; each shard owns its runtime/thread), real
  TCP/UDP socket operations in `net.rs`, and internal buffer bridge in
  `buffer.rs` implementing the core lease contract over compio-owned buffers.
  Keep `compio`/`compio-buf` types private to the adapter; public core APIs
  expose only own contract types.
- Define completion/cancellation rules: a buffer is not returned/reused while
  an operation is in flight; completion returns it exactly once; connection
  close/shutdown drains/cancels deterministically; dropping a future cannot
  silently lose ownership. No tokio, no compio compat feature, no background
  task per connection.
- Lab feature `compio-tests = ["leas-net/compio"]` enables W1 integration
  tests; normal Lab build remains std-only/no compio.

**Tests/verification:** feature-on/off checks; dependency graph has no tokio/
compio-quic/tls/http; real compio loopback TCP stream and UDP datagram
exchange through a test core layer; half-close/reset; cancellation/drain
returns leases exactly once and leaves shard usable; compile tests ensure no
compio type in public core signatures. Use short bounded timeouts.

**Compatibility/retirement:** no existing runtime replaced; existing app
remains tokio. No fallback tokio adapter is added. No compio type appears
outside the `compio` feature module.

---

### Task 6 — Per-shard scheduler and bounded deadline/timer wheel

**Files:** `netstack/net/src/runtime/{mod,timer,shard}.rs`; tests in module
and `netstack/lab/tests/w1_timers.rs` (uses W0 Lab + W1 feature as needed).

**Purpose:** own all time/deadline handling in the adapter and drive core
steps without per-connection timer tasks.

**Minimum change:**
- Implement fixed-capacity/preallocated timer queue keyed by opaque timer
  slot/connection/flow: arm, cancel, reschedule, pop-due; stable tie-break;
  compare `Timestamp`; overflow/capacity result typed; no allocation after
  prewarm; no per-arm heap node.
- Implement shard loop that multiplexes compio completions and timer
  expirations, calls layer `step(now, ...)` with injected `now`, executes
  returned actions, computes `next_deadline`, and parks/wakes through the
  runtime; no per-connection spawned timer task. Runtime/maintenance work
  stays on the owning shard; no CPU work migrated to another runtime.
- Tests use a deterministic injected clock/driver; real compio timer
  integration uses short bounded expiry and no unbounded sleep.

**Tests/verification:** deadline ordering/tie/cancel/reschedule/expiry/
overflow; idle deadline fires without socket activity; explicit now passed
to `step`; deadline change and context reset cancel/remove obsolete entries;
zero allocation in arm/cancel/fire after prewarm; timer from dropped/cancelled
connection removed; no leak across repeated connection cycles.

**Compatibility/retirement:** scheduler/timer is adapter-owned; core layers
only return deadlines. No separate timer task/queue owner; retire any
temporary test-only fake clock from production path (test driver owns only
virtual clock).

---

### Task 7 — Per-shard pools, context/flow slots, and explicit backpressure

**Files:** `netstack/net/src/runtime/{pool,slot}.rs`; interaction tests in
`netstack/lab/tests/w1_pools.rs`, `w1_backpressure.rs`.

**Purpose:** turn the Task 2 lease/context contract into bounded production
storage with no hidden waits or global contention.

**Minimum change:**
- Implement per-shard fixed-class buffer pools over preallocated storage:
  non-blocking acquire/release, explicit capacity, class sizing, lease owner
  checks, no cross-thread share/global atomics; pool construction takes
  capacities; refill is not hidden allocation in steady state.
- Implement pooled `ConnCtx`/`FlowCtx` storage/slots with generation tokens:
  flow/connection slots bounded per shard and per connection; reset only after
  completion drain; stale completion tokens rejected; active handles retain
  slots; capacity exhaustion returns typed outcome.
- Define backpressure propagation: when output buffer, flow slot, queue, or
  credit budget is unavailable, the core/adapter receives explicit `WouldBlock`
  (or equivalent) with consumed/produced counts preserving input; retry after
  release yields no byte loss/duplication. No unbounded internal action/queue
  buffering.
- Keep all pool/slot operations shard-local and deterministic; no `flaque`
  candidate needed unless a later external shared resource requires it (not
  in W1).

**Tests/verification:** N vs N+1 capacity; exhaustion yields typed result and
zero allocations; lease not reusable while in flight; generation mismatch
after reset/recycle cannot corrupt new flow; active flow retained; reset
clears counters/state; multi-shard isolation; backpressure retry yields
byte-identical output; no deadlock; counting allocator zero in steady state
after prewarm.

**Compatibility/retirement:** one pool/slot owner in runtime; Lab fixed slab
is test-only; no global mutex/cache; no `Arc<Mutex<_>>` contexts; no fallback
to heap.

---

### Task 8 — W1 integration, impairment/fault suite, measurement, and gate

**Files:** `netstack/lab/tests/{w1_compio_io,w1_datagram_impairment,
w1_stream_faults,w1_allocation}.rs`; `netstack/net/Cargo.toml` (`perf-lab =
["compio"]` feature); ignored perf arm `netstack/net/tests/perf_lab.rs`; no
root files.

**Purpose:** exercise the real compio adapter/scheduler/pools under Lab and
real loopback conditions, measure allocation/performance boundaries, and
record the W1 gate.

**Minimum change / coverage:**
- **Real compio stream/datagram:** actual loopback TCP/UDP peers with accepted
  connect/read/write/order/half-close/reset/shutdown; a seeded Lab impairment
  pump applies delay/jitter/loss/duplicate/reorder/truncation/rate limits on
  datagram paths and stream-relevant delay/reset/timeout around the real
  adapter. Test fixture layer uses public contract only.
- **Failure matrix:** connect refused, peer reset, half-close, idle deadline,
  cancellation/drain, buffer pool exhausted, flow/connection slot exhausted,
  event sink full, queue/credit backpressure, multi-shard isolation, shutdown
  while I/O pending. Expected typed outcomes/events attributable to the owning
  layer; no panic, no silent drop, no lost bytes, no double return.
- **Zero-allocation gate:** dedicated single-test counting-allocator binary
  for warmed W0+W1 paths (real adapter not included in global allocator
  measurement where compio runtime allocates at setup; measure setup-excluded
  steady operations or isolate adapter buffer paths with explicit setup
  boundary; record exactly what is counted). Require zero per steady IO/step/
  timer/pool/event operation allocations; setup allocations remain bounded and
  declared.
- **Perf baseline:** add the `perf-lab` feature and warmed ignored arm for
   loopback stream/datagram throughput and round-trip latency on the W1
   adapter; record hardware/build/op counts; no unmeasured hard throughput
   target, but no regression of declared bounds (capacity/buffer sizes,
   latency ordering) and retain the command for future comparisons.
- **Evidence record:** commit, platform/toolchain, feature list, seeds/
  configs, test commands/results per capability row, allocation results,
  perf baseline, known unverified limits (e.g., kernel TCP owns loss/recovery;
  UDP loss/reorder tested via Lab pump). Mark only exercised capabilities
  supported; all others return typed capability refusal.

**Gate W1 acceptance (hard stop):**
- W0 gate remains green with W1 feature disabled; no `no_std` regression.
- Tasks 5–7 tests + Task 8 integration/fault suite pass; real adapter tests
  run actual compio sockets, no mocks replace adapter/scheduler/pool.
- Zero-allocation evidence and perf baseline recorded; capacity/overload/
  cancellation/drain tests pass; no panic/leak/duplicate lease.
- Dependency graph has no tokio, compio extra protocol/TLS features, or
  unapproved crates; `compio 0.19.2` exact pin and `publish = false` intact.
- If any gate fails, fix the W1 owner and rerun; do not start W2/H2/H3/TLS/
  QUIC/XDrive/Soar from this plan.

**Compatibility/retirement:** no external oracle/network requirement; no
production app wiring. W1 gate evidence is the only claim; no W2 layer is
started or scaffolded.

## Whole-Plan Verification

- Nested workspace builds/tests independently; root `crates/*` and
  `Cargo.toml`/`Cargo.lock` untouched; no CI/release files added.
- W0 commands pass before any Task 5 edit; W1 commands pass before any
  future W2 work.
- `#![no_std]`/no default runtime dependency verified for `leas-net`;
  `leas-net-lab` default graph remains std-only with no compio; compio only
  under `compio`/`compio-tests`.
- Compile-fail, zero-allocation, deterministic claim, real loopback/impairment,
  timeout/cancellation/drain, backpressure/exhaustion, and health attribution
  tests cover every W0/W1 acceptance row in spec §7 that applies to the
  foundation.
- No existing behavior, schema, settings, wire bytes, or generated files
  changed; W0/W1 gates stop before W2; Soar remains deferred/unadopted;
  CircumVolve material remains uncopied; no crypto dependency added.

## Risks and Retirement

- **compio 0.19.2 pre-1.0 risk:** owned-buffer completion, cancellation and
  runtime shutdown are the highest-risk W1 area. Isolate behind the adapter
  feature; test drain/double-return aggressively; if blocked, stop and
  revisit rather than adding a tokio fallback.
- **`no_std`/feature leak:** core must compile with no std/runtime/pool crate;
  any future std-only helper must be feature-gated outside core and recorded.
- **W0 overreach:** contract should stay minimal for W1; do not add W2 codecs,
  crypto crates, scenario serialization, or strategy DSL before the gates.
- **Context/pool type complexity:** generic `ConnCtx<S>`/`FlowCtx<F>` and
  leased buffers can become over-abstracted; keep only the capabilities W1
  exercises and remove dead helpers. No second runtime adapter.
- **Gate erosion:** do not let W1 or upper work begin before W0 evidence, and
  do not let requested performance/features skip zero-alloc/backpressure or
  fault coverage. Lower-layer defect is fixed at owner and its gate reruns.
- **Measurement validity:** counting allocator tests must isolate test-only
  allocations and setup; perf numbers are baseline evidence, not a hard
  unmeasured promise. Kernel TCP loss recovery is not claimed as adapter
  behavior; datagram impairment is tested at Lab pump level.
- **Deferred items explicitly not in this plan:** W2 crypto/TLS/QUIC/HTTP1-3,
  XDrive/transports, Soar/SPEC/vectors, scenario file serialization, strategy
  IR/raw wire transforms, external OpenGFW/VPS/real-core oracles, publication/
  CI. Revisit each only under separate scope after W1 gate.

## Execution Route

- **Inline** for implementation in the current workspace; no worktree or
  subagent decomposition is required for the ordered W0 → W1 gate sequence.
  W0 contract must be reviewed/frozen before W1 tasks; Tasks 5–7 can be
  executed in order and their join is Task 8. The agent owns the final route
  decision; this plan does not authorize starting without user approval.
