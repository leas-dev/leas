# leas-netstack — sans-I/O network stack, composition contract, and Lab

- **Status:** Draft — reviewer decisions 1–6 resolved 2026-12-18 (no code, manifests, or workspace changes authorized by this spec)
- **Date:** 2026-12-18
- **Evidence:** repository inspection of `Cargo.toml`, `Cargo.lock`,
  `crates/leas-native/src/lib.rs`, `crates/leas-native/Cargo.toml`,
  `docs/architecture/architecture.md`, `docs/reference/native-core.md`,
  `docs/research/2026-12-11-heapless-opportunities.md`, `thirdparty.toml`,
  `thirdparty/INDEX.md`, the `thirdparty/Xray-core` XDrive sources, and the
  `thirdparty` references listed below; crates.io metadata snapshot taken
  2026-12-18; public documentation and source inspection of `compio`,
  `kanal`, `flaque`, Soar, and CircumVolve. No prototypes or benchmarks were
  run for this document.
- **Related:** ADR 0019 (WireGuard L3 outbound), `thirdparty/INDEX.md`,
  `docs/aegis/INDEX.md`.

## Aegis Visibility

This proposes a new top-level workspace outside `crates/`, with its own
packages, release versions, runtime boundary, dependency budget, protocol
composition contract, and lab/corpus policy. Those are durable ownership,
dependency-direction, public-contract, and source-of-truth decisions that
would otherwise be scattered across code and test harnesses. Nothing in this
spec is implemented; reviewer decisions 1–6 are recorded below, but no
manifest, source, clone, or fixture change is authorized by this document.

## Goal

Build `leas-netstack`: a runtime-independent sans-I/O network stack with
per-layer, end-to-end observable connection state, plus a deterministic
hypothesis-testing Lab that drives the real stack cores without sockets,
Docker, or wall-clock sleeps.

Success is observable:

- every layer is a caller-driven state machine driven by injected time,
  explicit input events and caller-owned buffers; no layer owns a socket,
  timer, task, channel, runtime, or global allocator;
- normal transports and future exotic protocols are expressed through
  capabilities, not core forks;
- steady-state packet handling allocates zero times and exposes typed
  progress, stall, retransmit, framing, and failure evidence;
- Lab can reproduce a scenario from seed and configuration, run it in virtual
  time, inspect every layer event and emitted byte, and return a typed verdict;
- layers are implemented and hardened ground-up; no layer above starts until
  the real underlying layer has passed its capability-hardening gate;
- `leas-net` core targets `#![no_std]` and allocation-free steady state; the
  compio adapter is the production runtime adapter from day one;
- `leas-net` and `leas-net-lab` remain independently versioned and depend on
  each other in one direction only; both start with `publish = false`.

## Non-goals

- No rewrite or deletion of existing `crates/leas-native` or other `crates/*`
  code in this design. Existing behavior and protocol ownership remain until a
  separate migration is accepted.
- No process-wide migration of existing `crates/*` from tokio now. The new
  `netstack/` uses compio from day one; migrating the existing app runtime is
  a separate decision.
- No embedded Python, Lua, or other scripting runtime in the core. The
  strategy language is a typed Rust IR; external Python programs remain
  external evidence/oracles.
- No automatic import of unlicensed CircumVolve programs or configs into this
  repository.
- No Soar adoption or implementation in this phase; it remains a deferred
  design guardrail only.
- No claim that an emulated censor is real-world censorship ground truth.
- No private internals or test-only backdoors required for Lab to exercise the
  core; Lab uses the same public contract as production.
- No change to the workspace allocator, existing app runtime (tokio), schema,
  settings, or existing proxy behavior.
- No publication or CI/release workflow in this phase; both new packages start
  with `publish = false`.

## 1. Grounded baseline

### 1.1 Existing workspace and seams

- `Cargo.toml:4` defines the workspace as `members = ["crates/*"]`; line 6
  uses resolver 3. `tokio 1.54.1` is the workspace runtime (`Cargo.toml:55`).
- `docs/architecture/architecture.md:150` records one process and one tokio
  multi-thread runtime. The TUI event loop owns the main task; slow work is
  spawned and reports through the `CoreEvent` channel.
- `crates/leas-native/src/lib.rs:44-48` defines the current stack seam as
  `tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Any`; the crate
  forbids unsafe code at `lib.rs:32`.
- `crates/leas-native/Cargo.toml:25,29,71,95` already carries tokio, heapless
  0.9, wide 1.7.1, and smoltcp 0.14. `docs/architecture/architecture.md:124`
  documents WireGuard as a sans-I/O `core/` plus a smoltcp userspace stack.
- `docs/research/2026-12-11-heapless-opportunities.md` found that heapless is
  already transitive through smoltcp, is not a general app-layer allocator
  substitute, and belongs only where a fixed bound is proven and overflow has
  explicit handling.
- The existing workspace therefore cannot host a runtime-independent core
  behind the current `crates/*` default layout without either leaking tokio
  types into the core or creating a second, ambiguous build/release domain.
  Keeping the new stack outside `crates/` makes that boundary explicit.

### 1.2 Reference implementations analyzed

Pins and descriptions are also recorded in `thirdparty.toml` and generated
`thirdparty/INDEX.md`; all three reference repos and Xray-core are read-only
references and are not built or linked by the stack.

| Reference | Pin / evidence | Findings that shape this design | Do not copy |
| --- | --- | --- | --- |
| `thirdparty/zapret2` | `master@581990d4f5c8` | C packet engine (`nfqws2`/`winws2`) with Lua strategy libraries and `blockcheck2`; dissects flows, reassembles, classifies protocol payload, exposes markers/positions and ordered transforms, with `PASS`/`MODIFY`/`DROP`; runtime failure detector (RST, HTTP redirect, retransmission thresholds, UDP imbalance) and per-host state. | Lua callback per packet, kernel/netfilter coupling, script-sized strategy engine in the core. |
| `thirdparty/b4` | `main@309af19377c5` | Go NFQUEUE/TUN/TPROXY service; sets with targets (domains, IP/CIDR, GeoIP/GeoSite, ports, source), priority/specificity, strategy pools, split/disorder/OOB/wssize/fake-SYN/TCP-MD5, synthesis/parsing of TLS/QUIC/HTTP/DNS, discovery, watchdog, escalation and DPI detector. | Go runtime/goroutines, raw-socket/sleep pacing, per-packet maps and allocations, the web/config surface. |
| `thirdparty/GoodbyeDPI` | `master@f593a276f9ec` | WinDivert single loop; passive DPI fingerprints (RST/302 redirect); HTTP header mutations; TLS fragmentation; fake TTL/checksum/sequence packets; DNS redirect; auto-TTL/hop tracking. | Windows-only architecture, limited state machine, malloc-backed connection tables, no reusable protocol core. |
| `thirdparty/Xray-core` | `v26.11.9`, commit `676eaf66f8f0` | XDrive is a transport: `RegisterTransportDialer` at `transport/internet/xdrive/xdrive.go:39`, byte-stream `Read`/`Write` at `conn.go:60,100`, config fields `remote_folder`/`service` at `config.proto:9-10`. Internally it uses storage sessions, slot rings, WAL fallback, polling, timers and HTTP clients over Drive/S3/template/local backends. | Mistaking XDrive for an application protocol; copying its non-stream storage mechanism into the transport abstraction. |

Adopted lessons from these references are encoded in D3, D5, D6 and the Lab
contract: structured parse views plus raw range mutation, ordered transform
pipelines, bounded trigger/state machinery, per-path health, and protocol
framing independent of the host runtime.

### 1.3 External protocol and corpus inputs

**Soar** (`getlantern/soar`, Apache-2.0, pre-release wire spec v1):

- A DNS tunnel carrying TCP streams through recursive resolvers to an
  authoritative zone; one session spans multiple resolvers, each a path with
  its own RTT, loss, rate-limit, name-length, answer-size budget and window.
- Packet-oriented rather than segment-oriented: one packet-number space,
  frames (`PADDING`, `PING`, `ACK` ranges, `RESET_STREAM`, `MAX_STREAM_DATA`,
  `CLOSE`, `LOST`, `OPENED`, `STREAM`), answer-as-ack, `LOST` reports,
  server-held queries, per-path loss detection and window shrinking.
- DNS carrier mechanics: base32 lower-case QNAME payloads, 253-character and
  resolver-specific name limits, EDNS, TXT character-strings or numbered AAAA
  chunks, shuffled/duplicate RRsets, case-insensitive matching, no-data/SOA,
  signed unknown-session replies, TCP/53 RFC 7766 pipelining, forged-answer
  rejection.
- Crypto: X25519 + Ed25519 transcript signature; HKDF-SHA256; ChaCha20-Poly1305
  with an **8-byte truncated** tag and custom packet-number masking, not the
  standard 16-byte-tag AEAD wrapper or QUIC header protection.
- `bench/emu/resolver.go` models delay, jitter, loss up/down, QPS limits,
  answer truncation, TXT filtering, dead resolvers, QNAME length limits, UDP
  blocking while TCP/53 works, answer injection, and volume policing after a
  threshold. `SPEC.md` and `testdata/vectors.json` are interoperability
  evidence. Soar is pre-release; if a later decision adopts an oracle, pin it by
  commit.

**CircumVolve** (`SPIN-UMass/ccs26-circumvolve`, GitHub `license: null`, no
LICENSE file; repository description: ACM CCS 2026 artifacts):

| Scenario class | Files counted in tree | Observed method families |
| --- | ---: | --- |
| DNS-Blocking | 110 | case randomization; compression pointers/chains/indirection; multi-question; qclass/TXT/AAAA/EDNS0/decoy question variants; label manipulation |
| HTTP-Blocking | 29 | request formatting/header anomalies, e.g. `Host` split across obs-fold with a horizontal-tab continuation |
| TLS-SNI-Blocking | 3 | valid ClientHello constructions including trailing-dot SNI |
| QUIC-SNI-Blocking | 6 | valid QUIC Initial constructions including punycode SNI and a decoy extension containing another hostname |
| TCP-IP-Header-Manipulation | 40 | Geneva-style seed/success programs: duplicate/scheduled packets, corrupted SYN payload/checksum/ACK/options/MD5, RST races, TTL/flags, segmentation/reassembly offsets, HTTP/TCP fragmentation with FIN |

The corpus validates a common shape: match wire fields or offsets/state, then
drop, pass, edit, duplicate, split, delay, inject, or schedule packets while
one variant stays wire-valid for the server. Its local evaluator runs a client
against OpenGFW in Docker; remote evaluation runs against VPS instances in
censored countries. Those external runs are optional validation, not the
default Lab path.

### 1.4 Dependency and library evidence (2026-12-18)

| Candidate | Snapshot | Relevant facts / assessed use |
| --- | --- | --- |
| `compio` | `0.19.2` stable (MIT, 2026-08-18); `0.20.0-beta.2` | Thread-per-core completion-based runtime; owned buffers; IOCP/io_uring backends. Selected as `leas-net` runtime from day one (D7); 0.20 beta adds/extends tokio compatibility but is not baseline. No declared MSRV. |
| `kanal` | `0.2.0-beta2` (stable `0.1.1`) | Bounded/async channel with cancellation-safety mechanics in 0.2; pre-release. Control/edge bridge only; not core. |
| `heapless` | `0.9.4` | Fixed-capacity no-alloc collections/queues; overflow is explicit. Already in the workspace via smoltcp. |
| `fearless_simd` | `1.3.0` | Safe interface over runtime-dispatched SIMD backends; stable Rust. |
| `memchr` | `2.8.4` | Mature optimized byte search; first choice for delimiters/patterns. |
| `macerator` | `0.6.0` | Burn-oriented numeric abstraction; rejects for byte/parsing kernels. |
| `wide` | `1.8.0` latest; workspace legacy pin `1.7.1` | Fixed-width SIMD, no automatic multiversioning; no new use in the stack; legacy stays unchanged. |
| `smoltcp` | `0.14.0` | Existing workspace L3/L4 userspace stack; poll-driven; adapter backend only. |
| `quinn-proto` | `0.11.19` | Sans-I/O QUIC state machine; optional stack dependency if QUIC is not owned directly. |
| `h2` / `h3` | `0.4.21` / `0.0.9` | Mature async/I/O-coupled crates. Dev-only differential oracles; not core dependencies. |
| `httparse` | `1.10.1` | Borrowed, allocation-free HTTP/1 header parsing primitive. |
| `flaque` | `0.3.3` (BSD-3-Clause, Rust 1.95, 2026-12-15) | std-only generic pool: lazy sync/async builders, `Arc<PoolInner>`, atomic slot state and `std::sync::mpsc` waker queue per review; `try_get`/drop wait-free, `get` lock-free; loom/miri tests claimed. Young crate; adapter resource candidate only. |

Blog/design inputs reviewed: type-level opt-in in tellus
(`heikoseeberger.de/2026-12-08-opt-in-at-the-type-level/`) and the Pingora
per-request context pattern (`asaft.dev/blog/pingora-ctx-pattern/`).

## 2. Decisions (binding for a future plan)

| # | Decision | Why |
| --- | --- | --- |
| D1 | Keep the stack in top-level `netstack/`, with nested workspace members `net/` (`leas-net`) and `lab/` (`leas-net-lab`). Each package declares its own explicit version; lab depends on net, never the reverse; use path+version dependencies. Both packages start with `publish = false`; root `crates/*` stays unchanged; integration uses a path dependency. | Keeps runtime/lab dependencies out of the app workspace and preserves a future independent release path without committing to publishing or CI now. |
| D2 | Every core layer is a caller-driven sans-I/O state machine. Inputs: injected `now`, typed events, borrowed/leased input buffers or credits, `&mut ConnCtx`, `&mut FlowCtx`, caller output storage. Outputs: consumed/produced counts, actions, typed events/counter deltas, next deadline. No sockets, timers, tasks, channels, clocks, RNG, runtime types, or global allocations inside cores. | Makes the core deterministic, replayable, runtime-agnostic, and testable without sleeping or networking; keeps one contract for production and Lab. |
| D3 | Compose through explicit capabilities (`NetStack`, `Datagram`, `Stream`, `Multiplexer`, `RequestAnswerFabric`, codec, crypto seam, discovery), not one universal stream trait. XDrive is a `Stream` transport over its internal storage/request carrier; Soar is a deferred future example of a custom frame/stream core over a request/answer DNS carrier, not implemented now. | One trait cannot express per-path budgets, request/answer matching, multi-stream flow control, or storage-backed transports without leaking semantics or forcing copies. |
| D4 | Use the Pingora context pattern with two owned contexts: `ConnCtx` per connection, `FlowCtx` per request/stream. The adapter creates/resets them from pooled storage and passes `&mut` through all layer steps. H2/H3 streams get distinct `FlowCtx` values; H1 reuses one per request. No request-ID map, no per-flow lock; generation guards and completion drain precede reuse. | Removes per-request locking/lookups and cleanup obligations; the borrow checker proves exclusive ownership; explicit generations prevent late completions corrupting a recycled flow. |
| D5 | Mandatory health is part of the core contract: typed per-layer counters/state and events (progress, stall, retransmit/loss, framing, flow control, auth, deadlines, failure attribution), derived from layer state and `now`. Core owns no event channel; the adapter drains a bounded borrowed sink outside the hot loop. Optional packet capture/history is opt-in, bounded, sampled, redacted, and never required for normal health. | End-to-end diagnosis must not depend on tracing calls, log formatting, or cross-thread queues; per-packet allocation is forbidden; sensitive payloads must not leak into telemetry. |
| D6 | Use type-level opt-in only for static stack shape, capability presence, and genuinely expensive compile-time diagnostics, with sealed traits and compile-fail tests. Mandatory health stays compiled in. Per-connection/profile policy (capture, retry, strategy, limits) is runtime state in contexts/config. Timers remain scheduler-owned; no universal `Timers`/`Stash`-style associated-type matrix per layer. | Tellus shows zero-cost opt-in works when a feature taxes every actor, but also shows code-size/inlining cost and fixed-per-type limits; our features are mostly per-profile runtime choices. |
| D7 | compio is the runtime for `leas-net` from day one inside the new `netstack/` workspace. Pin stable `compio 0.19.2`; treat `0.20.0-beta.2` separately. Keep compio and `compio-buf` types, owned-buffer completion/cancellation handling, and the runtime adapter feature outside the `no_std` core. Existing `crates/*` stays on tokio 1.54.1 until a separate process-wide migration. | Reviewer decision for performance; keeps the core portable and no_std, with no tokio adapter in `netstack/` and no impact on the existing app. |
| D8 | No channels in cores and no per-packet cross-thread channels. Existing app boundary keeps tokio channels; `netstack` uses adapter-local/shared primitives or an optional exact-pinned `kanal = "=0.2.0-beta2"` edge bridge only after measurement. Default pools are per-shard fixed slabs/free-lists with non-blocking or credit-based acquisition. `flaque 0.3.3` is an adapter candidate only behind an own pool trait, prewarmed, exact-pinned, and benchmarked against the shard-local pool. | Per-shard single-writer access needs no global atomics; cross-thread global pools add cache-line traffic. Core cannot await a resource. Pre-release/young crates must prove value before adoption; lazy builders otherwise allocate on first fill. |
| D9 | Core dependency budget: `heapless 0.9.4` for proven small fixed state where `no_std`-compatible; `fearless_simd 1.3.0` plus `memchr 2.8.4` for measured byte kernels; no `macerator` or new `wide` use (legacy `wide 1.7.1` unchanged); `smoltcp 0.14.0` only as an optional `NetStack` adapter backend with no type leakage; optional `quinn-proto 0.11.19` if QUIC is not owned; own H1/H2/H3 cores with `httparse 1.10.1` for H1 and `h2 0.4.21`/`h3 0.0.9` as dev-only oracles. For `leas-net` core, select pure-Rust open-source cryptography compatible with `no_std` where possible, with SIMD where practical, behind a crypto seam; evaluate per primitive with license/audit/vector/fuzz/zeroize checks. `leas-tls` remains the existing app engine and is not assumed to be `no_std`; any std-only crypto/TLS backend is a feature-gated adapter gap. Exact-pin candidates and verify license/MSRV/allocation gates before adding. | Keeps the core small, runtime-free and feasible for `no_std`, avoids duplicate abstraction/ownership, and treats async HTTP crates as oracles rather than hidden runtime owners. |
| D10 | Keep protocol dependencies explicit through fixed versions, explicit per-package versions, and format versioning. Scenario/trace formats have their own `format_version`; records carry net version, lab version, config hash, and seed. Both packages start with `publish = false`; no CI/release workflow is added initially. When publication is later enabled, publish net before lab and have lab declare the compatible `leas-net` range. | Explicit versions and format records preserve future independent releases; keeping `publish = false` and no release pipeline prevents premature publication obligations. |
| D11 | `leas-net-lab` is std-only and depends only on `leas-net`'s public contract. It provides deterministic virtual clock/RNG, in-process path impairment and censor models, a versioned scenario format, typed strategy IR plus raw-byte escape hatch, trace/replay, typed verdicts, parameter sweeps, and optional external oracles behind non-default features/tools. Lab may allocate descriptively; production paths remain zero-allocation. | Hypothesis tests must run in seconds and repeat exactly; external middleboxes should not be required to test a protocol core. Lab allocations must never define the core buffer model or bloat production dependencies. |
| D12 | Soar-class expressiveness is a future architecture guardrail, not a protocol fork and not part of the initial implementation: request/answer carrier with per-path limits, scheduler/credit, duplicate/forged-answer handling, custom crypto context, generic frames/streams with range ACK/LOST/flow control, DNS wire codec, discovery/probing, hold timers and path health. Do not adopt or implement Soar code, SPEC, vectors, fixtures, crypto parameters, or oracle bindings yet; revisit only after the foundation gates pass and a separate decision approves it. | If a future Soar implementation needs a core change, the abstraction is wrong. Deferring Soar keeps foundation work from being shaped around one exotic protocol. |
| D13 | License and evidence boundary: Soar is Apache-2.0 and may be referenced externally only; it is not adopted now. CircumVolve has no repository license (`license: null`) and none of its programs/configs may be copied into the repository without permission or a cleared license. The CircumVolve paper acknowledgement (NSF CNS-2333965; DARPA Young Faculty Award grant DARPA-RA-21-03-09-YFA9-FP-003) is funding disclosure, not a license or copyright waiver. Describe methods independently and write own fixtures; external evaluation is optional. | Preserves provenance and avoids committing unlicensed artifacts; funding acknowledgements do not grant redistribution rights. |
| D14 | `leas-net` core targets `#![no_std]` (no std/runtime dependency; allocation-free steady state) and `#![forbid(unsafe_code)]`, explicit capability errors on unsupported shapes, and zeroization of owned key material. Pure-Rust open-source crypto crates (SIMD where possible) are an explicit experimental exception to the existing workspace ring/TLS policy; security and maintenance risk are accepted because `netstack` is experimental and unused by the main workspace. Keep OS/FFI/SIMD/crypto unsafe confined to approved dependencies/adapters. Existing leas behavior, schema, settings, and wire formats do not change by this spec. | Preserves compatibility while enabling no_std with approved pure-Rust crypto risk; a new stack must not silently become a second owner of existing protocols or state. |
| D15 | Implement the stack ground-up in dependency waves. A layer's real implementation must pass its capability-hardening gate (capability profile, boundary/malformed input, failure/backpressure/cancellation/timeout, loss/reorder/fragmentation where applicable, property/fuzz/oracle checks, zero-alloc/performance budget, typed health attribution, crypto/key hygiene for security layers) before implementation of any layer above it that relies on those capabilities starts. Gate tests run the real underlying layer in Lab; test doubles may emulate the external network/censor, never replace the layer under test. A lower capability-contract change re-runs its gate and affected upper tests; upper layers must not mask lower failures with retries or fallbacks. | Prevents unstable or untested foundations being baked into upper layers; hardening evidence belongs with each layer owner and is required before the next layer begins. |

## 3. Composition contract and ownership

### 3.1 Crate and workspace layout

```text
netstack/
  Cargo.toml                 # nested workspace: members = ["net", "lab"]; no CI/release yet
  net/
    Cargo.toml               # package leas-net; publish=false; explicit version; no_std core + compio feature
    src/
      contract/              # step, ctx, actions, events, deadlines, buffer/lease traits
      codec/                 # H1/H2/H3/frame/wire codecs; DNS carrier primitives
      stack/                 # NetStack/Datagram/Stream/Multiplexer/RequestAnswerFabric
      transport/             # Stream transports, including XDrive adapter
      crypto/                # no_std pure-Rust crypto seam over approved primitives
      health/                # typed layer health, event kinds, attribution
      adapters/              # compio runtime adapter (std feature) + optional OS backends
  lab/
    Cargo.toml               # package leas-net-lab; publish=false; explicit version; std-only
    src/                     # clock/RNG, emulator, scenarios, strategy IR, trace, verdicts
    tests/                   # integration, sweeps, optional real-core oracle tests
```

Ownership rules:

- `leas-net` owns core contract modules, protocol codecs/state machines, and
  the `compio` runtime adapter behind a std feature. It never depends on
  `leas-net-lab`, even as a dev-dependency.
- `leas-net-lab` owns all scenario format, emulator, strategy and oracle
  adapters. It may depend on `leas-net` with `default-features = false`.
- The root `crates/*` workspace is not auto-enrolled into `netstack/`.
  Integration adds a path dependency only when a separate change needs it.
- `leas-net`'s default/`no_std` feature graph contains no runtime, executor or
  pool crate. `compio` is the one selected std runtime adapter feature; there
  is no tokio adapter in `netstack/`. A later third adapter crate is only if
  feature coupling grows.
- Both packages set `publish = false` initially; no CI or release workflow is
  created. Explicit package versions and format versioning remain for records
  and a future publication decision.

### 3.2 Core execution and ownership contract

Every layer exposes one conceptual step operation, generalized for streams,
events and multi-stream control:

```text
input:  now, typed input events / borrowed input bytes / credit updates,
        &mut ConnCtx, &mut FlowCtx, caller output storage
output: consumed, produced, actions, typed events/counter deltas, next deadline
```

This is a contract shape, not a literal single function signature: H2/H3
stream control uses event/action lists rather than one byte pair. Constraints:

- `now` is explicit and monotonic within a scenario. Timers are requested as
  deadlines and fired by the shard scheduler; layers never call a clock.
- Input and output bytes are borrowed/leased slices or owned buffer leases from
  an adapter-owned fixed-size pool. A layer may return slice ranges, parsed
  header views, and marker positions; it may not allocate per packet. Overflow
  and capacity exhaustion are typed errors or explicit backpressure/drop
  policy.
- The adapter owns I/O, timers, thread/worker placement, buffer pool
  operations, and completion handling. In a completion runtime, buffers moved
  into an in-flight operation stay accounted for until completion; dropping a
  future must not silently return/reuse a buffer still owned by the driver.
- Errors carry layer attribution and class (local limit, peer/protocol,
  timeout, path/external, auth/security). Errors are events/outcomes, not
  generic `io::Error` strings.
- No hidden locks, `HashMap` lookups keyed by request ID, `Vec`/`String`
  formatting, `Box<dyn Trait>` per packet, or tracing macros in steady-state
  paths. One-shot connection setup may allocate only through explicit setup
  functions until fixed-capacity state is installed.

### 3.3 Capabilities and layer order

```text
NetStack/device → IP/L4 (OS or smoltcp adapter) → TLS/QUIC
  → Request/Answer path fabric (per-path limits, scheduler, loss state)
  → Multiplexer/frame stream → Stream transports (XDrive, WS, gRPC, mux)
  → proxy/application protocol
```

- `NetStack`/device: packet ingress/egress, interface and address state.
- `Datagram`: message boundaries, max payload, path identity, loss/dup hints.
- `Stream`: ordered bytes with credit/window/backpressure, half-close/reset.
- `Multiplexer`: streams over one carrier with IDs, credits, reset and
  connection-level failure events.
- `RequestAnswerFabric`: request tickets matched to answers; per-path
  name/answer-size limits, concurrency/rate budgets, timeout/hold, loss and
  duplicate/forged-answer handling. Designed to cover future Soar-class DNS
  carriers and XDrive's storage requests.
- `CryptoContext`: algorithm construction/sealing/opening with caller-supplied
  packet numbers/AAD and authenticated handshake transcript inputs; not forced
  through a fixed 16-byte-tag AEAD API.
- `Discovery`: candidate path discovery/probing with typed evidence and
  bounded state; policy (which candidate to use) stays outside the core.

### 3.4 XDrive placement

XDrive is a transport-layer byte-stream transport, as evidenced by Xray-core's
`RegisterTransportDialer` (`xdrive.go:39`) and `Conn::Read`/`Write`
(`conn.go:60,100`). Its storage backend is an internal request/slot/WAL
session mechanism, not an application protocol above the proxy layer:

- XDrive exposes `Stream` (and stream lifecycle) upward.
- It uses an injected request/storage capability downward (Drive/S3/template/
  local; slot frames/WAL/session/timers).
- Its session, slot, WAL, poll, throttle, retry and stall state produces
  typed transport health events; no separate tracing channel is required.
- The API must not force XDrive to be represented as a single TCP-like socket
  body; its carrier is request-answer with storage semantics beneath its
  stream façade.

### 3.5 Contexts, flow lifecycle, and health

- `ConnCtx` contains connection-level state: transport path(s), timers/deadline
  keys, connection health counters and layer states, flow-slot table.
- `FlowCtx` contains one request/stream: parsed metadata, route/strategy
  choice, retry/progress budget, per-layer progress marks, typed event output,
  cancellation/error attribution. A pooled `FlowCtx` is reset between uses;
  its generation is included in any deferred completion token.
- `FlowCtx` is never shared across shards or wrapped in `Arc<Mutex<_>>`. A
  flow slot is recycled only after its in-flight operations are drained and
  its consumer has observed completion.
- Mandatory health is computed from typed state/counters/events:
  connection liveness, handshake phase, RTT/loss samples, retransmits,
  windows/credits, stream stalls, framing/failure classes, path state and
  end-to-end progress. An aggregator derives health from these values, not by
  parsing logs. Optional capture can record bounded byte/event rings per flow
  or shard only when enabled; secrets/payload redaction is mandatory.

### 3.6 Static opt-in boundary

Type-level markers/sealed traits select static stack capabilities and can
compile out expensive diagnostics. They must not be used for per-link
profile settings, sampling rates, strategy choice, or mandatory health.
Acceptance requires compile-fail tests proving absent capabilities cannot be
called and a measured hot-path benefit before any new mode is added (see D6).
No associated-type default assumption; no macro-generated cross-product of
timer/stash/capture variants without a measured need.

### 3.7 Bottom-up implementation and layer gates

The stack is implemented ground-up in dependency order. A new layer starts
only after every underlying capability it uses has passed its hardening gate
on the real implementation in Lab. The capability dependency graph controls
order, not the source directory layout: a side branch may begin only when its
own prerequisites pass.

Proposed waves (prerequisites, not a mandate to build every item in order):

- **W0 — contract and Lab:** step/ctx/event/deadline/buffer contracts, pooled
  storage, deterministic runner and impairment models; compile-fail,
  zero-alloc and determinism tests.
- **W1 — base transport capability:** real compio stream/datagram adapter,
  shard scheduler/timer, per-shard pools and backpressure; tested on the real
  adapter under emulated delay, loss, reorder, duplication, resets, half-close,
  timeout, budget and queue exhaustion.
- **W2 — wire/security layers over W1:** DNS request/answer carrier, crypto
  seam, TLS-over-stream and QUIC-over-datagram as applicable, then generic
  framing/stream/mux primitives over their passed prerequisites.
- **W3 — HTTP layer:** HTTP/1 over hardened stream/TLS; HTTP/2 over hardened
  stream/TLS + framing; HTTP/3 over hardened QUIC + framing. Each starts only
  after its listed prerequisites pass.
- **W4 — transports and application protocols:** XDrive/WS/gRPC/mux over
  hardened HTTP/request-answer/stream layers, then proxy/application
  protocols. Soar is deferred and is not part of W0–W4 now; future exotic
  protocols must follow the same prerequisite gates, never bypass them.

The current first implementation scope is W0 then W1. Later waves require a
separate plan after their prerequisite gates pass; no upper wave is
authorized by this spec.

A layer's hardening gate is not merely "unit tests pass":

1. **Capability profile:** enumerate the capabilities, bounds, failure classes,
   deadline/credit behavior and event attribution that layers above rely on.
2. **Real lower layer:** tests exercise the underlying implementation itself
   (and, where it is an adapter, the real adapter) under Lab-emulated network
   conditions. Mocks/test doubles may simulate an external network or censor
   around the stack; they must not replace the layer being tested or the
   lower capability it depends on.
3. **Coverage:** happy path; every limit/boundary; malformed/truncated/unknown
   input; cancellation, timeout and deadline ordering; backpressure, credit
   and queue exhaustion; half-close/reset/teardown; loss, reorder, duplicate
   and fragmentation/MTU where applicable; typed error attribution and health
   events; panic-free fuzzing/property checks and wire vectors/oracles where
   applicable; key zeroization and crypto checks for security layers.
4. **Efficiency:** steady-state zero-allocation gate and a layer-local
   benchmark/allocation budget on the real implementation; a later layer may
   not be expected to absorb a lower-layer allocation or copy.
5. **Evidence record:** record commit/config/seed, passing tests and oracle
   results, measured budgets, and known unverified limits. A layer is marked
   supported only for the capabilities in that record; anything else returns
   a typed capability refusal.

Rules:

- An upper layer may not compensate for a lower-layer failure with retries,
  fallbacks, wider limits, or special-case parsing. Fix the owner below and
  re-run its gate.
- A change to a lower layer's capability contract, buffer ownership, deadline
  or failure-event semantics re-runs its gate and affected upper-layer tests
  before acceptance.
- No production path is built on an unimplemented or untested lower
  capability just to demo an upper feature. Lab fixtures and oracles do not
  waive this gate.
- Gate records are the capability evidence; compilation or a top-level
  happy-path test does not close a layer.

## 4. Runtime, adapters, and dependency boundaries

### 4.1 Runtime decision

- `leas-net` uses compio from day one. The first real adapter (W1) is the
  compio stream/datagram adapter; no tokio adapter is added to `netstack/`.
  Existing `crates/*` remains tokio 1.54.1 until a separate migration plan.
- Pin stable `compio 0.19.2` (treat `0.20.0-beta.2` separately). Keep compio
  and `compio-buf` types, owned-buffer transfer, completion draining, and
  cancel/shutdown rules inside the runtime adapter feature; core public APIs
  stay `no_std`/runtime-free and `no_std` builds disable the adapter feature.
- `no_std` core: state machines, codecs and crypto seam compile without `std`.
  std-only lab, adapter, or optional crypto fallback features stay outside the
  core and record any missing no_std-capable dependency.
- smoltcp: optional `NetStack` backend with its own adapter crate/module and
  existing pins. No smoltcp types above the capability boundary. Stock TCP
  behavior under loss/high-BDP remains a measurement question before relying
  on it for performance claims; owning TCP is not assumed by this spec.
- Channels/pools: cores own no channels; keep channels at an adapter/app edge.
  An optional `kanal` bridge only after an external boundary benchmark proves
  a need; `flaque` only for an adapter resource pool if a shared
  async-initialized resource is required and beats the per-shard slab.

### 4.2 Core dependency acceptance rules

1. Add a dependency only with a named owner, a bounded role, and a test or
   benchmark that would fail if it were wrong.
2. Default `leas-net` features build the `no_std`, runtime-free core; std and
   compio adapter features are opt-in and must not leak their types through
   public core signatures.
3. Pre-release/young crates are exact-pinned, isolated behind an internal
   trait, and accompanied by a fallback or removal path until proven.
4. For the new `leas-net` core, select pure-Rust open-source cryptography
   compatible with `no_std` where possible, with SIMD where practical, behind
   the crypto seam. Evaluate per primitive for license/advisories, audit,
   vectors/fuzz and zeroize; the reviewer accepts experimental security and
   maintenance risk because `netstack` is not used by the main workspace.
   Existing workspace ring/TLS policy stays unchanged. Consult
   `docs/reference/crypto-dependencies.md` for shared-workspace rules; a
   std-only crypto/TLS need stays a feature-gated adapter gap, never a silent
   std dependency in core.
5. Verify license policy (`cargo deny`), pinned toolchain compatibility, and
   allocation gates in the nested workspace. `compio 0.19.2` is exact-pinned;
   `flaque` (BSD-3-Clause) is only a candidate; `kanal` remains a pre-release
   exact-pin candidate only.
6. No `macerator`, no new `wide`, no `hyper`, no `tokio-rustls`/async `quinn`
   wrappers in core. `h2`/`h3` remain dev-only oracles. SIMD kernels are added
   only after a microbenchmark shows a gap that `memchr`/safe code cannot fill.
7. Core/`no_std` builds are a gate: `cargo check`/tests must show no std,
   runtime dependency or global allocator in the default core. A missing
   `no_std` capability is a recorded gap or typed refusal, not a hidden std
   fallback.

## 5. Lab contract and exotic protocol expression

### 5.1 Lab surface

`leas-net-lab` is a normal library crate with a deterministic driver:

- **Clock/RNG:** virtual `now`, explicit timer queue, seeded deterministic RNG;
  advancing to a deadline must not sleep on wall time.
- **Path model:** per-path delay, jitter, loss up/down, duplicate, reordering,
  QPS/rate limits, max answer/truncation/drop-oversize, TXT filtering, dead
  path, max QNAME length, UDP block while TCP/53 stays available, answer
  injection, large-answer policing after a volume threshold. This shape is
  informed by published resolver-impairment designs (including Soar's
  documented emulator fields) without depending on Go code or adopting Soar.
- **Censor/middlebox model:** rule/field predicates plus per-direction
  transformation actions; composable from documented field names/offsets and
  raw byte ranges. OpenGFW/Docker/VPS oracles are optional external adapters,
  not default tests.
- **Scenario format:** versioned, serializable, with explicit format
  version, paths/impairments, client/server config, seed, expectations and
  capability IDs. Format changes are versioned independently of crate semver.
- **Strategy IR:** typed trigger/action graph for match fields, direction,
  packet/byte index, offsets, connection state and virtual time; actions
  drop/pass/edit/duplicate/split/delay/inject/schedule with bounded state and
  budgets. Production compiles the same representation; Lab may interpret for
  quick hypothesis sweeps. Raw wire edits are an explicit, isolated escape
  hatch, not hidden in high-level APIs.
- **Hypothesis API:** `run`, `replay`, and parameter sweep operations return
  typed outcomes (success/failure/inconclusive/error class), validity checks,
  counters, timing and typed trace. No log scraping. A failed hypothesis can
  be promoted to a regression fixture with seed/config/trace.
- **Capabilities for custom protocols:** codecs/parsers with borrowed views,
  raw field/range edits, arbitrary framing adapters, custom crypto context,
  request/answer carriers, per-path schedulers, discovery hooks and explicit
  deadline/backpressure events. A protocol may be defined in Lab without
  adding OS/runtime dependencies to the core.

### 5.2 Soar-class expressiveness guardrail (deferred, not adopted)

Soar is not adopted or implemented now. Do not import Soar code, SPEC, wire
vectors, fixtures, crypto parameters, or oracle bindings in W0/W1 or before a
later explicit decision; the hardened foundation comes first.

In a later phase, an exotic protocol must be expressible without modifying a
core protocol engine:

1. one session over several request/answer paths with per-path size, QPS,
   RTT, loss and window state;
2. packet-number space, answer-as-ack, LOST reports, stream frames, range
   ACKs, flow-control credit and reset/close;
3. custom packet protection with truncated ChaCha20-Poly1305 tags, packet
   number masking, X25519/Ed25519 transcript authentication and HKDF key
   schedule through the crypto seam;
4. DNS query/answer wire codec with base32 QNAME capacity math, EDNS, TXT and
   numbered AAAA chunks, shuffled/duplicate RR handling and no-data/SOA;
5. resolver discovery/probing, forged-answer rejection and path health;
6. server hold budget/client hold, loss detection, timer deadlines and
   deterministic emulation of delay/jitter/loss/rate-limit/truncation/injection.

Soar is deferred and not adopted now. When a separate future decision
authorizes it, its Apache-2.0 `SPEC.md`/vectors may be evaluated as external
interoperability evidence with attribution; none is vendored into the core.

### 5.3 CircumVolve corpus handling

- Use the five scenario classes and their method families as design/test
  motivation. Do not copy repository programs/OpenGFW configs into this repo:
  the repository has no license (`license: null`). Seek permission or a
  cleared license before any verbatim fixture use.
- Independently encode representative scenario descriptions/fixtures in the
  Lab scenario format where useful; keep provenance notes for external URLs
  and commits. Real VPS/Docker evaluation remains an optional external
  oracle; emulator success is labeled as a model result, not ground truth.
- The CircumVolve paper at
  `https://people.cs.umass.edu/~amir/papers/2026-CCS-CircumVolve.pdf` carries
  the funding acknowledgement: "This work was supported in part by the NSF
  grant CNS-2333965 and by the Young Faculty Award program of the Defense
  Advanced Research Projects Agency (DARPA) under the grant
  DARPA-RA-21-03-09-YFA9-FP-003. The views, opinions, and/or findings
  expressed are those of the authors and should not be interpreted as
  representing the official views or policies of the Department of Defense or
  the U.S. Government." This is funding disclosure, not a license or copyright
  waiver; the no-copy rule above remains.

## 6. Compatibility, security, and provenance boundaries

- No schema, settings/config, UI, allocator, or existing wire behavior change
  in this design. Existing `crates/*` code remains unchanged until an explicit
  migration plan.
- New stack core is `#![forbid(unsafe_code)]` and `#![no_std]`; OS/FFI/syscall
  code belongs to adapters with their own review. Pure-Rust crypto crates may
  contain unsafe internally under the approved dependency policy; selecting
  them for `leas-net` is the accepted experimental exception, isolated behind
  the crypto seam. The main workspace ring/TLS policy is unchanged.
- `leas-net` and `leas-net-lab` start with `publish = false`; no release or CI
  workflow is created by this spec.
- Owned key material is zeroized; traces redact secrets/payloads; packet
  capture is opt-in and bounded. No secret enters scenario files or logs by
  default.
- Every unsupported protocol/config shape fails closed by typed capability
  error; no silent downgrade or fallback owner. One owner per protocol once
  integration happens; no duplicate production path without a migration plan.
- `thirdparty/` entries remain read-only references; do not build/link them.
  A pinned upstream change must follow the root thirdparty policy and refresh
  process.

## 7. Verification and acceptance criteria

This spec creates no code or tests; a future plan must satisfy these gates.
The first implementation scope is W0 then W1; upper-layer criteria below apply
only when those layers are separately authorized. Soar is out of scope.

1. **Workspace isolation:** nested `netstack/` builds/tests independently;
   `leas-net` default/`no_std` feature graph has no std/runtime/compio/kanal/
   flaque/smoltcp dependency (compio is an opt-in std runtime adapter); no
   tokio in `netstack/`; package versions are explicit/independent, both
   declare `publish = false`, and no CI/release workflow is required. Lab
   declares a compatible `leas-net` range.
2. **Contract/`no_std` proof:** compile-fail test for absent static
   capabilities; no runtime/socket/timer/task/channel types in core public
   signatures; a layer step can be driven from a deterministic event loop
   with injected time and buffers; default core compiles `#![no_std]` with no
   std/global allocator; no core code uses a clock or spawned task.
3. **Zero-allocation gate:** counting-allocator test proves zero allocations
   per steady-state packet/step on W0/W1 paths now and, when authorized,
   representative H1/H2/H3/TLS/QUIC/frame/custom-protocol paths;
   allocation-free parsing/encoding and flow-context reset;
   exhaustion/overflow/backpressure cases return typed outcomes.
4. **Lab determinism:** same scenario + seed/config produces identical trace
   and verdict; virtual time drives timers without wall sleeps; replay of a
   saved trace yields the same result; trace contains format/net/lab versions
   and hashes.
5. **Deferred exotic expressiveness (not initial foundation):** after the
   foundation gates and a separate approval, a Lab protocol fixture using the
   Soar checklist (multi-path request/answer, custom truncated-tag crypto,
   frames/streams, loss/ACK/credit and DNS carrier) would run without
   modifying core; Soar vectors/SPEC are not adopted now. Representative
   independently-written scenarios from each CircumVolve class exercise
   strategy IR and raw field/range edits and reject invalid wire outputs when
   that Lab work is authorized.
6. **Health proof:** injected RST/silent timeout/retransmit/loss/flow stall/
   GOAWAY/slot timeout/rate-limit cases yield typed per-layer events and
   aggregated causes; disabling optional capture does not remove mandatory
   health; trace redaction test finds no secret payload.
7. **Dependency and security proof:** only approved dependencies/versions are
   added; license/deny gate passes; `#![forbid(unsafe_code)]` on core;
   pure-Rust `no_std` crypto provenance and SIMD/vector/fuzz/zeroize checks
   pass; std-only adapter gaps are recorded; no test-only backdoor exists in
   production features.
8. **Isolation from existing app:** until an explicit migration plan, no
   `crates/*` behavior, schema, settings, or wire fixture changes; netstack
   tests do not require the app runtime or `leas-oracles` to be built.
9. **Optional oracle only:** OpenGFW/Docker/real VPS/VPS credentials are never
   required by default tests or CI; external oracle results are labeled
   separately from in-process Lab results.
10. **Bottom-up layer gate:** each layer has a capability profile and an
    evidence record; no layer above starts until the real underlying layer
    passes capability, fault/backpressure/timeout, efficiency and health tests
    under Lab (test doubles may emulate the network around the stack, never
    replace the layer under test); lower contract changes re-run the gate and
    affected upper-layer tests; no upper-layer retry/fallback masks a lower
    failure.

## 8. Risks and retirement

- **Two crates can grow a third domain.** Runtime/backend adapters inside
  `leas-net` couple their semver to core; extracting a third adapter crate is
  the escape hatch if dependency churn or feature unification grows.
- **Independent semver is not free.** Packages start `publish = false` with no
  CI/release workflow; explicit versions and format records remain. Future
  publication requires a tested compatibility range and ordered publish plan;
  lockstep changes would effectively couple versions even if numbers differ.
- **Core API pressure from Lab.** Public test helpers must not become
  hidden-internal dependencies. If Lab needs a capability, justify it as a
  real protocol capability or test against public wire/event contracts.
- **compio/no_std risk.** `compio 0.19.2` is pinned from day one and pre-1.0;
  owned-buffer transfer, cancellation/drain, worker placement and
  allocation-free steady state need adapter benchmarks and tests.
  `0.20.0-beta.2` is separate; kanal/flaque remain candidates only. No
  performance claims are made here.
- **Experimental `no_std` crypto risk accepted.** Pure-Rust crypto is an
  explicit exception to the workspace ring/TLS policy for experimental,
  non-main-workspace `leas-net`; isolate it behind the crypto seam and run
  license/advisory, vector, fuzz and zeroize checks. Missing `no_std`
  capability is a recorded gap or typed refusal, never a silent std leak.
- **Type-level complexity.** More static modes increase compile time, code
  size, and API friction; only measured, static-cost features qualify.
- **Protocol risk.** Owning H2/H3/QUIC/TCP cores is substantial; use `h2`,
  `h3`, `quinn-proto`, Xray-core, sing-box, fuzz/property tests and wire
  vectors. Soar remains deferred and no Soar oracle/implementation is part of
  the foundation. Stock smoltcp recovery under loss/high-BDP is not assumed.
- **Emulation is a model.** The Lab path model is informed by published
  resolver-impairment designs and the CircumVolve corpus, but neither replaces
  field evaluation; a success against a simulated middlebox is not proof of
  censorship evasion in a target country.
- **Provenance risk.** CircumVolve has no repository license and the paper
  acknowledgement is funding disclosure only; Soar is pre-release and
  deferred. Keep fixtures independently authored or externally referenced;
  pin external commits; re-check licenses before importing anything.
- **No fallback ambiguity.** Keep existing `crates/*` ownership intact until
  an integration plan retires/replaces each protocol in one direction; do not
  silently serve the same protocol from two owners without explicit routing.
- **Top-down shortcut risk.** Implementing an upper feature before its lower
  layer passes the 3.7 gate bakes workarounds into public APIs and hides the
  real defect. Keep Lab evidence quick and scoped per layer; do not weaken the
  gate to preserve a demo timeline.

## 9. Resolved reviewer decisions (2026-12-18)

1. **Runtime:** compio is used from day one for `leas-net`, with
   `compio 0.19.2` exact-pinned in the std runtime adapter; core remains
   `no_std`/runtime-free and existing `crates/*` stays on tokio.
2. **`no_std` and crypto:** `leas-net` core targets `#![no_std]` where
   possible with allocation-free steady state; adopt pure-Rust open-source
   cryptography (SIMD where possible) behind the crypto seam. The reviewer
   accepts experimental security and maintenance risk because `netstack` is
   not used by the main workspace; std-only needs stay optional/outside core
   and are recorded gaps. Existing ring/TLS policy stays unchanged.
3. **First bottom-up wave:** accepted: W0 (contract + Lab) then W1 (real compio
   stream/datagram adapter + scheduler/timer/pools) as the first gated wave;
   no H1/H2/H3/transport/Soar work until prerequisites pass.
4. **Publication:** both packages start `publish = false`; no CI or release
   workflow is added initially.
5. **CircumVolve:** external/unlicensed reference only; paper acknowledgement
   (NSF/DARPA) is funding disclosure, not permission or a copyright waiver;
   independently authored fixtures only unless permission/license is obtained.
6. **Soar:** do not adopt or implement Soar code, SPEC, vectors, fixtures,
   crypto parameters, or oracle bindings now; land the hardened foundation
   first and revisit only after foundation gates plus explicit follow-up
   approval.

No open reviewer decisions remain in this spec. Changing a decision requires
an amendment.

## 10. ADR signals

Do not create an accepted ADR for this unexecuted design yet. Once
implementation starts under a separate approval and the first slice lands,
record an ADR for:

- `netstack/` workspace ownership, `publish = false` initial release state,
  and independent `leas-net`/`leas-net-lab` versioning including one-way
  dependency direction and root path-dep integration boundary;
- the core sans-I/O contract, context ownership, `no_std` target, experimental
  pure-Rust crypto exception, runtime independence and mandatory typed-health
  boundary;
- compio as the selected runtime adapter from day one, its buffer ownership/
  cancellation boundary, and any separate ADR for main-workspace migration or
  adapter extraction;
- D15 bottom-up hardening gates and the W0/W1 initial scope. Numbering is
  assigned at acceptance; no number is claimed here.

## 11. External references (snapshot 2026-12-18)

- Third-party pins/descriptions: `thirdparty.toml`, `thirdparty/INDEX.md`;
  reference clones read-only under `thirdparty/` (`zapret2`, `b4`,
  `GoodbyeDPI`, `Xray-core`).
- Xray-core XDrive:
  `thirdparty/Xray-core/transport/internet/xdrive/{xdrive.go,conn.go,config.proto,storage.go,template.go,s3.go}`.
- Soar: `https://github.com/getlantern/soar` (`README.md`, `SPEC.md`,
  `bench/README.md`, `bench/emu/resolver.go`, `testdata/vectors.json`);
  Rust cross-implementation: `https://github.com/getlantern/soar-rs`.
  Deferred design reference only; no code, SPEC, vectors, fixtures or oracle
  bindings adopted in this phase.
- CircumVolve: `https://github.com/SPIN-UMass/ccs26-circumvolve` (README and
  `censorship-scenarios/**`; no license in repository at snapshot). Paper:
  `https://people.cs.umass.edu/~amir/papers/2026-CCS-CircumVolve.pdf`;
  funding acknowledgement only, not a license.
- compio: `https://compio.rs/`, crates.io metadata `compio 0.19.2` /
  `0.20.0-beta.2`; kanal `https://github.com/fereidani/kanal`;
  `flaque` `https://codeberg.org/hywan/flaque` (0.3.3).
- SIMD comparison: `https://shnatsel.github.io/state-of-simd-rust-2026/`;
  type-level opt-in:
  `https://heikoseeberger.de/2026-12-08-opt-in-at-the-type-level/`; Pingora
  context pattern: `https://asaft.dev/blog/pingora-ctx-pattern/`.
