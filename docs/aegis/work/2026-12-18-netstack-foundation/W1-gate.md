# Netstack foundation — Gate W1 evidence (2026-12-18)

- Plan: `docs/aegis/plans/2026-12-18-netstack-foundation.md`
- Spec: `docs/aegis/specs/2026-12-18-netstack-design.md`
- Toolchain: `rustc 1.100.1`, `mbx 2.2.0`
- Platform: Linux 6.8.0-149-generic x86_64, 20 logical CPUs,
  12th Gen Intel Core i7-12700
- Workspace: nested `netstack/`; `leas-net 0.1.0` + `leas-net-lab 0.1.0`,
  both `publish = false`
- Runtime: `compio = 0.19.2` exact pin, `default-features = false`,
  features `net`, `time`, `io-uring`; `compio` feature on `leas-net`;
  `compio-tests` on `leas-net-lab`
- Status: **PASS** — foundation W0/W1 gates passed; W2+ not started.

## Commands and results

Run from `netstack/`:

| Command | Result |
|---|---|
| `mbx fmt --check` | pass |
| `mbx check -p leas-net --no-default-features` | pass (`no_std` core unchanged) |
| `mbx nextest run -p leas-net --no-default-features` | 14 passed, 0 failed |
| `mbx test -p leas-net --no-default-features --doc` | 1 passed (compile-fail capability) |
| `mbx nextest run -p leas-net-lab` | 19 passed, 0 failed (W0 regression) |
| `mbx nextest run -p leas-net --features compio` | 26 passed, 0 failed |
| `mbx nextest run -p leas-net-lab --features compio-tests` | 47 passed, 0 failed |
| `mbx nextest run -p leas-net --features compio allocation` | 2 passed, 0 failed |
| `mbx clippy --workspace --all-targets --all-features -- -D warnings` | pass |
| `mbx tree -p leas-net --no-default-features -e normal` | only `leas-net` (no std/runtime/pool dependency) |
| `mbx tree -p leas-net --features compio -e normal` | only compio 0.19.2 core/runtime/net/io/driver/buf; no tokio, compio-quic, compio-tls, compio-ws, compio-compat, hyper, h2, h3, or rustls |
| `mbx nextest run -p leas-net --features perf-lab --run-ignored all w1_loopback_stream_and_datagram_baseline --nocapture` | pass; baseline recorded below |

## W1 capability evidence

- **Production shard loop (`CompioShard`):** real compio shard execution path
  in `adapters/compio/shard.rs` owns `ShardRuntime`, `Shard` timer wheel,
  `ConnSlotTable`, `FlowSlotTable`, and `ShardBufferPool`; it waits on real
  socket readiness via `PollFd` (or real compio deadline timeout), calls
  `Layer::step(now, ...)` with an explicit injected timestamp, executes
  returned `contract::Action`s (writes/close/deadline updates), and schedules
  the next deadline. Real loopback echo test drives `step` + `Action::Write`
  through the actual server socket and reads the reply on a real client; real
  idle deadline test arms a 2 ms deadline, times out through compio time
  without killing a leased buffer, passes the advanced explicit `now` into the
  timeout step, and receives `Disposition::LocalLimit`. Configs: idle deadline
  2,000,000 ns and 50,000,000 ns echo deadline in `lab/tests/w1_shard.rs`.
  `run_streams` drives many connections concurrently in one shard event loop
  using one persistent `PollFd` readiness poller per connection, a shared
  readiness/timer poll, per-connection slot/timer entries, and one shared
  buffer pool. Three-connection real loopback test (`w1_shard`): two active
  echo connections complete before an idle peer's 20 ms deadline expires; all
  replies are received; per-connection reports show active EOF vs idle
  `LocalLimit` timeout. A slow/idle connection does not block ready peers.
  Ready scanning uses a round-robin cursor across readiness, timer, and
  immediate events. Continuous-peer starvation regression (`w1_shard`):
  connection 0 receives a background multi-chunk writer while connection 1
  sends one byte + EOF; connection 1 completes before connection 0 exhausts
  its turn bound. Review fixes verified (`w1_shard`, `slot`): per-connection
  pending input preserves partial consumption; writes use bounded
  per-connection output buffers and single-shot nonblocking write readiness
  (no inline write_all await); Close flushes pending writes and stops later
  actions; Reset performs real in-place shutdown/close with zero linger;
  relative SetDeadline actions arm timers; pool-size and per-connection
  max_turns validation; typed IO error classification; event observer callback
  and sink-drop accounting; slot handles have unique identities, reject
  duplicate release, refuse last release while active/draining, and do not wedge
  allocations. Per-connection pending/read buffers are sized from the pool max
  class so a lease capacity above 4096 never loses over-read bytes; due timers
  are selected before pending buffered input (regression tests cover 5000-byte
  read with 8192-byte class and timer-vs-pending priority).
- **Real compio TCP/UDP:** actual loopback listener/connect/accept, ordered
  read/write, half-close (`shutdown_write` -> peer EOF), reply after half-close,
  UDP send/recv source address check, pool leases returned exactly once.
- **Owned-buffer bridge/cancellation:** pending read future dropped mid-flight
  marks its slot lost (never reissued), decrements active count, and leaves the
  remaining pool slots and shard usable; a short compio sleep still completes.
- **Shard timer/scheduler:** deadline ordering/ties, cancel, reschedule, reset
  of connection timers, repeated 64-cycle no-leak loop, overflow typed error,
  idle deadline parks until deadline, explicit injected `now` reaches callback,
  and real compio short-bounded timer (2 ms sleep, 1 ms deadline) fires with
  runtime timestamp.
- **Pools/slots/backpressure:** fixed classes select smallest fitting slot, N
  vs N+1 typed exhaustion, in-flight slot never reused, generation mismatch
  rejected after recycle, lost-slot accounting, independent per-thread shard
  pools, conn/flow slot capacity and retained handles, context reset clears
  state, credits and health sink report explicit typed limits.
- **Stream fault matrix:** connect refused is typed IO error, peer reset with
  zero linger fails read with typed IO error and returns lease once, shutdown
  while a spawned read is pending resolves without hanging and returns lease
  once, output backpressure retries preserve all 8 input bytes with no loss or
  duplication, event sink full is explicit.
- **Real adapter + Lab impairment pump:** seeded `PathModel` decisions drive
  real UDP sends with delay (1 ms), reorder extra, duplication, truncation,
  max-payload rejection, and one-second rate window; verified payload bytes and
  ordering on the receiving real socket. Seeds/configs are fixed in
  `lab/tests/w1_datagram_impairment.rs` (seeds 55 and 7).
- **No crate-owned allocations:** `leas-net` has no `Vec`, `Box`, `Rc`, `Arc`,
  `String`, `alloc` import, or heap-backed collection in its source; pools,
  slot tables, timer wheels, shard storage, and compio buffers use inline
  fixed arrays/const generics, and typed health uses `heapless::Vec` for the
  returned report list. `PoolLease` borrows its pool and owns no `Rc`.
  - `leas-net` `allocation_steady_state_contract_operations_allocate_zero`:
    lease/context/span/event/action/step loop = 0 allocations.
  - `leas-net` `allocation_runtime_pool_timer_shard_construct_and_operate_without_allocating`:
    constructing `ShardBufferPool`, `TimerWheel`, and `Shard` plus lease
    take/return/release, timer arm/reschedule/pop, and shard arm/fire = 0
    crate-owned allocations.
  - `leas-net-lab` `warmed_lab_runner_pool_path_and_trace_allocate_zero`:
    warmed runner/step/trace/health/Lab pool/path loop = 0 allocations.
  - `leas-net-lab` `warmed_w1_pool_timer_health_and_context_operations_allocate_zero`:
    shard buffer acquire/take/return/release, timer wheel arm/reschedule/pop,
    shard arm/fire/cancel, health sink emit, and context reset = 0 allocations.
  - Scope is no **crate-owned** allocations. `compio::Runtime::new`, task
    spawning, and the driver allocate internally; those dependency-owned
    setup/runtime allocations are excluded from the counted region.
- **Perf baseline (warmed single-thread loopback, 4096 ops x 1024 B):**
  - TCP stream: 59.950660 ms -> 66.7 MiB/s, 68,322.9 req/s.
  - UDP datagram: 54.225826 ms -> 73.8 MiB/s, 75,536.0 req/s.
  - Command retained in `netstack/net/tests/perf_lab.rs`; no hard throughput
    target is asserted.

## Known limits (W1)

- Windows/IOCP and non-Linux drivers were not run; Linux io_uring path was
  exercised.
- Pending-future cancellation records a lost slot explicitly rather than
  reusing the buffer; compio cancellation is documented as best-effort, so the
  adapter never reissues a lost slot.
- Real compio IO is validated on loopback; WAN loss/recovery is kernel TCP or
  Lab UDP impairment, not a userspace TCP stack.
- `CompioShard` concurrent fanout is implemented for TCP streams; a datagram
  shard loop and listener accept-loop integration remain future W1/W2 work.
- Fixed inline storage moves buffer arrays by value across compio ownership
  transfers; it removes crate-owned allocation but copies buffer contents in
  debug builds and was measured ~25% slower than the prior `Vec`-based baseline.
  `CompioShard` and `ShardBufferPool` capacities are compile-time const
  generics; callers must size each instance to the exact classes/slot count to
  avoid stack/future growth (8192-byte regression test uses one slot).
- W2+ protocols, crypto/TLS/QUIC/HTTP1-3, XDrive, Soar, scenario file
  serialization, strategy IR, external oracles, publication, and CI are not
  implemented.
