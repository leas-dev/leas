# Netstack foundation — Gate W0 evidence (2026-12-18)

- Plan: `docs/aegis/plans/2026-12-18-netstack-foundation.md`
- Toolchain: `rustc 1.100.1` via repo `mbx`
- Workspace: nested `netstack/` (`leas-net 0.1.0`, `leas-net-lab 0.1.0`, both `publish = false`)
- Status: **PASS** — W1 may start.

## Commands and results

Run from `netstack/`:

| Command | Result |
|---|---|
| `mbx fmt --check` | pass |
| `mbx check -p leas-net --no-default-features` | pass; `#![no_std]` default core compiles |
| `mbx nextest run -p leas-net --no-default-features` | 14 passed, 0 failed |
| `mbx test -p leas-net --no-default-features --doc` | 1 passed (compile-fail sealed capability) |
| `mbx nextest run -p leas-net-lab` | 18 passed, 0 failed |
| `mbx clippy --workspace --all-targets --all-features -- -D warnings` | pass |
| `mbx tree -p leas-net --no-default-features -e normal` | only `leas-net`; no std/runtime/pool dependencies |

## W0 contract evidence

- IDs: zero refusal, layer bound `1..=32`, generation overflow edges tested.
- Time/deadline: checked add/sub overflow, due/remaining boundaries tested.
- Buffers/credits: byte-range overflow/split, all-or-nothing output writes,
  prefix writes, credit insufficiency/overflow tested.
- Contexts: active/draining reset refusal, generation advance, stale/wrong
  token rejection, counter/state/deadline reset tested.
- Capability markers: sealed static stream capability; compile-fail doctest
  proves `Capability<Datagram>` cannot call the stream-only entry point.
- Leases: Lab fixed pool preallocates slots; exhaustion, active-slot
  non-reissue, stale token invalidation, slot generation cycle tested; pool
  acquire/release operations measured allocation-free in the warmed Lab test.
- Health: per-layer counters/deltas, explicit sink-full error and dropped
  counter, typed event metadata fields, timeout/deadline/stall aggregation
  tested; always compiled in core.
- Lab: deterministic virtual clock/order, SplitMix64 seed stability, path
  delay/jitter/loss/duplicate/reorder/rate/truncation/max-payload boundaries,
  identical-seed trace hash/verdict, changed-seed hash divergence, six-hour
  deadline with no wall sleep, replay verification/tamper detection, and
  trace overflow all tested.
- Zero-allocation evidence:
  - `leas-net::allocation`: warmed lease/context/span/event/action/step loop
    measured 0 allocations (counting global allocator; setup excluded).
  - `leas-net-lab::allocation`: warmed runner/drive_step/trace/health/event,
    fixed lease pool, and default `PathModel` loop measured 0 allocations
    (setup excluded).
- Seeds/configs: deterministic tests use fixed seeds 5, 11, 19, 31, 77, 78,
  99, 123, 7, 9, 42, 43; configs are in the test sources.

## Known limits (W0)

- Scenario/trace file serialization, strategy IR, raw wire transforms, and
  external oracles are intentionally deferred.
- `PathModel` is a model, not external network ground truth.
- W1 runtime adapter/timer/pool production modules and Windows/other driver
  behavior are not yet implemented or verified.
