# Workspace memory allocation reduction — implementation plan

- **Status:** Proposed for review — plan only; no code changes started or authorized by this document.
- **Spec:** `docs/aegis/specs/2026-12-18-workspace-memory-allocation-reduction.md` (Draft for review; decisions D1–D9 are the plan basis).
- **Date:** 2026-12-18
- **Evidence:** spec §1 (measured memtrace sandbox runs, copied DB queries, temporary probes), prior docs `docs/research/2026-12-01-allocation-frequency-audit.md`, `2026-12-01-long-session-rss-audit.md`, `2026-12-11-heapless-opportunities.md`; prior plan `docs/aegis/plans/2026-12-17-workspace-memory-allocation-reduction.md` (already-landed audit work; no task here repeats its parser/UI/transport winners).

## Aegis Visibility

This plan touches durable owners: protocol-weight projection and rank repair in
`leas-db`, global transport pool lifetime in `leas-native`, allocator boundary
placement after whole-table maintenance, lock primitives across TLS/native/app,
and data-plane buffer ownership. The memory work must preserve wire identity,
rank/ordering law, DB markers and security boundaries while changing peak and
resident behavior. The durable plan keeps tasks, measurements, compatibility
limits and retirement explicit.

## Goal and Architecture

Implement the memory findings in the 2026-12-18 spec, ordered by measured
impact:

1. remove the unconditional whole-protocol `Protocol::all()` read from startup
   repair;
2. bound one-time whole-table scans;
3. cap/sweep global transport pools;
4. close maintenance-job allocator boundaries;
5. reduce hot lock contention and payload-free mutexes;
6. reuse bounded data-plane buffers;
7. remove per-result link-weight map allocations;
8. defer lower-impact parser/UI residuals to a separate approval.

Architecture stays unchanged: one binary-owned allocator, existing crate
owners (`leas-db`, `leas-native`, `leas-tls`, `leas`), existing DB
driver/write-behind, existing rank/ordering law, and existing relay/mux buffer
patterns. No new crate, breaking public API, schema step, or config/settings
field; the additive paged capability accessor in Task 2 is the one allowed
internal API add.

Target outcome (spec §10): same-sandbox startup peak/RSS drops, pools are
bounded without a later lease required to trigger cleanup, maintenance jobs
release their producer-thread heap, hot locks no longer use `std::sync` where
`parking_lot`/atomics fit, and data-plane allocation sites reuse buffers with
byte-identical framing.

## Tech Stack

Rust 2024 workspace via the `mbx` wrapper, with Rust toolchain pinned to
`1.100.1` in `rust-toolchain.toml`; tokio, turso/toasty, `parking_lot` (already
workspace-pinned at `Cargo.toml:184`), `bytes`, `compact_str`,
`heapless`/smoltcp where already used, ratatui, `just` gates, memtrace via
`LEAS_MEM_TRACE_*` and `scripts/trace_app.py`. No new dependency or generated
file edit.

## Baseline / Authority Refs

- `docs/aegis/specs/2026-12-18-workspace-memory-allocation-reduction.md` §1
  (baseline), §2 (decisions), §4 (invariants), §6 (tasks), §10 (acceptance).
- Root `AGENTS.md`: narrowest test first; no full local suite routine;
  `mbx clippy --workspace --exclude leas-oracles --all-targets --all-features
  -- -D warnings` is authoritative; `leas-hakari` generated only by
  `mbx hakari generate`; no live DB wipe/cleanup; one-writer/post-commit rank
  refresh invariants; no hand edits to generated files.
- Key measured facts from spec §1:
  - `small18`: 3,000 endpoints, 108,136 protocols; only 5,600 protocols
    referenced; `protocols.config` 28,208,210 B; plain RSS 315,808 KiB.
  - `onlyproto`: 0 endpoints/profile_stats, 108,136 protocols retained;
    RSS 332,672 KiB vs fresh `fresh18` 58,388 KiB.
  - `mtsmall`: startup peak live 237,749,794 B, `<untraced>` peak
    236,627,811 B, settled live 14,988,175 B, 4,555,692 allocations.
  - `Protocol.config` is `Deferred` (`models_toasty.rs:658`), excluded from
    default queries; the peak is row materialization/`security` strings/engine
    row values, not config decode.
- Prior 2026-12-17 plan's parser/UI/transport allocation work is already
  implemented; this plan references only new findings F1–F8.

## Requirement Ready Check

- **Requirement source:** user request to write the full implementation plan
  for the 2026-12-18 Aegis memory spec, following audit evidence and review
  additions.
- **Scope and scenarios:** spec §6 tasks T0–T8 (implementation slices T1–T7;
  T8 deferred), covering startup, one-time scans, global pools, maintenance
  boundaries, locks, data-plane buffers, link sorting, and measurement.
- **Acceptance / verification refs:** spec §8 (TDD), §9 (verification),
  §10 (observable criteria), §4 (invariants).
- **Open blocker questions:** none for planning. Spec §13 reviewer choices are
  resolved as plan assumptions below; if a reviewer overrides an assumption,
  only the named task changes. Code execution remains unauthorized until the
  user approves the plan/spec (plan-only request).

### Plan assumptions for reviewer decisions

These take the spec recommendations so tasks are executable; reviewer may
override before implementation.

| Spec open item | Plan assumption |
| --- | --- |
| Acceptance thresholds | Accept spec §10 proposed targets: `onlyproto` peak live ≤20 MiB and idle RSS ≤100 MiB; `small18` peak live ≤60 MiB and settled RSS ≤120 MiB, same sandbox/features. |
| Startup `reband_all` scope | Keep startup reband semantics; implement only the narrow protocol weight projection and measure; do not add TTL/version skip in this plan. |
| Pool caps/sweeper | XHTTP cap 64 entries, idle 16 s; WireGuard cap 32 devices, idle 300 s; sweeper interval 60 s (or batch-end drain), active handles always retained. Constants are testable/tunable. |
| T6 split | Land lower-risk T6a (gRPC/AnyTLS/sbox) before T6b (WireGuard stack packet pool). |
| Lock scope | Convert the F7 measured hot list first; heartbeat/state locks only if profiling shows contention. `parking_lot` only, no new dependency. |
| Maintenance boundaries | Add boundary in the producing spawned task after dropping large plans/rows; for `DnsRetryTargets`, document the per-thread limitation and use a producer-side/chunked path where practical. |
| Deferred residual scope | Keep T8 out of the first implementation; separate follow-up approval. |
| Perf-lab policy | Unit semantic tests are mandatory; use manual/ignored perf-lab/memtrace recipes for measurement; no new CI infrastructure. |

## Change Necessity

Docs/config cannot remove the 236 MB startup transient, retain-bounded pools,
missing maintenance boundaries, or per-write allocations. Minimum code
boundary is existing owners only:

- `crates/leas-db`: `endpoint_rank.rs` (weight projection/backfill),
  `database.rs` (capability/purge chunking), `schema/rekey.rs` (collision
  merge weights), `models_toasty.rs` (allocation-free link sort lookup).
- `crates/leas-native`: `transport/xhttp.rs`, `protocol/wireguard/pool.rs`
  (pool bounds), hot locks (`transport/mux.rs`, `transport/quic.rs`,
  `protocol/anytls/session.rs`, `protocol/mod.rs`,
  `transport/sbox/{smux,yamux}.rs`, `protocol/wireguard/stack/net.rs`,
  `inbound/mod.rs`), data-plane buffers (`transport/grpc.rs`,
  `protocol/anytls/session.rs`, `transport/sbox/{smux,yamux,udp,padding}.rs`,
  `protocol/wireguard/stack/{net,flow}.rs`).
- `crates/leas-tls`: `fingerprints/resolve.rs`, `handshake/resume.rs`,
  `hello/mod.rs` lock conversion.
- `crates/leas`: `ops/compact.rs`, `ops/events.rs` boundaries;
  `ops/db_monitor.rs`, `main.rs`, `state.rs` locks.

No schema migration, marker format change, wire-format change, settings UI, or
breaking public API change; additive paged capability accessor is allowed for
Task 2, its caller migrates, and the public all-row accessor remains as a
compatibility wrapper.

## Ripple Signal Triage

- **Protocol weight/rank contract:** `weight_of_protocol` and
  `weight_from_discriminators` feed `endpoint_rank` keys and the ordering law.
  The new projection must match the full-table oracle for every referenced
  protocol (including `http_upgrade`/`x_http` DB labels and missing rows →
  `ZERO_WEIGHT`). `KEY_INPUTS_VERSION`/`WEIGHT_VERSION` unchanged.
- **Derived tables:** `endpoint_rank`, `link_state`, `endpoint_state` remain
  rebuildable; T2 chunking must not advance markers before all chunks commit
  and must preserve retry on failure.
- **Pool ownership:** XHTTP hyper `SendRequest` clones and WireGuard `Arc` /
  flow guards are the active-session contracts. Cap/idle eviction may remove
  only unreferenced entries; pool keys and identity routing unchanged.
- **Allocator boundary:** `job_boundary`/`mi_collect` is per-thread and
  non-semantic; no correctness dependence. Producer-task placement must not
  move structures into UI before drop where it defeats reclaim.
- **Lock contract:** `parking_lot` has no poisoning; audit every removed
  `PoisonError::into_inner`/`.expect`; no lock held across `.await`; lock order
  unchanged. `AuthAckSlot` sticky `Ok` must hold under concurrent set/get.
- **Data-plane framing:** gRPC/AnyTLS/sbox/WireGuard wire bytes, stream
  boundaries, cancellation and backpressure must be byte-identical. Buffer
  reuse must not leak plaintext across connections; bounded sbox control queue
  policy needs explicit no-deadlock tests.
- **Retirement:** migrate internal `link_weights` call sites, but retain the
  public `link_weights()` helper for compatibility/tests; remove the
  `protocol_weights` whole-table path; no compatibility shim retained for
  internal helpers.

## Plan Pressure Test

- **Owner/contract/retirement:** existing owners stay; existing public
  signatures are preserved (the old all-row capability accessor remains as a
  compatibility wrapper), with the additive paged capability accessor allowed
  under Task 2. T1 deletes the whole-table weight path after the narrow
  projection is proven; T5 changes lock types behind unchanged operations; T3
  keeps active pool entries.
- **Architecture integrity:** reuse existing `mux_pool`/`anytls` sweeper
  patterns and existing `protocol_weights_for`/`weight_from_discriminators`;
  no new layer or fallback owner.
- **Verification scope:** semantic equivalence tests per seam (weights, rank,
  pools, locks, framing) plus same-sandbox memtrace/RSS A/B and targeted
  suites; no unverified micro-optimization.
- **Task executability:** T1 (DB) and T3 (native pools) and T5/T6 can be
  developed independently after T0 tests; T6b (WireGuard) isolated after T6a;
  T8 deferred. Inline execution is practical; no worktree required.
- **Pressure result:** proceed after spec/plan review.

## Compatibility Boundary

- No DB schema/DDL/`SCHEMA_VERSION` change; no `app_meta` format change.
- No breaking public API change; additive `protocols_for_capability_page` is
  allowed; public `protocols_for_capability` remains as a compatibility
  wrapper and `link_weights()` remains public.
- No config file/settings UI change; pool caps/intervals and chunk sizes are
  internal constants.
- No protocol wire/TLS/obfuscation change; Xray/sing-box/mihomo compatibility
  fixtures and existing e2e rows unchanged.
- No change to ordering law, rank keys, `WEIGHT_VERSION`, `KEY_INPUTS_VERSION`,
  purge policy, write-behind windows, `retry_on_busy` budget, or one-writer
  invariant.
- No new external dependency; `parking_lot` already workspace-pinned. If
  lockfile/hakari changes are needed, regenerate via `mbx hakari generate`.
- No user-visible log format change; no secret/bind values in persisted logs.

## TDD Route

- **Mode:** `off`; **Decision:** `skipped`; **Authority:** no explicit
  project/user strict TDD mode in the current request; spec says strict TDD on
  semantic seams as a workflow requirement but does not assert a host TDD
  route. **Test posture:** every task still includes focused
  equivalence/regression tests for contracts and runs existing suites; no
  brittle allocation-count assertions are committed unless a contract test
  needs a counting harness. Measurement uses temporary probes or perf-lab arms
  and records before/after numbers; probes deleted before commit.
- **Verification consequence:** for T1/T3/T4/T5/T6/T7, a test that would catch
  the plausible consumer-visible bug must exist (protocol weight mapping, pool
  eviction/active retention, sticky AuthAck, framing bounds, comparator
  equivalence). No tautology/source-text tests.

## Measurement and Verification Protocol

For measurable tasks (T1/T3/T4/T6/T8 follow-up):

1. Build the release binary at the default `target/release/leas` for
   `scripts/trace_app.py` (the script hardcodes `target/release/leas`). Build
   the memtrace binary with `--features mem-trace --target-dir target-mt`;
   keep `target-mt` ignored per `.gitignore`. Either add a one-line optional
   `LEAS_BIN`/`BIN` override to `scripts/trace_app.py` or drive the memtrace
   binary through an equivalent PTY/quit harness; do not pass a `target-mt`
   path to the unmodified script.
2. Stage a **copy** of the DB under a sandbox (never mutate
   `~/.config/leas/data.db`). For startup measurement use the existing
   `small18`/`onlyproto` shape: copy `small18` DB and remove
   endpoints/profile_stats/link_state/endpoint_state/endpoint_rank through the
   tursodb CLI for `onlyproto`, or construct equivalent fixture copies; verify
   row counts/markers before running. Point the app at the sandbox with
   `HOME=<sandbox>` (the app uses `$HOME/.config/leas`; `XDG_CONFIG_HOME` is
   ignored).
3. Run the memtrace binary with `HOME=<sandbox>`,
   `LEAS_MEM_TRACE_FOLD=live`, `LEAS_MEM_TRACE_ROWS=symbol`,
   `LEAS_MEM_TRACE_DIR=...` through the PTY/quit driver; align arms by
   duration, not tick index. Run plain release RSS sampling with the same
   `HOME`/`TRACE_DIR`/delay; record settled RSS and peak.
4. Use the `<untraced>` engine row as control where applicable; do not compare
   memtrace RSS to production mimalloc RSS.
5. For path-level allocations, use a temporary counting `#[global_allocator]`
   test with warmup + N calls + `black_box`, exclude setup allocations, record
   allocs/bytes, delete the test, and confirm `git status --short` has only
   intended changes.
6. Verify `mbx`/narrowest crate tests, `mbx fmt`, workspace clippy, and
   `just hotpath` where hot paths are touched. CI (`just ci-watch`) is the
   full-suite authority after push; no full local suite unless asked/CI
   unavailable.

## Tasks

### Task 0 — Baseline guards and test seams (no production behavior change)

**Files:** `crates/leas-db/tests/` or matching unit modules for endpoint rank,
rekey/database marker flows; `crates/leas-native` tests for pools and
`AuthAckSlot`; `crates/leas-tls` tests for spec/resume caches. Use existing
test conventions/`#[rstest]` tables; no committed temporary allocator probes.

**Purpose:** lock the semantic contracts before edits and keep the fixed
sandbox evidence reproducible without adding CI infrastructure.

**Minimum change:**
- Add characterization/oracle tests that pass on the baseline for the existing
  typed-vs-raw weight table, rank/rekey behavior, and existing AuthAck
  semantics; implementation tasks add the discriminating failing-before
  assertions alongside their code.
- Add pure/test-clock helpers or fixture contracts where later pool tests need
  synthetic entries; avoid real network/threads where possible.
- Record the exact `small18`/`onlyproto` memtrace and RSS recipe in the task
  report; do not commit probe code or live DB copies.

**Verification:** T0 tests pass on the pre-change tree; existing suites for
touched modules stay green. Each implementation task owns its new
failing-before test and verifies it after the fix.
**Resume/rollback:** T0 is tests-only; revert with no runtime effect.

---

### Task 1 — Startup protocol weight projection (critical; highest impact)

**Spec:** F1, T1, D1/D3; assumes open decision 2 (keep reband semantics).

**Files:** `crates/leas-db/src/endpoint_rank.rs`
(`protocol_weights` `:1696-1704`, `backfill_all` `:1586`),
`crates/leas-db/src/schema/rekey.rs:761` (`merge_collisions`), callers of
`protocol_weights`; tests in `crates/leas-db` (`endpoint_rank` tests /
`tests/integration.rs`).

**Implementation:**
1. Replace `Protocol::all()` in `protocol_weights` with a bounded referenced
   projection:
   - obtain distinct protocol ids that have `profile_stats` links; use a
     keyset query / `SELECT DISTINCT protocol_id FROM profile_stats` or a
     server-side join; do not build an unbounded `IN (...)` list;
   - fetch only `id`, transport/security columns (`transport_type`/embed
     columns, `security_type`, `security_sni`, `security_fp`) for those ids in
     chunks matching existing patterns (≤400 ids per statement, or one
     join projection);
   - map each row through existing `weight_from_discriminators`
     (`endpoint_rank.rs:470`) using DB labels (`TransportType::from_db_label`,
     `SecurityType::from_str` equivalent), returning `ZERO_WEIGHT` for
     missing/unknown exactly as `weight_of_protocol` does;
   - preserve `HashMap<ProtocolId, ConfigWeight>` return contract if callers
     use it, or narrow callers to a lookup map of only referenced ids.
2. In `rekey.rs:761` use `protocol_weights_for` for the involved survivor
   protocol ids; implement `protocol_weights_for` through the same bounded
   chunked (≤400 ids) discriminator-only projection, never one unbounded
   `in_list` or all-protocol read per collision merge.
3. Keep `KEY_INPUTS_VERSION`/`WEIGHT_VERSION` and persistent rank output
   unchanged; do not change `weight_of_protocol`.
4. Remove dead whole-table helper imports only when no caller remains; do not
   add a fallback second owner for weights.

**Tests / verification:**
- T0 equivalence test passes for all transport/security spellings, missing
  rows, and unreferenced protocols; rank/backfill existing tests unchanged.
- Run `mbx nextest run -p leas-db` targeted filters for endpoint rank/rekey;
  `mbx nextest run -p leas` for callers if compile/behavior touches app code.
- Same-sandbox acceptance: `onlyproto` peak live ≤20 MiB / idle RSS ≤100 MiB;
  `small18` peak live ≤60 MiB / settled RSS ≤120 MiB (or reviewer-approved
  relative target). Record memtrace tick totals, allocation total, plain RSS.
- If measurement shows another startup contributor dominates, record residual
  and keep T2/T4 separate; do not widen T1 scope without spec review.

**Compatibility/retirement:** no schema/config/wire change; rank keys
byte-identical. Old `Protocol::all()` weight path is deleted, not retained.

---

### Task 2 — Chunk one-time whole-table config scans (high transient)

**Spec:** F2, T2; assumes D1.

**Files:** `crates/leas-db/src/database.rs`
(`protocols_for_capability` `:1674-1680`, `purge_shapes_once` `:645-680`),
`crates/leas/src/ops/capability.rs:42-80` (caller), tests for
markers/verdicts/capability/purge. Rekey full-table config reload is deferred
out of Task 2; only its collision weight lookup changed in Task 1.

**Implementation:**
- Add `Database::protocols_for_capability_page(&self, after: Option<ProtocolId>, limit: usize) -> Result<Vec<Protocol>>`
  (keyset by id, config included for that page only, chunk constant e.g.
  400/1,000). Migrate `crates/leas/src/ops/capability.rs` to loop pages, apply
  verdicts via `set_protocol_testability` per page, and stamp
  `capability_sweep_revision` only after the last page completes; a failure
  leaves the marker stale for retry. Retain the existing public
  `protocols_for_capability` as a compatibility wrapper collecting pages;
  the boot caller uses the paged loop. Preserve post-commit state
  refresh/progress reporting and exact verdict results.
- `purge_shapes_once`: keyset/page over live `profile_stats` + protocol config
  in chunks (or select configs by protocol id pages), deduplicate hits by
  `(endpoint, protocol)` if needed, apply same updates/rank refresh and stamp
  marker only after all pages. Preserve `invalid_shapes_purged`/
  `deprecated_flows_purged` marker versions and exact predicates.
- Do not add whole-table rekey config staging here; record the deferred rekey
  identity/global collision grouping in Task 9/risks. Keep no schema/DDL
  changes; do not parallelize writes (one writer).

**Tests / verification:**
- Add/extend marker tests: same verdict results as current fixtures, mid-scan
  failure/stale marker retry, marker only stamped on completion, zero rows
  no-op, caller loop covers >1 page and keeps progress/refresh behavior.
- Existing capability/purge/rekey tests in `leas-db`/`leas`; targeted
  `nextest` filter (`capability`, `purge_shapes`, `rekey`).
- Verify key query plans/index use with existing CLI conventions if query shape
  changes; no memory measurement required beyond bounded chunk allocation.
- If a marker path is not reachable in tests, document the untested arm; no
  silent skip.

**Compatibility/retirement:** marker keys/versions unchanged; no persistent
shape change; public all-row capability accessor remains as a compatibility
wrapper; public `link_weights` untouched.

---

### Task 3 — Bound global transport pools (high resident)

**Spec:** F3, T3; assumes open decision 3 (XHTTP cap 64/16 s, WG cap 32/300 s,
sweeper 60 s or batch-end drain).

**Files:** `crates/leas-native/src/transport/xhttp.rs:180-215`,
`crates/leas-native/src/protocol/wireguard/pool.rs:62-165`; reference
`crates/leas-native/src/mux_pool.rs` sweeper and anytls reaper; tests in both
modules.

**Implementation:**
- **XHTTP_POOL:** wrap entries in a pool struct with an explicit max-entry
  constant and idle `XHTTP_POOL_IDLE`; eviction removes expired entries and
  over-cap least-recently-used idle entries. Keep active connections alive:
  hyper `SendRequest` clones held by sessions keep the connection; eviction
  only drops the pool's clone and never removes an in-use key arbitrarily.
  Add background/idle sweeper task or batch-end drain hook so stale entries are
  removed without waiting for a later `pooled()`; ensure task lifetime/cancel
  ownership is defined. `pooled()` reuses valid entries; `register` still only
  pools direct h2 first hops; avoid per-lease `format!` key allocation where
  practical (cache key or compare borrowed tuple).
- **WireGuard POOL:** add explicit max-entry cap (proposed 32) and keep
  `IDLE_TEARDOWN` 300 s; run `sweep()` on a background cadence or batch-end
  drain in addition to `device_for()`; preserve active-flow guard
  (`Arc::strong_count(&device.stack) > 1`) and removal of closed stacks.
  Over-cap eviction must never drop a device with active flows; if all entries
  are active, cap is a soft bound until flows release, documented/tested.
- Keep pool key identity (`WgKey`, XHTTP key fields) and header/config
  routing unchanged; no change to TLS/ALPN/SNI/pin semantics.

**Tests / verification:**
- Unit tests with synthetic entries and test clock/helper: cap enforced after
  N+1 distinct keys; idle expiry runs without a new lease (explicit sweep
  method test); active handle survives; identity keys do not alias; closed
  entries evicted.
- Existing xhttp/mux/anytls/WireGuard native tests; `mbx nextest run -p
  leas-native` targeted filters.
- If a background task is added, test cancellation/shutdown and no panic when
  runtime drops; no detached unbounded task.

**Compatibility/retirement:** no config/API change; no change to connection
reuse identity. Old retain-only/lease-triggered behavior retired in favor of
the single bounded pool owner.

---

### Task 4 — Maintenance allocator boundaries (high resident)

**Spec:** F4, T4; assumes D4/D5 (producer task boundary; DNS retry note/chunk).

**Files:** `crates/leas/src/ops/compact.rs` spawn task end,
`crates/leas/src/ops/events.rs:838-876`; reference boundary sites
`ops/ping.rs:2045`, `ops/stream_import.rs:414`, `ops/events.rs:1356`,
`main.rs:319`; tests in `ops/compact.rs`/`ops/events.rs` or app tests.

**Implementation:**
- In the compaction spawned task, explicitly drop `rows`/`plan` (and any
  large report buffers) before calling `crate::alloc::job_boundary("compact")`
  after each pass/at task end; ensure `job_boundary` is not called while values
  are still borrowed and does not affect `CompactFinished` event content or
  metrics.
- For `DnsRetryTargets`: the target Vec is built in the scan task and moved to
  the UI handler; either chunk/stream targets so peak is bounded, or document
  that the boundary in the UI handler cannot release the producer thread's
  pages and add the closest producer-side boundary after scan completion. Do
  not hold the whole table in the scan task beyond the distilled tuple Vec.
- Add boundary labels (`compact`, `maintenance-dns-retry`) only after large
  values drop; no secret payload in labels.
- Do not add boundaries on hot per-frame/per-packet paths.

**Tests / verification:**
- Existing compaction/DNS retry behavior tests (`CompactFinished`,
  `MaintenanceDone`, progress meters, merge count) unchanged.
- Perf-lab/manual sandbox: 3 repeated Compact/DNS-retry cycles; record RSS
  after each settle, assert no monotonic ratchet beyond noise; inspect
  `target/mem-trace` boundary artifact where available.
- If source-only boundary placement can't be unit-asserted, add a focused
  helper/order test or document the verification evidence in task report; no
  tautological log-string test.

**Compatibility/retirement:** allocator boundary is internal; no functional
change. No UI state machine change.

---

### Task 5 — Lock conversions and lock-free payload-free slots

**Spec:** F7, T5; assumes hot-list-first scope; `parking_lot` already workspace
dependency.

Split into reviewable subtasks; do not combine lock conversion with semantic
behavior changes in the same edit.

#### Task 5a — `DbMonitor` lock and per-query statement capture

**Files:** `crates/leas/src/ops/db_monitor.rs:200,208,314,322`; tests in same
module.

- Replace `std::sync::Mutex<Registry>` with `parking_lot::Mutex<Registry>`
  (remove `PoisonError` handling deliberately) and keep always-on behavior;
  ensure no lock held while calling user/tracing code.
- Stop copying `db.statement` into an owned `String` for every event where it
  cannot become the retained slowest sample: design visitor capture (e.g.
  retain borrowed/length+hash, or capture only when duration exceeds current
  slowest if field order permits; otherwise use bounded `CompactString`/small
  inline or document unavoidable API limit). Do not alter persisted/session
  `LogMessage` shape or secret boundary.
- Tests: existing monitor fold/rank tests; add table case that only slowest
  statement is retained and non-slowest events do not retain text; measure
  probe before/after if statement copy removed.

#### Task 5b — TLS caches and `RecordingRng`

**Files:** `crates/leas-tls/src/fingerprints/resolve.rs:29,247-259`,
`crates/leas-tls/src/handshake/resume.rs:35,39,61`,
`crates/leas-tls/src/hello/mod.rs:75,95-101`.

- `SPEC_CACHE`: make per-row cached spec read lock-free with `OnceLock`/
  equivalent per roster row (or `parking_lot::RwLock` if row type cannot carry
  a once cell without public/trait change); return `Arc<ClientHelloSpec>` and
  preserve identity/reuse test.
- `handshake/resume` cache: use `parking_lot::Mutex`/`RwLock`; preserve cap 32,
  expiration/ALPN/suite matching, and `take` removal semantics.
- `RecordingRng`: preallocate log capacity and use `parking_lot::Mutex` or
  local mutable recorder if `SecureRandom` trait bounds allow; preserve exact
  recorded bytes/replay behavior and `recorded()` clone semantics.
- Tests: existing spec reuse/cache/ticket/hello replay tests; add concurrent
  read/write cache test without changing results.

#### Task 5c — Native hot locks and `AuthAckSlot`

**Files:** `crates/leas-native/src/protocol/mod.rs:97-124`,
`transport/mux.rs:100,600,823,869`, `transport/quic.rs:368-377`,
`transport/xhttp.rs:180` (with T3), `protocol/anytls/session.rs:54,71,73,516-523`,
`protocol/wireguard/stack/net.rs:186`, `inbound/mod.rs:72`, `main.rs:25`.

- `AuthAckSlot`: replace `Mutex<AuthAck>` with `AtomicU8` mapping enum
  discriminants; `set` uses CAS/compare loop so `Ok` is sticky and no later
  `Failed`/`Unknown` downgrades; `get` load; no allocation/poison. Keep public
  methods/signature and test concurrent setters/readers.
- `parking_lot` conversions for measured hot locks: mux frame pool and session
  map (`RwLock` read lookup where safe; sender cloned before await), QUIC TLS
  cache, xhttp pool (with T3 cap), anytls padding/writer/last_used (prefer
  `OnceLock`/ArcSwap for immutable writer, atomic timestamp where feasible),
  sbox smux/yamux `Bucket`/`Inflight`/stream maps (`parking_lot`/atomics),
  WireGuard stack outgoing queue (with T6b), inbound auth throttle, main log
  file lock. Do not convert `state.rs` heartbeat locks unless profiling shows
  contention (open decision 5).
- Preserve lock-free/existing ordering: no lock across `.await`; check
  `PoisonError` removal; keep `#![forbid(unsafe_code)]` crates safe.
- Tests: existing native tests; new `AuthAck` concurrency/sticky test; lock
  stress where feasible; run targeted `leas-native`/`leas-tls`/`leas` tests.

**Verification (Task 5):** `mbx fmt`; workspace clippy; targeted nextest for
`leas`, `leas-tls`, `leas-native`; no new dependency; `Cargo.lock`/hakari
unchanged unless explicitly required. If a lock conversion has no observable
test, require existing suite plus code-level lock-order review in task report.

---

### Task 6 — T6a: Lower-risk data-plane buffer reuse

**Spec:** F5/T6a; covers gRPC, AnyTLS, sbox (not WireGuard stack).

**Files:** `crates/leas-native/src/transport/grpc.rs:64,382`;
`protocol/anytls/session.rs:660-670`; `transport/sbox/udp.rs:50,91,163`;
`transport/sbox/padding.rs:51`; `transport/sbox/smux.rs:49,253`;
`transport/sbox/yamux.rs:66,326`.

**Implementation:**
- gRPC: avoid allocating/copying a fresh `BytesMut` per `poll_write` if h2 API
  permits a pooled/owned buffer; otherwise add a bounded reusable buffer pool
  or document API constraint; never change Hunk framing/varint/header bytes.
- AnyTLS: reuse/pool encoded PSH frame buffers per stream (mirroring mux frame
  pool) or write header+payload via vectored/`Bytes` path; preserve queue
  ordering, `poll_send_front` reserve-then-move contract and max payload.
- sbox UDP: send `[2B len][payload]` via vectored write / reusable scratch
  instead of per-send `Vec`; receive reuses a `BytesMut` or copies only needed
  size; preserve empty datagram handling, destination association refusal, and
  error behavior.
- sbox PaddingConn: do not preallocate ~66 KiB per carrier; lazy allocate or
  start small and cap; preserve first `FIRST_PADDINGS` frame data/padding bytes
  and pass-through behavior after limit.
- smux/yamux: reuse frame encode scratch where possible; bound outbound frame
  channels so control frames cannot grow unbounded while payload caps remain;
  define overload policy (backpressure via existing channel/writer or close)
  preserving no deadlock and exact frame bytes/IDs/window accounting.
- No change to TLS/WS/HTTP framing or protocol wire bytes.

**Tests / verification:** existing sbox/anytls/gRPC protocol tests; new tests
for PaddingConn initial allocation/lazy behavior (allocation probe or internal
capacity getter), sbox UDP wire bytes, smux/yamux bounded queue overload and
no-deadlock; temporary allocation probes for write/packet loops; `just hotpath`
if covered; targeted `leas-native` nextest. No WireGuard edits here.

---

### Task 7 — T6b: WireGuard stack packet buffers

**Spec:** F5/T6b; higher risk; isolate after T6a and T5c queue lock conversion.

**Files:** `crates/leas-native/src/protocol/wireguard/stack/net.rs:217,419,440,545`;
`stack/flow.rs:170,290,373`; tests in `stack/` modules.

**Implementation:**
- Replace per-outbound `vec![0u8; len]` in `TxTokenImpl` with a bounded
  buffer pool owned by the stack/device or reuse buffers after encryption/
  delivery; keep queue cap 64 and drop/backpressure semantics unchanged.
- Reduce `to_vec()` copies on inbound/outbound packet paths (`net.rs` TCP/UDP
  sockets, `flow.rs` `Command::UdpSend`/write data) by moving owned buffers or
  using pooled/`Bytes`/bounded channel ownership; preserve order, framing and
  flow shutdown/credit behavior.
- Ensure buffer reuse cannot alias in-flight packets or leak payload across
  connections; clear/scope buffers where needed; no key material in packet
  buffers.
- Keep `PacketDevice` inbound queue bound 64 and active flow semantics; no
  change to WireGuard crypto/handshake/timers or MTU floors.

**Tests / verification:**
- Existing WireGuard core/stack/flow tests; add tests for buffer ownership
  isolation (no stale payload), queue bound/backpressure, shutdown/release.
- Temporary allocation probe/perf-lab for one outbound/inbound packet path
  before/after; targeted `leas-native` nextest.
- If oracle/e2e WireGuard rows are touched, run targeted `leas-oracles` only
  when requested/approved and report skips; otherwise note hermetic coverage.

**Rollback:** Task 7 independent revert; do not leave two packet paths or a
shim; if pool design cannot prove isolation, keep allocation and close task
with evidence (no partial risky change).

---

### Task 8 — Remove per-result link-weight map allocation

**Spec:** F6/T7; low risk.

**Files:** `crates/leas-db/src/models_toasty.rs:1033-1055,1100`;
callers `crates/leas/src/ops/events.rs:1242,1688`; tests in
`models_toasty.rs` / `tests/integration.rs` / `tests/profiles_query.rs`.

**Implementation:**
- Change `sort_links_by_test_priority` and `best_test_priority_key` to compute
  each link's weight by direct lookup (`self.protocols.get(&link.protocol_id)`)
  inside the loop, copying the allocation-free pattern of
  `representative_link_index` (`:1129-1145`); no `HashMap` allocation per call.
- Retain the public `link_weights()` helper for compatibility and existing
  test callers; only the internal sort/best-key paths stop building the map.
  Do not remove the helper in this plan.
- Preserve comparator exactly: real success, fast success, untested weight/new
  seen, failures, dns_unresolved, tie-break by protocol id; selection result
  unchanged.

**Tests / verification:**
- Add `#[rstest]` oracle table covering all tiers/ties/dns flag comparing
  allocation-free result to old map-based comparator/expected `LinkKey`.
- Temporary probe baseline 1 alloc/84 B per call (3 links) → 0 allocs; record
  result, delete probe.
- Run targeted `leas-db` and `leas` events tests; `just hotpath` if affected.

---

### Task 9 — Deferred T8 residuals (separate approval; not in first landing)

**Spec:** T8/F8 plus deferred full rekey identity reload/global collision
grouping from T2. Tracked but not implemented by this plan's initial
execution: `EndpointEssentials::new` single-port Vec/`endpoint_from_essentials`
clone, `normalize_remark` trim clone, `TuiLogLayer` message clone, compact
planner streaming, UI per-frame Vec/format churn (`ui/sources.rs`,
`ui/logs.rs`, `ui/details.rs`, `ui/tasks.rs`, `ui/status_bar.rs`), and full
schema-rekey protocol reload transaction staging.

**Gate:** do only after Tasks 1–8 land and measurements show the residual
matters; split into separate plan/spec if scope grows. No code edits now.
**Verification if approved later:** probes/equivalent behavior tests and
targeted suites; no live DB mutation.

## Whole-Plan Verification

1. Per-task targeted suites:
   - DB: `mbx nextest run -p leas-db` filters for endpoint_rank/rekey/purge/
     capability/models; include callers in `leas` whose rank/probe output
     changed.
   - Native/TLS: `mbx nextest run -p leas-native` and `-p leas-tls` filters
     for pools, auth ack, mux/anytls/sbox/grpc/wireguard, TLS caches; app
     tests for maintenance/locks.
2. Static checks:
   - `mbx fmt`
   - `mbx clippy --workspace --exclude leas-oracles --all-targets
     --all-features -- -D warnings`
   - `just hotpath` for changed hot paths; no allocation-count regression.
3. Memory A/B:
   - same-sandbox `onlyproto`/`small18`/`fresh18` memtrace and plain RSS
     protocol in §Measurement; record peak live, total allocations, settled RSS;
     compare against spec §1 baseline; `<untraced>` control where relevant.
   - repeated Compact/DNS-retry RSS cycles for Task 4; no ratchet.
4. Compatibility gates:
   - existing protocol/oracle fixtures; no wire/schema/config/rank changes;
     targeted `leas-oracles` only if changed data-plane rows require it and
     user approves; note any untested oracle surface explicitly.
5. Cleanliness: delete temporary probes/sandboxes outside ignored `target/`;
   `git status --short` only intended source/test/docs changes; no generated
   file hand edits; if `Cargo.lock` changes, `mbx hakari generate` and commit
   generated `leas-hakari`.
6. CI: after push, `just ci-watch`; red run fixed before done.

Acceptance mapping: spec §10 items 1–9; report exact observed numbers, not
inferred values. If a target threshold is missed after T1, record residual
attribution and stop/return to reviewer rather than widening scope silently.

## Risks and Retirement

- **Peak attribution:** sandbox has 108k protocols after endpoint trim; real
  DB shapes differ. Measure the same copy before/after; don't promise absolute
  RSS on every profile. T1 removal is independently valuable regardless.
- **Weight query cost:** chunk referenced ids (≤400) or use a server-side join;
  avoid huge bind lists and per-row queries; explain/benchmark on the copied
  DB. Missing protocol/unknown label must remain `ZERO_WEIGHT`.
- **`reband_all` behavior:** untouched in this plan; a future skip/incremental
  path requires semantic tests for TTL changes, downtime aging, purged
  re-import (ADR 0006), and rank state equality.
- **Pool caps:** undo/override constants if reuse/latency regresses; active
  hyper senders/WireGuard flows must never be evicted; background sweepers
  need shutdown ownership; cap is soft only while all entries are active (WG).
- **Lock conversions:** `parking_lot` has no poisoning; audit every changed
  `.expect`/poison path; no await-under-lock; if a panic-safety contract
  depends on poisoning, keep `std` there and record why.
- **Data-plane reuse:** framing/cancellation/ownership bugs are
  compatibility/security risks; keep wire-byte and oracle tests; no stale
  plaintext across connections; if a pool cannot prove isolation, leave that
  site and close the task with evidence instead of a fragile optimization.
- **Allocator boundaries:** `mi_collect` per-thread; boundary in producing task
  where possible; never call while values borrowed or in hot loops; document
  cross-task residual for `DnsRetryTargets`.
- **Retirement:** each task independently revertible; T1 removes whole-table
  weight path, T3 replaces retain-only pool behavior, T5 replaces selected
  locks, T6/T7 replace per-write allocations only after equivalence tests.
  No legacy shim/fallback path retained for internal helpers.

## Execution Route

- **Decision:** inline execution on the current branch after spec/plan
  approval. Tasks 1–8 are ordered by dependency/impact; T1/T2/T3/T4/T5/T6/T7
  touch mostly bounded owners and can be reviewed as separate task commits.
  No worktree required; no parallel subagent assignment needed unless the
  workspace is clean and independent DB/native slices are explicitly
  delegated.
- **User confirmation required:** yes — spec/plan reviewer approval before code
  changes (this document is plan-only; no implementation authorized).
- **Fallback:** if implementation approval is withheld, keep this plan as
  proposed and no source files are touched.
