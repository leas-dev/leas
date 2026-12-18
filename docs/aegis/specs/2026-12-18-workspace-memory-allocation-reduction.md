# Workspace memory allocation reduction

- **Status:** Draft for review (no code changes authorized by this spec)
- **Date:** 2026-12-18
- **Evidence:** source inspection across `crates/leas`, `leas-db`, `leas-native`,
  `leas-tls`, `leas-config`, `leas-proto`, `leas-core`, `leas-dns`,
  `leas-route`; memtrace sandbox runs `target/mem-trace/{mtsmall,small18,fresh18,onlyproto}`;
  temporary counting-allocator probes (deleted; results in §1.3); DB queries on
  copied `sandbox-small18`/`sandbox-onlyproto` databases.
- **Related:** `docs/research/2026-12-01-allocation-frequency-audit.md`,
  `docs/research/2026-12-01-long-session-rss-audit.md`,
  `docs/research/2026-12-11-heapless-opportunities.md`,
  `docs/aegis/plans/2026-12-17-workspace-memory-allocation-reduction.md`,
  ADR 0010 (materialized active band), ADR 0012 (owned turso driver/migrations),
  ADR 0019 (WireGuard L3 outbound), `docs/architecture/architecture.md`.

## Aegis Visibility

This crosses allocation/memory ownership in the database, native data plane,
TLS client caches, transport pools, TUI maintenance, and concurrency
primitives. It changes startup work, process peak/resident memory, pool
lifetime contracts, and lock primitives, while preserving wire, schema, rank
and user-visible behavior. Work is spec-first and review-gated; nothing in
this document is implemented.

## Goal

Reduce both allocation churn and resident/peak memory across the workspace
without changing protocol wire bytes, database schema/semantics, ordering law,
or user-facing behavior.

Success is observable on the same database shape and workload, not inferred:

- startup no longer materializes every `Protocol` row to compute link weights;
- one-time whole-table scans are bounded by chunk size, not table size;
- burst-created transport pools cannot retain connections/devices without a
  cap and without a later lease triggering cleanup;
- maintenance job peaks are followed by an allocator boundary in the task that
  produced them;
- hot locks use `parking_lot` or lock-free atomics where payload-free;
- per-write/per-packet allocation sites in the hot data plane stop allocating
  on every chunk where a bounded reusable buffer is practical.

## Non-goals

- No replacement of mimalloc, the process allocator tuning, or turso.
- No schema migration, `SCHEMA_VERSION` bump, or `app_meta` format change.
- No change to protocol wire formats, TLS records, obfuscation, or
  Xray/sing-box/mihomo compatibility.
- No change to the ordering law, rank-key inputs, purge policy, or write-behind
  consistency rules.
- No new runtime configuration or settings UI for pool caps/timers.
- No wholesale lock-free rewrite of turso, tokio, or RTNL/Hyper; only local
  hot sites and payload-free locks.
- No parser/UI micro-optimization in the first implementation slice; those
  are tracked as deferred residual work (T8).

## 1. Baseline (measured)

### 1.1 Sandbox database shapes

| Sandbox | Endpoints | Profile links | Protocols | Notes |
| --- | ---: | ---: | ---: | --- |
| `small18` | 3,000 | 6,478 | 108,136 | `protocols.config` sum 28,208,210 B; only 5,600 protocols referenced by links; `security_sni` 1,502,567 B; `security_fp` 368,605 B |
| `onlyproto` | 0 | 0 | 108,136 | copied from `small18`, then endpoints/profile_stats/link_state/endpoint_state/endpoint_rank removed; protocols retained |
| `fresh18` | 0 | 0 | 0 | empty-profile control |

Markers in the copied DB were current (`capability_sweep_revision=5` equals
`SUPPORT_REVISION=5`; `capability_version=5`; `invalid_shapes_purged=6`), so
the config-including capability sweep did not run in these measurements.

### 1.2 Startup RSS and heap peaks

Plain release RSS (sampled from `rss-*.csv`):

- `fresh18`: **58,388 KiB** (~57.0 MiB) at 5 s.
- `small18`: **315,808 KiB** (~308.4 MiB) at 9 s (stays resident).
- `onlyproto`: **332,672 KiB** (~324.9 MiB) at 5 s — zero endpoints/profile_stats,
  108k protocols retained; isolates the protocol table path.

`mtsmall` memtrace (system allocator; counts allocator-independent, live/peak
bytes are process heap, not mimalloc RSS):

- tick 3 (12 s): live **179,838,309 B**, peak **237,749,794 B**;
  `<untraced>` live 178,716,102 B, peak 236,627,811 B.
- tick 4 (16 s, settled): live **14,988,175 B**, peak 237,749,794 B; total
  allocations **4,555,692**, deallocations 4,534,257; `<untraced>` accounts
  for 4,476,657 allocations.
- `backfill_all`: 43,080,067 B total / 19,100 allocations;
  `rebuild_all_states`: 10,468,303 B total / 6,505 allocations.

`Protocol.config` is `toasty::Deferred` (`models_toasty.rs:658`) and is excluded
from default queries (toasty 0.12 `schema/deferred.rs`). The 236 MB peak is
therefore row materialization of all 108k `Protocol` rows plus `security`
strings and toasty engine row values — not config-blob decode. Attribution of
the untraced peak to query materialization is inference from the tracer root
boundary; the `onlyproto` isolation plus current markers supports it.

### 1.3 Temporary probe results

Temporary `tests/alloc_probe.rs` probes (deleted after measuring; warm call,
counting global allocator, no setup allocations in the timed section):

| Probe | Allocs | Bytes |
| --- | ---: | ---: |
| `EndpointRow::sort_links_by_test_priority(false)` (3 links) | 1 | 84 |
| `EndpointRow::best_test_priority_key(false)` (3 links) | 1 | 84 |
| `EndpointEssentials::new("sub.example.com", 443)` | 2 | 17 |
| `endpoint_from_essentials(&ep)` (Undefined host, ports clone only) | 1 | 2 |
| `parse_share_url` VLESS WS URL | 18 | 560 |
| `ProtocolConfig::try_parse_proto` raw URL | 11 | 489 |

### 1.4 Grounded findings (ranked by peak/resident first, then churn)

#### F1 — Unconditional startup full-protocol scan (critical)

- `crates/leas/src/state.rs:943` calls `db.reband_all()` on every startup.
- `crates/leas-db/src/endpoint_rank.rs:1489-1499` runs `rebuild_all_states`
  then `backfill_all` unconditionally.
- `crates/leas-db/src/endpoint_rank.rs:1586` calls `protocol_weights`;
  `:1696-1704` executes `Protocol::all().exec(conn)`, materializing every
  protocol row then using only `weight_of_protocol` (`:447-453`).
- Measured effect: §1.2. Only **5,600 / 108,136** protocols are referenced by
  `profile_stats`; unreferenced rows are read and discarded.
- `crates/leas-db/src/schema/rekey.rs:761` repeats the same whole-table
  `protocol_weights` call in `merge_collisions`, despite
  `protocol_weights_for(ids)` existing at `endpoint_rank.rs:1711` for that
  purpose.

#### F2 — One-time whole-table config scans (high transient peak)

- `crates/leas-db/src/database.rs:1674-1680`: `protocols_for_capability` reads
  `Protocol::all().include(Protocol::fields().config())` into one `Vec` —
  every protocol with decoded config. Marker-gated, so skipped while the
  revision matches, but a revision bump loads all 108k configs at once.
- `crates/leas-db/src/database.rs:645-680`: `purge_shapes_once` selects all
  live link configs into one result and decodes them in a loop.
- Schema rekey migrations load all protocol rows for re-keying; same
  whole-table peak class. The full rekey identity reload/global collision
  grouping remains a separate deferred follow-up because it must run in one
  transaction over the whole table; only its collision weight lookup uses the
  narrow `protocol_weights_for` path in T1.

#### F3 — Global transport pools lack cap and independent cleanup (high resident)

- `crates/leas-native/src/transport/xhttp.rs:180-215`: `XHTTP_POOL.entries` is
  a `Mutex<HashMap<String, XhttpEntry>>`; `pooled()` only `retain`s entries
  older than `XHTTP_POOL_IDLE` (16 s) when a **later** lease occurs. No cap,
  no background sweeper. A feed-wide xhttp+h2 probe touching many hosts within
  16 s can hold many live h2 connections; if no later `pooled()` call happens,
  stale entries remain until next use or exit.
- `crates/leas-native/src/protocol/wireguard/pool.rs:62-165`: `POOL` has no
  cap and `sweep()` is called only at the start of `device_for()`. Idle
  teardown is `IDLE_TEARDOWN = 300 s` (`:32`). Feed-wide probing of distinct
  WireGuard keys can retain `WgStack`/UDP sockets/resolvers for five minutes
  after the batch. Active flows are protected by `Arc::strong_count > 1`
  (`:154-159`, guard at `:158`).
- AnyTLS already has a reaper/cap; mux_pool has a sweeper; use those patterns.

#### F4 — Missing allocator boundaries after maintenance jobs (high resident)

`job_boundary` is called only at:

- ping batch: `crates/leas/src/ops/ping.rs:2045`
- import: `crates/leas/src/ops/stream_import.rs:414`
- batch end: `crates/leas/src/ops/events.rs:1356`
- exit: `crates/leas/src/main.rs:319`

`CompactFinished` and `MaintenanceDone`/`DnsRetryTargets`
(`crates/leas/src/ops/events.rs:838-876`) drop the whole-table compaction plan
and retry-target Vec without a `job_boundary`. The transient stays resident in
mimalloc until the next batch or exit — same retention class as F1. Note
`mi_collect` is per-thread: a boundary placed only in the UI handler does not
return the producing worker's pages; put it in the spawned task where the
large structures are dropped, or document the residual for cross-task Vecs.

#### F5 — Data-plane per-write/per-packet allocations (high churn)

- `crates/leas-native/src/transport/grpc.rs:64-75,382`: `encode_frame`
  allocates a new `BytesMut`/`Bytes` and copies every `poll_write` chunk
  (up to 16 KiB).
- `crates/leas-native/src/protocol/anytls/session.rs:660-670`: every stream
  write allocates `Vec::with_capacity(HEADER_LEN + chunk)` for the PSH frame;
  `:516-523` clones the writer sender under a `std::sync::Mutex` per write.
- `crates/leas-native/src/protocol/wireguard/stack/net.rs:217`: `TxTokenImpl`
  allocates `vec![0u8; len]` per outbound packet; `:419,440,545` copy packets
  with `to_vec()`. `stack/flow.rs:170,290,373` copy every write into a
  `Command` (`data.to_vec()`).
- `crates/leas-native/src/transport/sbox/smux.rs:49-59` and `yamux.rs:66-76`:
  `encode_frame` allocates a `Vec` per stream write; writer queues are
  `mpsc::unbounded_channel::<Vec<u8>>` (`smux.rs:253`, `yamux.rs:326`).
  Payload byte caps (`Inflight`/`Bucket`) bound data frames, but zero-length
  control frames bypass payload accounting and can queue behind a stalled
  writer.
- `crates/leas-native/src/transport/sbox/udp.rs:50,91,163`: every sbox UDP
  send allocates a frame `Vec`; `recv_frame` allocates payload per datagram.
- `crates/leas-native/src/transport/sbox/padding.rs:51`: `PaddingConn::new`
  reserves `4 + 65535 + PAD_MAX` (~66 KiB) per sbox carrier up front; only the
  first `FIRST_PADDINGS` frames are padded. Arithmetic inference: 66 KiB ×
  active sbox carriers.
- Already zero-copy/accepted: Hysteria2 unfragmented datagrams
  (`protocol/hysteria2/udp.rs:278-285`); only fragmented reassembly copies
  (`:151-160`). Do not reopen.
- `crates/leas-native/src/transport/mux.rs:99-141` frame pool is bounded
  (64 buffers, max 64 KiB capacity each); only its lock is changed in T5 unless
  a measured carrier count justifies lowering the cap.

#### F6 — Per-result weight HashMap allocation (medium churn)

`crates/leas-db/src/models_toasty.rs:1033-1055,1100`: `link_weights()` builds a
`HashMap<ProtocolId, ConfigWeight>` per call; `sort_links_by_test_priority` and
`best_test_priority_key` call it. Measured: 1 alloc / 84 B per call (3 links).
Callers on each settled result: `crates/leas/src/ops/events.rs:1242,1688`.
`representative_link_index` (`models_toasty.rs:1129-1145`) already demonstrates
the allocation-free lookup.

#### F7 — Lock contention / primitive choice (measured code sites)

`parking_lot` is already a workspace dependency (`Cargo.toml:184`) and used by
`leas-native`, `leas-route`, `leas-tls`, `leas`. Remaining hot `std::sync`
locks and lock-free candidates:

| Site | Lock | Contract / fix |
| --- | --- | --- |
| `crates/leas/src/ops/db_monitor.rs:200,208` | `std::sync::Mutex<Registry>` | Always-on per-physical-query fold (`main.rs:567-596`); switch to `parking_lot::Mutex` or sharded/atomic stats. |
| `crates/leas/src/ops/db_monitor.rs:314,322` | per-query `String` copy in `QueryVisitor` | Copies `db.statement` every query although only slowest sample is retained; capture only when needed/hash or bounded copy. |
| `crates/leas-tls/src/fingerprints/resolve.rs:29,247-259` | `Mutex<HashMap<&str, Arc<ClientHelloSpec>>>` | Locked on every TLS connect; per-row `OnceLock<Arc<...>>` gives lock-free reads, or `parking_lot::RwLock`. |
| `crates/leas-tls/src/handshake/resume.rs:35,39,61` | `Mutex<Vec<CachedTicket>>` | Per-connect `take`/`store`; `parking_lot::Mutex`/`RwLock`; bounded 32 entries. |
| `crates/leas-tls/src/hello/mod.rs:75,95-101` | `Mutex<Vec<u8>>` in `RecordingRng` | Locked every `SecureRandom::fill` during hello build; `recorded()` clones. Use `parking_lot::Mutex` + preallocated log, or local recorder if trait bounds allow. |
| `crates/leas-native/src/protocol/mod.rs:97-124` | `Mutex<AuthAck>` | Payload-free enum; replace with `AtomicU8` + CAS loop preserving sticky `Ok`; lock-free. |
| `crates/leas-native/src/transport/mux.rs:99-141` | `Mutex<Vec<BytesMut>>` | Per-frame take/recycle; `parking_lot::Mutex`. |
| `crates/leas-native/src/transport/mux.rs:600,823,869` | `Mutex<HashMap<u16, Sender>>` | Lookup per inbound frame; `parking_lot::RwLock` read path or `parking_lot::Mutex`; no lock held across `.await` (already clones sender out). |
| `crates/leas-native/src/transport/quic.rs:368-377` | `Mutex<TlsCache>` | Per QUIC dial; `parking_lot::RwLock`/lock-free once entries. |
| `crates/leas-native/src/transport/xhttp.rs:180-215` | `Mutex<HashMap>` | Per h2 connect + `retain`; add cap/sweeper (F3) and `parking_lot::RwLock`; `pool_key` allocates `String` at `:190-196`. |
| `crates/leas-native/src/protocol/anytls/session.rs:54,71,73,516-523` | `RwLock` padding, `Mutex` writer/last_used | `parking_lot`, `OnceLock`/ArcSwap for immutable writer, atomic `last_used`; per-write frame Vec in F5. |
| `crates/leas-native/src/transport/sbox/smux.rs:181,231`; `yamux.rs:265,311` | `Mutex<Bucket/Inflight/streams>` | Per-write/frame; `parking_lot` + atomic counters/`Notify`; bound control channels (F5). |
| `crates/leas-native/src/protocol/wireguard/stack/net.rs:186,215-225` | `Mutex<VecDeque<Vec<u8>>>` | Per outbound IP packet; `parking_lot` + buffer pool (F5). |
| `crates/leas-native/src/inbound/mod.rs:72,123-175` | `Mutex<HashMap<IpAddr, ...>>` | Accept/auth path; `parking_lot` or sharded map. |
| `crates/leas/src/main.rs:25,224-232` | `Mutex<File>` | Per log event when file logging enabled; `parking_lot` or writer task. |
| `crates/leas/src/state.rs:114-137` | heartbeat `Mutex`/`RwLock` state | Lower frequency; `parking_lot` only if profile shows contention. |

#### F8 — Lower-priority residual churn

- `crates/leas-config/src/import_export.rs:449-468`: `normalize_remark`
  allocates `out`, trims, then `trimmed.to_string()` clones; return the trimmed
  owned buffer by in-place truncation/drain.
- `crates/leas-proto/src/proto_spec/endpoint.rs:42-48`: `EndpointEssentials::new`
  wraps a single port in `vec![port]`; `state.rs:694-700` clones `ports` in
  `endpoint_from_essentials`. Keep model `Vec<u16>`, but accept owned/moved
  ports in the import construction path where possible.
- `crates/leas/src/main.rs:240-243`: `TuiLogLayer` clones `message` and
  allocates `level`/`target` per persisted event; let one consumer take
  ownership where possible.
- `crates/leas/src/ops/compact.rs:140-155`: full Compact loads a distilled
  `Vec<CompactRow>` for every resolved endpoint; page planner later if Compact
  RSS matters.
- UI per-frame churn remains: `ui/sources.rs:241` (`SourceRow` Vec + name
  clones at `:114`), `ui/logs.rs:208,272` (`LogRow` Vec),
  `ui/details.rs:158,203,441` (`Vec<Line>`), `ui/tasks.rs:92,120`
  (`format!`), `status_bar.rs:218-246` (`format!`).

### 1.5 Known-bounded / do-not-reopen

- Process allocator tuning and Linux THP init constructor (`alloc.rs`), relay
  buffer pool (`inbound/outbound.rs:293`), shared QUIC endpoints
  (`transport/quic.rs:433`), static WebPKI roots, mux metadata stack buffer,
  SS UDP stripped-prefix reuse, Hysteria2 unfragmented fast path, bounded
  `FramePool` (64 buffers), 8,192-entry `sni_whitelist_memo` clear
  (`ui/profiles.rs:1272-1277`), 100k `endpoint_info` trim
  (`ops/events.rs:1665`). Reopen only with new measurements.

## 2. Proposed decisions (reviewer must confirm)

| # | Decision | Why |
| --- | --- | --- |
| D1 | Start with F1 (startup protocol weight projection) and F2 (bounded one-time scans); defer parser/UI micro-sites to a follow-up | Highest measured peak/resident impact; smallest behavior surface. |
| D2 | Keep startup `reband_all` semantics for the first slice; do not add a skip/staleness shortcut until the full-protocol read is removed and re-measured | Blocking reband entirely could change time-based demotion behavior; correctness first. |
| D3 | No schema/config/wire changes; `Protocol.weight` formula and `KEY_INPUTS_VERSION` stay unchanged | Weight/rank ordering is a durable contract (ordering law/ADR 0003). |
| D4 | Bound `XHTTP_POOL` and WireGuard `POOL` with explicit caps, idle expiry, and cleanup that does not require a later lease; active sessions/devices must never be evicted | Burst-created connections/devices can otherwise retain memory indefinitely/5 minutes. |
| D5 | Add `job_boundary` in the producing maintenance task after dropping large structures; for cross-task `DnsRetryTargets` record the per-thread limitation or stream targets in chunks | Allocator `mi_collect` is per-thread; UI-thread boundary alone does not return worker pages. |
| D6 | Convert only measured hot/contended std locks to `parking_lot`; use lock-free atomics for payload-free `AuthAck`; no new dependency | `parking_lot` already in workspace; avoid broad poison-semantics churn. |
| D7 | Reuse reusable/bounded buffers in gRPC, AnyTLS, sbox and WireGuard hot data paths; preserve exact framing, backpressure, cancellation and active-session semantics | Allocation per write/packet is the residual hot churn after startup fixes. |
| D8 | Remove per-result `link_weights` HashMap allocation using the direct lookup pattern of `representative_link_index` | Measured 1 alloc/84 B per settled result; low risk. |
| D9 | Verification uses same-sandbox before/after memtrace + plain RSS, plus targeted crate tests and `just hotpath`; no full local suite by default (AGENTS policy) | Keeps evidence comparable and avoids CI-owned suite cost locally. |

## 3. Change Necessity

Docs/config cannot remove whole-table protocol scans, allocator retention after
jobs, or per-write allocations. Minimum code boundary spans existing crates:

- `crates/leas-db`: `endpoint_rank.rs` (protocol weight projection/callers),
  `database.rs` (chunked capability/purge scans), `schema/rekey.rs` (narrow
  weights in collision merge).
- `crates/leas-native`: transport pool bounds/sweepers (`xhttp.rs`,
  `protocol/wireguard/pool.rs`), lock conversions, data-plane buffer reuse
  (`grpc.rs`, `protocol/anytls/session.rs`, `transport/sbox/{smux,yamux,udp,padding}.rs`,
  `protocol/wireguard/stack/{net,flow}.rs`).
- `crates/leas-tls`: spec/resume/hello lock conversions.
- `crates/leas`: maintenance boundaries (`ops/compact.rs`,
  `ops/events.rs`), db monitor lock/statement capture (`ops/db_monitor.rs`),
  inbound/WG lock conversions (`inbound/mod.rs`, `state.rs` heartbeat).
- `crates/leas-db/src/models_toasty.rs`: allocation-free link sorting key.

No new crate, no breaking public API, no schema/config format change, no new
dependency (`parking_lot` already present). An additive paged DB accessor
(`protocols_for_capability_page`) and its `crates/leas/src/ops/capability.rs`
caller migration are allowed for T2; the existing public
`protocols_for_capability` remains as a compatibility wrapper (not used by the
boot path). Parser/UI residual work is tracked separately (T8).

## 4. Consistency invariants (non-negotiable)

1. **Protocol weight equivalence.** The narrow projection must produce exactly
   the same `ConfigWeight` as `weight_of_protocol` for every referenced
   protocol, including `http_upgrade`/`x_http` DB labels and missing rows
   (`ZERO_WEIGHT`); `WEIGHT_VERSION`/order law unchanged.
2. **Derived tables remain rebuildable.** Rank/link-state changes stay
   post-commit/chunked as today; no new cached authority.
3. **No schema or marker regression.** One-time scans keep marker keys and
   versions; chunking does not advance a marker before all chunks complete;
   failure leaves marker stale for retry.
4. **Pool identity and liveness.** Pool keys unchanged; eviction must never cut
   an active session/device (XHTTP: hyper sender clone held by session;
   WireGuard: `Arc`/flow guard). Idle expiry/cap only removes unreferenced
   entries.
5. **Framing/backpressure preserved.** Data-plane buffer reuse must emit
   byte-identical frames, preserve stream/datagram boundaries, cancellation
   safety, and bounded-memory behavior. Bounding sbox control queues must not
   deadlock reader/writer or silently drop protocol-required control frames;
   choose and test backpressure/close semantics.
6. **Allocator boundaries are non-semantic.** `job_boundary` runs only after
   large values are dropped, never while borrowed; correctness must not depend
   on it. `mi_collect` per-thread limitation must be documented in code where
   a boundary cannot release the producing thread.
7. **Lock discipline.** No lock held across `.await` (unless existing contract
   explicitly permits and is unchanged); no lock-order inversion; lock-free
   atomics preserve sticky `Ok` semantics for `AuthAck`; parking_lot has no
   poisoning, so existing poison fallbacks are removed deliberately with tests
   for panic behavior where relevant.
8. **Security boundaries.** Do not move `protocols.config`/bind values into
   persisted logs; pooled data-plane buffers must not leak previous connection
   payloads across connections (clear/zero where sensitive or keep pools
   per-connection); preserve `#![forbid(unsafe_code)]` crates and `zeroize`
   features.

## 5. Architecture and owners

| Unit | Owner | Change |
| --- | --- | --- |
| Protocol weight projection | `crates/leas-db/src/endpoint_rank.rs` | `protocol_weights` reads only referenced protocol discriminator columns; `backfill_all` uses it; `protocol_weights_for` remains for merge/rekey. |
| Whole-table migration scans | `crates/leas-db/src/database.rs`, `crates/leas/src/ops/capability.rs`, `schema/rekey.rs` | Add paged `protocols_for_capability_page` and migrate capability caller; retain public `protocols_for_capability` as a compatibility wrapper; keyset/page chunks for capability/purge scans; collision merge uses bounded `protocol_weights_for`; preserve markers. Full rekey config reload remains deferred. |
| Global transport pools | `crates/leas-native/src/transport/xhttp.rs`, `protocol/wireguard/pool.rs` | Cap + idle sweep + explicit drain/batch-end hook if needed; reuse mux_pool/anytls patterns. |
| Maintenance boundaries | `crates/leas/src/ops/compact.rs`, `ops/events.rs` | `job_boundary` after drop in producer task; DNS retry handling/boundary. |
| Lock conversion | `crates/leas/src/ops/db_monitor.rs`, `main.rs`; `leas-tls` spec/resume/hello; `leas-native` mux/quic/anytls/sbox/WG/inbound; `protocol/mod.rs` | `parking_lot` hot locks; `AuthAckSlot` atomic; remove per-query statement copy. |
| Data-plane buffers | `leas-native` `transport/grpc.rs`, `protocol/anytls/session.rs`, `transport/sbox/*`, `protocol/wireguard/stack/*` | Reusable bounded buffers/pools; vectored sbox UDP write; bound smux/yamux control queues; preserve framing. |
| Link sort key | `crates/leas-db/src/models_toasty.rs` | Allocation-free weight lookup in sort/best-key paths. |
| Measurement/guards | `crates/leas-db`/`leas-native` tests, perf-lab, docs research | Regression tests for equivalence/bounds; memtrace/Sandbox recipe in evidence. |

## 6. Tasks (ranked: impact × safety)

### T0 — Guard baseline and semantic tests (no production behavior)

- **Where:** existing unit/integration tests for `endpoint_rank`, `rekey`,
  `Database`, `xhttp`, `wireguard`, `anytls`, `sbox`, `tls`; optionally a
  documented perf-lab/memtrace recipe.
- **Deliverable:** permanent semantic tests before T1/T3/T5/T7 changes; keep
  temporary counting probes out of the tree. Record exact sandbox recipe in the
  final evidence note (no new CI job required).
- **Exit:** baseline characterization/oracle tests pass on the pre-change tree
  (protocol-discriminator parity, rank/rekey behavior, existing AuthAck
  semantics); each implementation task adds its own discriminating
  failing-before assertion with the change. Baseline numbers retained in §1.

### T1 — Startup protocol weight projection (critical, highest priority)

- **Where:** `crates/leas-db/src/endpoint_rank.rs:1586,1696-1704`;
  `crates/leas-db/src/schema/rekey.rs:761`; callers of `protocol_weights`.
- **Change:** query only protocols referenced by `profile_stats` (e.g. select
  distinct referenced protocol ids, chunk ≤400 ids, fetch only
  `id/transport/security/sni/fp`; or a server-side join projection) and build
  the map through existing `weight_from_discriminators` (`:470`). Do not select
  `config`. `protocol_weights_for` uses the same chunked discriminator-only
  projection; `merge_collisions` calls it for involved survivor ids.
- **Consistency:** invariant 1; no call to `Protocol::all()` in
  `backfill_all`/`merge_collisions`; missing protocol remains `ZERO_WEIGHT`;
  no lock/transaction scope change.
- **Verification:** unit fixture with referenced + unreferenced protocols and
  every transport/security spelling (`x_http`, `http_upgrade`, tls/reality,
  sni/fp); existing rank/backfill/rekey tests; memtrace same sandbox:
  target `onlyproto` peak live ≤ 20 MiB and idle RSS ≤ 100 MiB (baseline
  236 MB live / 324.9 MiB RSS) and `small18` peak live ≤ 60 MiB, RSS ≤ 120 MiB
  (baseline 237.7 MB live / 308.4 MiB RSS). Thresholds proposed (open decision 1).

### T2 — Chunk one-time whole-table capability/purge scans (high transient)

- **Where:** `crates/leas-db/src/database.rs:1674-1680` (`protocols_for_capability`),
  `database.rs:645-680` (`purge_shapes_once`), caller
  `crates/leas/src/ops/capability.rs:42-80`; add
  `Database::protocols_for_capability_page(after: Option<ProtocolId>, limit: usize)`
  returning one keyset page (config included for that page only) and migrate
  the caller to loop pages, apply verdicts per page, and stamp
  `capability_sweep_revision` only after all pages complete. Retain the
  existing public `protocols_for_capability` as a compatibility wrapper that
  collects pages for external callers; the boot path uses the paged API.
- **Change:** keyset/page by protocol id/endpoint id; decode/apply per chunk;
  keep marker commit after final chunk; preserve exact verdicts and failure
  retry semantics. Avoid holding one `Vec` of all rows/configs. Preserve
  `invalid_shapes_purged`/`deprecated_flows_purged` markers and predicates.
- **Deferred/dependency:** full schema rekey identity reload/global collision
  grouping stays out of T2 (one transaction, global grouping; separate
  follow-up). Only collision weight lookup is narrowed by T1.
- **Verification:** marker-gated tests with small fixtures; ensure stale marker
  retries after simulated mid-scan failure; `PROTOCOL_CAPABILITY` verdict
  fixtures match before/after; memory bounded by chunk size; caller migration
  keeps post-commit state refresh and progress reporting.

### T3 — Bound global transport pools (high resident)

- **Where:** `crates/leas-native/src/transport/xhttp.rs:180-215`;
  `crates/leas-native/src/protocol/wireguard/pool.rs:62-165`.
- **Change:** add explicit entry caps and idle sweeper/cleanup that runs
  independent of a new lease (tokio background task or batch-end/drain hook);
  evict expired entries; when over cap evict least-recently-used idle entries;
  never evict active sessions/devices. For XHTTP avoid `format!` key per lease
  where practical (`pool_key` `:190`).
- **Verification:** pool unit tests: cap enforced after >N entries; idle entry
  removed by sweeper; active XHTTP sender clone/WG flow keeps entry; different
  identity keys never alias; existing mux/anytls pool tests pass.

### T4 — Maintenance allocator boundaries (high resident)

- **Where:** `crates/leas/src/ops/compact.rs` task end; `ops/events.rs:838-876`;
  `api` `job_boundary` sites (`ping.rs:2045`, `stream_import.rs:414`,
  `events.rs:1356`, `main.rs:319`).
- **Change:** call `job_boundary("compact")` in the spawned compaction task
  after plan/rows are dropped; add boundary for maintenance/DNS retry after
  target Vec drop; for cross-task `DnsRetryTargets` either stream/chunk targets
  or document that the boundary must run on the producing task where possible.
  Keep labels no-secret.
- **Verification:** repeated Compact/DNS-retry cycle RSS does not ratchet
  upward across 3 cycles; `job_boundary` call sites covered by source/behavior
  check; no UI state regression.

### T5 — Lock conversions and lock-free payload-free slots (medium/high performance)

- **Where:** F7 table; start with `db_monitor.rs:200/208` + statement capture
  `:314/322`, TLS caches (`fingerprints/resolve.rs`, `handshake/resume.rs`,
  `hello/mod.rs`), `AuthAckSlot` (`protocol/mod.rs:97-124`), mux
  (`transport/mux.rs`), anytls (`anytls/session.rs`), sbox (`smux/yamux`),
  WireGuard stack (`stack/net.rs`), inbound auth throttle
  (`inbound/mod.rs:72`), `main.rs:25` log file lock.
- **Change:** replace hot `std::sync` locks with `parking_lot::Mutex`/`RwLock`
  (already dependency); use `AtomicU8` + CAS for sticky `AuthAck`; use
  `OnceLock`/atomic timestamps for immutable anytls writer/`last_used`;
  preserve no-lock-across-await and poison behavior where observable.
  `db_monitor` visitor stops per-query statement String copy when unnecessary.
- **Verification:** existing concurrency tests + new sticky/concurrent
  `AuthAck` test (many threads, `Ok` never downgrades), caches return same
  specs/tickets, no deadlock in stress test; no new dependency; clippy clean.

### T6 — Data-plane buffer reuse and bounded framing (churn/peak)

Split by risk (open decision 4):

- **T6a (lower risk):** gRPC write scratch/pool (`transport/grpc.rs:64,382`),
  AnyTLS per-write frame buffer pool (`protocol/anytls/session.rs:660-670`),
  sbox UDP vectored write/reusable receive (`transport/sbox/udp.rs:50,91,163`),
  lazy PaddingConn allocation (`padding.rs:51`), sbox smux/yamux bounded
  control queues + reusable frame encoding (`smux.rs:49,253`,
  `yamux.rs:66,326`).
- **T6b (higher risk):** WireGuard stack packet buffers/pools
  (`protocol/wireguard/stack/net.rs:217,419,440,545`;
  `stack/flow.rs:170,290,373`), preserving packet ownership and no
  cross-connection payload leakage.
- **Consistency:** invariants 5/8; exact wire bytes, stream/datagram
  boundaries, cancellation safety, backpressure; buffer reuse must clear/avoid
  leaking previous connection data. Bounded sbox queues must have an explicit
  policy (backpressure/close) tested.
- **Verification:** existing protocol unit/oracle tests (sbox/anytls/WG/gRPC);
  new bounds tests for smux/yamux control queue and PaddingConn lazy capacity;
  allocation probe/perf-lab before/after for representative write/packet loops;
  no increase in `just hotpath` counts.

### T7 — Remove per-result weight HashMap allocation (medium churn)

- **Where:** `crates/leas-db/src/models_toasty.rs:1033-1055,1100`;
  callers `crates/leas/src/ops/events.rs:1242,1688`.
- **Change:** implement sort and best-key loops by direct per-link lookup
  (mirroring `representative_link_index` at `:1129-1145`); retain the public
  `link_weights()` helper for compatibility and tests, since removing it would
  break the public API and existing test callers.
- **Verification:** allocation probe (baseline 1 alloc/84 B per call → 0);
  ordering equivalence tests over all link tiers (real/fast/untested/failed,
  dns-unresolved, ties by protocol id).

### T8 — Deferred residual work (tracked, not first slice)

- `EndpointEssentials` single-port Vec/port clone (`endpoint.rs:42-48`,
  `state.rs:694-700`), `normalize_remark` trim clone
  (`import_export.rs:449-468`), `TuiLogLayer` ownership (`main.rs:240-243`),
  compact planner page/stream (`ops/compact.rs:140-155`), UI per-frame Vec/
  format churn (F8 sites). Measure before touching; split into separate spec if
  scope grows.

## 7. Compatibility boundary

- No schema change, `SCHEMA_VERSION` bump, or marker format change.
- No config file/settings change; pool caps/timers and chunk sizes are
  internal constants.
- No protocol wire/TLS/obfuscation change; all existing interoperability
  fixtures and e2e rows must pass unchanged.
- No change to ordering law, rank keys, purge reasons, write-behind windows,
  `retry_on_busy` budget, or one-writer invariant.
- No new external dependency; `parking_lot` already workspace-pinned. If a
  lockfile/hakari change occurs, regenerate `leas-hakari` via `mbx hakari
  generate` in the same change.
- No breaking public API change; additive paged capability accessor is
  allowed under T2 and its caller migrates; public
  `protocols_for_capability` and `link_weights()` remain as compatibility
  wrappers/helpers.
- `T1` changes only which columns are read for weight computation; the stored
  weight/rank output is byte-identical for every referenced protocol.

## 8. TDD route

Strict on semantic seams; light on constants/doc/format-only work:

| Test | Type | Proves |
| --- | --- | --- |
| `protocol_weights_projection_matches_full_table` | DB unit/fixture | Exact weight for all referenced protocol discriminator forms; unreferenced rows excluded; missing → ZERO_WEIGHT |
| `backfill_all_and_rekey_use_bounded_weights` | DB integration | `backfill_all`/collision merge preserve rank outcomes without full-table weight read |
| `capability_and_purge_scans_chunk_and_retry` | DB marker tests | Chunked scans preserve verdicts; failed scan leaves marker retryable |
| `xhttp_pool_caps_and_sweeps_idle` / `wg_pool_caps_and_sweeps_idle` | unit | Cap/idle expiry; active sender/device retained; no identity alias |
| `maintenance_drop_then_job_boundary` | unit/perf-lab | Boundary invoked in producer path after large value drop; no semantic dependency |
| `auth_ack_slot_sticky_ok_is_lock_free` | unit + threads | `Ok` never downgrades; concurrent set/get safe |
| `tls_cache_locks_do_not_change_results` | unit | Spec/ticket/resume behavior unchanged across conversions |
| `link_sort_best_key_matches_map_oracle` | unit `#[rstest]` | Allocation-free path matches old comparator over tier/tie matrix |
| `sbox_control_queue_bounded` | unit | Overload policy preserves no-deadlock/backpressure contract |
| `datagram_and_frame_bytes_unchanged` | unit/existing protocol tests | Buffer reuse emits identical frames; cancellation safe |
| `wg_packet_pool_isolates_payloads` | unit/perf-lab | No stale payload cross-connection; allocation count drops |
| `compact_cycles_do_not_ratchet_rss` | perf-lab/manual memtrace | Boundary placement returns freed pages where possible |

## 9. Verification

Per-slice minimal verification (AGENTS workflow):

1. Targeted tests: `mbx nextest run -p <crate> <filter>` for changed crate and
   callers whose output/semantics changed; DB tests for `leas-db`, native tests
   for pool/data-plane, TLS tests for caches, app tests for maintenance/locks.
2. Static gate: `mbx fmt`; `mbx clippy --workspace --exclude leas-oracles
   --all-targets --all-features -- -D warnings` (note AGENTS trap: package-only
   clippy can skip linting when compile fails).
3. Allocation gate: `just hotpath` where covered; new perf-lab/probe numbers
   recorded for T1/T6/T7; no test-only probes left in `crates/*/tests/`.
4. Memory acceptance on copied sandbox (`small18`, `onlyproto`, `fresh18`):
   run same memtrace recipe (`LEAS_MEM_TRACE_FOLD=live`, `ROWS=symbol`) and
   plain release RSS sampling; compare peak live/alloc totals and settled RSS;
   label attribution limits.
5. CI is full-suite authority after push (`just ci-watch`); no full local
   suite unless user asks/CI unavailable.
6. Optional `leas-oracles` targeted rows for changed data-plane paths; state
   explicitly if oracle crate not run.

## 10. Acceptance criteria (observable)

1. `onlyproto` sandbox (108k protocols, 0 endpoints/profile_stats, current
   markers): startup peak live heap ≤ 20 MiB and idle RSS ≤ 100 MiB (baseline
   237.7 MB / 324.9 MiB); `small18`: peak live ≤ 60 MiB and settled RSS ≤ 120
   MiB (baseline 237.7 MB / 308.4 MiB). Proposed thresholds; both measured on
   same hardware/sandbox with same binary features.
2. No `Protocol::all()` call remains on `reband_all` → `backfill_all` →
   `protocol_weights`/`merge_collisions`; protocol weight map equals the
   full-table oracle for all referenced fixture protocols; unreferenced
   protocols do not affect results.
3. Capability/purge marker bumps process bounded chunks through
   `protocols_for_capability_page`/`purge_shapes_once`; no single `Vec` of all
   protocol configs is materialized by the boot path; failure retries preserve
   existing verdicts. Rekey collision weights use the bounded, chunked
   discriminator-only `protocol_weights_for`; the full rekey identity
   reload/global collision grouping is explicitly deferred.
4. `XHTTP_POOL` and WireGuard `POOL` enforce entry caps and idle expiry without
   requiring a new lease; active entries survive; no routing/identity change.
5. Compact and DNS-retry jobs execute their allocator boundary in the
   producing task where structures drop; repeated cycles do not ratchet RSS;
   per-thread limitation documented where cross-task.
6. Hot lock conversions preserve all behavior; `AuthAckSlot` is lock-free and
   sticky `Ok`; no lock held across `.await`; existing concurrency tests pass.
7. Reusable data-plane buffers emit identical wire bytes/frames; bounded sbox
   control queues have a tested no-deadlock policy; per-write/per-packet
   allocation counts drop in probes; WireGuard/other tunnel tests pass.
8. `EndpointRow` sort/best-key paths are allocation-free; comparator matches
   oracle over all tiers/ties.
9. No schema, config, wire, rank-law, or security-boundary regression; targeted
   tests/clippy/fmt/CI green.

## 11. Risks and retirement

- **Baseline representativeness.** `small18`/`onlyproto` retain 108k protocols
  after endpoints trim; real feeds may have fewer protocols. Measure same DB
  copy before/after; do not assume absolute RSS savings on every profile. If
  other startup work dominates after T1, record residual and revisit reband.
- **Weight query cost.** A referenced-id query must chunk (`IN (…)` ≤400 like
  existing patterns) or use a server-side join; avoid reintroducing a huge
  bind list or per-row query. Benchmark query time on the copied DB.
- **`reband_all` semantics.** T1 leaves time-based demotion unchanged; adding a
  skip/staleness fast path is a separate behavior decision and requires tests
  for TTL change, downtime aging, and purged re-import (ADR 0006).
- **Pool caps reduce reuse.** Too-small XHTTP/WG caps can increase dials/latency;
  cap values are tunable constants with tests; active sessions must survive.
  Background sweepers need cancellation/ownership on shutdown.
- **Lock conversions.** `parking_lot` does not poison; existing poison fallback
  behavior changes if a panic occurs while locked. Use only where behavior is
  equivalent or tests cover it; never hold lock across await.
- **Data-plane reuse.** Pooled buffers can retain plaintext across connections;
  clear/zero or scope pools per connection. Framing/cancellation bugs are
  security-sensitive; require wire-byte tests and oracle rows for changed
  paths. gRPC/h2 `Bytes` ownership may require a pool of `BytesMut` or custom
  `Buf`; keep fallback if API forces allocation.
- **`mi_collect` per-thread.** A boundary on the UI thread cannot reclaim a
  worker's pages; place boundary where heavy allocations die or document
  residual. Do not add boundaries on hot paths.
- **Retirement:** each task is independently revertible; diagnostics/measurement
  docs remain useful. Never "fix" memory by dropping active flows, weakening
  caps, ignoring backpressure, or widening silent drops.

## 12. Out of scope

- Parser/UI micro-optimization first slice; compact planner redesign; new
  allocation-tracking CI infrastructure.
- Replacing mimalloc/turso, changing THP/purge policy, or tweaking allocator
  env knobs.
- Schema migrations, pool feature flags/settings UI, protocol wire changes.
- Broad lock-free redesign of async runtimes/hyper/tokio.

## 13. Open decisions for reviewer

1. **Acceptance thresholds:** accept proposed `onlyproto` ≤20 MiB peak/≤100 MiB
   RSS and `small18` ≤60 MiB peak/≤120 MiB RSS, or choose relative targets
   (e.g. ≥80% peak reduction / within 2× fresh RSS)? Recommendation: accept
   absolute targets for the fixed sandbox and require same-hardware A/B.
2. **Startup `reband_all` scope:** keep full startup reband with only protocol
   weight narrowing (recommended first), or also add TTL/weight-version skip /
   incremental reband now? Recommendation: defer skip until T1 measurement and
   dedicated semantic tests.
3. **Pool cap/sweeper values:** proposed XHTTP cap 64 entries / idle 16 s;
   WireGuard cap 32 devices / idle 300 s; sweeper cadence 60 s (or batch-end
   drain). Recommendation: use existing mux_pool/anytls patterns; confirm values.
4. **T6 split:** land T6a (gRPC/AnyTLS/sbox) before T6b (WireGuard packet pool)
   as separate changes, or one combined slice? Recommendation: split; WireGuard
   ownership/cancellation risk is higher.
5. **Lock conversion scope:** convert all F7 hot locks in T5, or only
   `db_monitor` + TLS caches + mux/WG/anytls/sbox + `AuthAckSlot` first?
   Recommendation: measured hot list first; `state.rs` heartbeat locks only with
   profile evidence.
6. **Maintenance boundary placement:** producer task only (recommended), or also
   add UI-thread boundary for `DnsRetryTargets` with documented per-thread
   limitation? Recommendation: producer task where possible; stream/chunk DNS
   retry if Vec peak matters.
7. **Deferred residual scope:** keep T8 out of this spec's implementation, or
   include parser/UI micro-sites in same landing? Recommendation: separate
   follow-up after T1/T3/T4/T5/T6/T7.
8. **Permanent perf-lab vs manual evidence:** add permanent perf-lab arms for
   allocation-sensitive paths, or rely on unit semantic tests + documented
   memtrace recipe + `just hotpath`? Recommendation: unit tests mandatory;
   manual/ignored perf-lab only where a regression is likely and a deterministic
   assertion is impossible.

## 14. ADR signals

Recommended once approved: **ADR 0022** (next free) recording durable
ownership/contract decisions:

- startup/link-weight projection may read only protocol discriminator columns
  for referenced protocols; derived rank tables remain rebuildable;
- global transport pools (`XHTTP_POOL`, WireGuard `POOL`, mux pool) carry an
  explicit cap + idle/sweeper contract with active-handle preservation;
- maintenance jobs that allocate whole-table plans end with an allocator
  boundary in the task that drops them (per-thread `mi_collect` contract);
- hot lock policy: `parking_lot` for hot mutex/RwLock; atomics for
  payload-free shared enums (`AuthAckSlot`).
