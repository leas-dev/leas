# MVCC path: optimization experiments for `leas-db`

Experiments, 2026-12-08. Follow-up to
`2026-12-08-mvcc-vs-wal-workload-fit.md`. Question: given the measured MVCC
cost, which architectural or data-flow changes could make the MVCC path pay?

All experiments ran on `turso v0.9.0-pre.8`, release, system allocator, this
machine. The harness changes were temporary and reverted; no production code
changed. One run per arm unless stated.

## 0. Answer first

1. **Do not move single-writer transactions to `BEGIN IMMEDIATE`/`DEFERRED`.**
   On the real lab schema, both are slower than `BEGIN CONCURRENT`
   (1.91–1.93 s vs 1.68 s for a 20k-row import).
2. **The current import window is wrong for MVCC.** Production flushes ~4,000
   links per transaction; MVCC at 4,000 rows costs 2.08 s against 1.68 s at 400
   rows and 1.00 s for WAL at 4,000.
3. **GC/checkpoint tuning is not a proven lever.** Disabling inline GC showed
   ~12 % better at 4,000-row windows but ~7 % worse at 400-row windows — one run
   each, unresolved, and not a permanent setting. The measured import never
   crossed the 4.12 MB checkpoint threshold.
4. **Concurrency is the lever.** The engine scales almost linearly with
   disjoint MVCC writers. On the real `profile_stats` + `endpoint_rank` schema,
   4-writer MVCC vs 4-writer WAL at batch 32 was **5.3×** (40 ms vs 213 ms for
   1,024 patches), and 16-writer MVCC vs 16-writer WAL at batch 16 was
   **15.7×** (104 ms vs 1.63 s). The current single gate runs the 1-writer shape,
   where the two modes are at parity (32.8 ms vs 34.0 ms for 256 patches);
   against that baseline a 4-shard MVCC path is expected to gain ~3.4× by
   throughput, not 5.3×. A driver-level measurement is still required.
5. **Sharding closes the import gap too, at a memory price.** 8 disjoint MVCC
   import writers: 870 ms vs 806 ms for WAL single-writer and 1.23 s for WAL
   8-writer — but peak RSS 202 MiB vs 35 MiB. Not worth it for the desktop app
   unless the import must run in MVCC.
6. **Recommended next step:** keep WAL as the default; if MVCC is kept, shard
   the **link-patch write-behind** by `endpoint_id`, 4 shards, each with its own
   transaction and gate. Do not shard the import by default.

## 1. Method and limits

- **Real lab** (`turso09_lab`, modified temporarily): the existing
  endpoints + protocols + links import, with an env override for transaction
  width (`LEAS_LAB_TX_ROWS`; statement width stayed `BATCH` = 400) and an env
  switch for the driver transaction mode (`LEAS_PERF_TX_MODE`).
- **Micro-batch probe** (`micro_batch_mvcc_probe`, existing perf-lab): 8,192
  seeded endpoints, 16 hand-rolled concurrent writers, 256 updates/writer,
  batch 1–256, `profile_stats` + `endpoint_rank` refresh in-tx. This is the
  engine-concurrency upper bound, not the single-gated driver.
- **Sharded import probe** (temporary): the real import helper run from 1/2/4/8
  tokio tasks, each on its own connection and a disjoint id range.
- Peak RSS is `/proc/self/status VmHWM`, reset between arms via
  `/proc/self/clear_refs`; CPU is `/proc/self/stat` utime+stime.
- The lab import does not reproduce `endpoint_rank::refresh`; the micro probe
  does. The sharded import is therefore a lower bound on both modes.

## 2. Experiment A — transaction mode (real import, 20k rows, 400-row tx)

| Mode | Wall | CPU | Peak RSS |
|---|---:|---:|---:|
| WAL `BEGIN` | 1.13 s | 1 710 ms | 68 MiB |
| MVCC `BEGIN CONCURRENT` | **1.68 s** | 2 850 ms | 160 MiB |
| MVCC `BEGIN IMMEDIATE` | 1.93 s | 3 340 ms | 175 MiB |
| MVCC `BEGIN DEFERRED` | 1.91 s | 3 300 ms | 161 MiB |

Within-run variance is ~10 %, but both exclusive variants are consistently
above the concurrent arm. (WAL, IMMEDIATE and DEFERRED share one run; the
CONCURRENT row is the clean pre.8 run.) An exclusive transaction still pays
version storage and logical-log serialization; it only removes conflict work
that a single-writer run never performs anyway. **Rejected as an
optimization.**

## 3. Experiment B — transaction width (real import, 20k rows)

| Transaction width | WAL wall | MVCC wall | MVCC CPU | MVCC peak RSS |
|---|---:|---:|---:|---:|
| 32 rows | 1.47 s | 2.25 s | 3 600 ms | 148 MiB |
| 400 rows | 1.13 s | **1.68 s** | 2 850 ms | 160 MiB |
| 4 000 rows | **1.00 s** | 2.08 s | 3 410 ms | 157 MiB |

WAL improves monotonically with width. MVCC has a shallow optimum near 400:
narrow transactions pay commit/conflict/version-rewrite overhead 100× more
often; wide transactions hold more versions and log bytes per commit. The
production import runs at ~4,000 links/transaction (`IMPORT_FLUSH_BATCHES` 8 ×
`PERSIST_CHUNK` 500) and does not take the 32-row MVCC shrink, so it sits on the
wrong side of that optimum for MVCC.

## 4. Experiment C — inline GC disabled (real import)

`PRAGMA mvcc_gc_threshold = -1` before the burst:

| Width | Default MVCC | GC off |
|---|---:|---:|
| 400 | 1.68 s | 1.79 s |
| 4 000 | 2.08 s | 1.84 s |

The 4,000-row arm shows a ~12 % wall and ~7 % CPU win (2.08 → 1.84 s,
3 410 → 3 180 ms), while the 400-row arm gets ~7 % worse (1.68 → 1.79 s). The
RSS delta did not grow much (29 → 20 MiB) because the 40k-row seed had already
allocated most of the peak. One run each, opposite signs: this is an unresolved
result, not a proven win. It also cannot be a permanent setting — versions
accumulate without bound between checkpoints. **One repeat before treating it
as a temporary import-window knob; otherwise leave GC alone.** Inline GC is
bounded at 4 096 chains per commit and is not the dominant cost.

## 5. Experiment D — sharded import (fresh schema, 20k rows, tx 400)

Each writer owns a disjoint id range; one connection and one transaction at a
time per writer.

| Writers | WAL wall | WAL peak RSS | MVCC wall | MVCC peak RSS |
|---:|---:|---:|---:|---:|
| 1 | 0.81 s | 35 MiB | 1.48 s | 111 MiB |
| 2 | 0.94 s | 43 MiB | 1.15 s | 151 MiB |
| 4 | 1.01 s | 51 MiB | 0.95 s | 177 MiB |
| 8 | 1.23 s | 57 MiB | **0.87 s** | 202 MiB |

Sharding removes MVCC's import deficit: 8 writers roughly match WAL
single-writer (870 ms vs 806 ms) and beat WAL 8-writer by ~29 % (870 ms vs
1.23 s). The cost is 5.8× the peak RSS of WAL single-writer and ~2× the RSS of
MVCC single-writer. WAL does not scale with writers (its single-writer lock),
which is why its 8-writer arm is slower.

## 6. Experiment E — sharded link patches (existing micro probe)

`profile_stats` + `endpoint_rank` refresh, disjoint endpoint slices, hand-rolled
concurrent transactions. Wall covers `writers × 256` updates, so compare
throughput, not wall alone.

**16 writers, rank refresh in-tx**

| Batch | WAL wall | MVCC wall | MVCC speedup |
|---:|---:|---:|---:|
| 1 | 4.11 s | 2.16 s | 1.9× |
| 16 | 1.63 s | 0.104 s | 15.7× |
| 32 | 1.26 s | 0.093 s | 13.5× |
| 64 | 0.666 s | 0.084 s | 7.9× |
| 128 | 0.851 s | 0.074 s | 11.5× |
| 256 | 0.744 s | 0.070 s | 10.6× |

**Low writer counts, batch 32, rank refresh in-tx**

| Writers | Updates | WAL wall | MVCC wall | MVCC updates/s | WAL updates/s |
|---:|---:|---:|---:|---:|---:|
| 1 | 256 | 34.0 ms | 32.8 ms | 7.8 k/s | 7.5 k/s |
| 2 | 512 | 64.6 ms | 37.3 ms | 13.7 k/s | 7.9 k/s |
| 4 | 1,024 | 213.0 ms | 40.0 ms | **25.6 k/s** | 4.8 k/s |

At one writer the two modes are at parity for this patch shape; the gain comes
from overlapping writers. The current `WriteBehind` gate serializes them, so
production sees the 1-writer row, not the 4-writer row.

## 7. Ranked changes

### 7.1 Shard the link-patch write-behind under MVCC (recommended)

- **Only `LinkSpec` shards in v1.** `SourceSpec` rows are keyed by batch `seq`,
  not endpoint; routing a batch by endpoint would split one import window across
  shards and break the “endpoint with its link in one commit” invariant. The
  import driver stays single-driver and, per 7.2, stays on WAL.
- Route `LinkSpec` stages by `hash(endpoint_id) % N` into `N` independent
  `WriteBehind` instances, each with its own pending map, gate, flush task and
  transaction.
- `N = 4` first; measure `N = 8`. The micro probe shows the throughput still
  rising at 8–16, but memory and conflict risk rise too.
- Keys are `(protocol_id, endpoint_id, groups)`; sharding by endpoint keeps all
  patches for one link in one shard, so `coalesce` and per-key order are
  unchanged. `endpoint_rank::refresh` touches only that shard's endpoints, so
  ranking writes are disjoint too.
- **Atomicity is a product decision, not an implementation detail.** The current
  gate commits one 512-row window atomically. N shards commit independently, so
  a page reader can see a partially applied patch burst: per-key ordering is
  preserved, cross-key snapshot atomicity is not. The existing driver already
  exposes partial state across successive 32-row windows, but that is a weaker
  guarantee than one atomic window and must be accepted explicitly.
- Conflict/retry stays per shard (`retry_on_busy`); disjoint keys mean conflicts
  should be zero unless two shards hash to the same endpoint (they cannot).
- Expected: ~3.4× patch throughput over the current single-gated driver at
  `N=4`, from 7.5 k/s (1 writer, measured) to 25.6 k/s (4 writers, measured);
  the 5.3× figure is the engine's 4-vs-4 comparison, not the production
  baseline. Real gain is lower because parsing/stack work is outside the
  transaction.

### 7.2 Keep import on WAL; do not shard it by default

- WAL single-writer import is 0.81–1.13 s at 35–68 MiB. MVCC needs 4–8 shards to
  reach 0.87–0.95 s at 177–202 MiB — a bad desktop trade.
- If MVCC must own the file, cap the import transaction near 400 links (1.68 s)
  rather than the current ~4,000 (2.08 s). This is a mitigation, not a win.
- The clean long-term split, if both workloads must be optimal, is separate
  files: a WAL feed/staging DB and an MVCC live DB. That is a large data-flow
  change (dual reads, merge/visibility, crash consistency) and should not be
  started without a product requirement.

### 7.3 Do not switch transaction modes or tune GC/checkpoint

- `BEGIN IMMEDIATE`/`DEFERRED` under MVCC: slower in the real import.
- Inline GC off: one 4,000-row run showed ~12 %, but the 400-row run moved the
  other way; unresolved, cannot be permanent (unbounded versions between
  checkpoints). Repeat only if import must stay in MVCC.
- Checkpoint threshold: the measured import ends below 4.12 MB; it is a
  tail hazard for sustained sharded load, not an import cost. Re-measure after
  sharding, when the log grows faster.

## 8. Implementation sketch (if 7.1 is approved)

1. Add a sharded wrapper around `WriteBehind<LinkSpec>` keyed by
   `endpoint_id`; the driver trait stays unchanged.
2. Keep the existing gate inside each shard. WAL keeps one shard; MVCC uses
   `N` only when `db.uses_concurrent_writes()`.
3. Aggregate `committed_total`, `flushes`, and the re-stage contract across
   shards; a failed shard re-stages its own remainder only.
4. `flush_soon` broadcasts; `flush` joins all shards.
5. Test: per-key order, coalescing across groups, failed-window re-stage,
   page-read tail under a burst, conflict count, peak RSS, and a real-DB copy
   open. A perf-lab arm should compare `N=1/2/4/8` with the actual driver, not
   the hand-rolled probe.

## 9. Limits

- One run per arm; the 400-row MVCC baseline moves ~10 % between runs.
- The sharded import probe uses the lab's 400-row transactions, not the
  production 4,000-link window; sharded production would be wider per writer
  unless the width is also capped.
- The micro probe is hand-rolled concurrency, not the driver's coalescing and
  retry path; it bounds the engine, not the product.
- No memory measurement for the sharded link-patch path; the sharded import's
  177–202 MiB is the nearest evidence and is a warning.
- No crash/recovery test for multiple concurrent MVCC writers on one file.

## References

- Follow-up context: `docs/research/2026-12-08-mvcc-vs-wal-workload-fit.md`,
  `docs/research/2026-12-07-turso-0.9.0-pre.8-delta.md`,
  `docs/aegis/adr/0014-micro-batch-mvcc-write-behind.md`.
- Engine: `thirdparty/turso` @ `v0.9.0-pre.8`,
  `core/mvcc/database/mod.rs`, `core/mvcc/persistent_storage/logical_log.rs`,
  `docs/internals/mvcc/GC.md`.
- Harness: `crates/leas-db/tests/turso09_lab.rs` (`import_wal_vs_mvcc`,
  `micro_batch_mvcc_probe`), temporary `import_parallel_probe` and
  `LEAS_PERF_TX_MODE`/`LEAS_LAB_TX_ROWS` switches (reverted).
