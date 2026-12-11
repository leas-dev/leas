# MVCC vs WAL: why MVCC loses in the leas workload, and the shapes where it wins

Research report, 2026-12-08. Question: what exactly makes Turso's MVCC mode
inefficient for `leas`, and which data-flow/storage shapes make MVCC beat WAL?

Sources: `turso v0.9.0-pre.8` at `thirdparty/turso`, the `leas-db` write paths,
the repo's own `turso09_lab` runs from the pre.6 → pre.8 bump
(`docs/research/2026-12-07-turso-0.9.0-pre.8-delta.md`,
`docs/research/2026-11-16-turso-0.9-delta.md`), and primary web sources:
Turso's engineering post and concurrent-writes docs, the SQLite WAL
specification, PostgreSQL's MVCC chapter, and an independent Turso-vs-SQLite
benchmark. Claims that are not bisected are marked `[INFERENCE]`.

## 0. One distinction first: WAL is durability, MVCC is concurrency control

The two names are not alternatives at the same layer.

- **WAL** is a commit/journal mechanism: commit records are appended to a log
  and checkpointed into the database file. SQLite WAL still allows **one writer
  at a time**, but readers use their own end mark and do not block the writer,
  and the writer does not block readers (SQLite, `wal.html` §2.2).
- **MVCC** is a concurrency-control mechanism: each write creates a row
  version, readers see a snapshot, and conflicts are checked at commit.

Turso layers MVCC on top of the B-tree, WAL, and pager: row versions live in an
in-memory index, commits append to a **logical log** (`.db-log`), and a
checkpoint eventually writes those versions back through the WAL into the
SQLite file. So an MVCC commit pays for MVCC *and* still uses WAL at
checkpoint. That layering is the root of every cost below.

Keep the two axes apart when reading the evidence. The only apples-to-apples
comparison in this report is **Turso's WAL journal mode vs Turso's MVCC journal
mode**: both are the same engine and storage stack, and the lab measures both.
PostgreSQL, MySQL/InnoDB, and CockroachDB illustrate the **concurrency-control**
axis — why a server database wants snapshots and overlapping writers — not a
storage-layer comparison against Turso WAL. The Turso benchmarks measure the
coupled product (in-memory versions + logical redo log + checkpoint), so their
speedups are not a claim that "MVCC storage beats WAL storage" in the abstract.

## 1. The leas data-flow shape

`leas` is a single-process desktop client. Its database access is deliberately
serialized:

- One write-behind driver per spec. `WriteBehind::flush` takes
  `self.gate.lock().await` before draining, so **the app never has two write
  transactions in flight** (`crates/leas-db/src/write_behind.rs`).
- Link/probe writes stage into 512-row windows under WAL; when the file is
  opened for concurrent writes the driver automatically switches to **32-row
  windows** (`DEFAULT_FLUSH_ROWS_WAL` 512 → `DEFAULT_FLUSH_ROWS_MVCC` 32). The
  shrink fires only when the caller passed that 512 default.
- Import stages parse batches of up to `PERSIST_CHUNK` = 500 links and the
  driver flushes `IMPORT_FLUSH_BATCHES` = 8 batches per transaction
  (`crates/leas/src/ops/stream_import.rs`, `subscriptions.rs`), i.e. up to
  ~4,000 links per commit. Because it passes 8, not 512, the 32-row MVCC shrink
  does **not** apply: the import transaction stays wide (~4,000 links) in MVCC
  too — the opposite of the micro-batching ADR 0014 introduced to avoid wide
  write sets.
- Readers are the UI page queries and Real Test/statistics readers. They read
  short, bounded result sets; they do not hold a snapshot open across a long
  interactive transaction.
- WAL is the default. MVCC is opt-in (`LEAS_TURSO_CONCURRENT_WRITES=1`) and
  only a *fresh* file can start in MVCC; an existing WAL file is never
  converted in place (`crates/leas-db/src/database.rs::should_use_mvcc`). The
  driver does switch its default transaction to `BEGIN CONCURRENT` when MVCC is
  on (`crates/leas-db/src/driver/mod.rs`), so the engine is genuinely in
  concurrent mode — the gate is what keeps a second transaction from existing.

The workload is therefore: **one writer at a time, batched imports and
single-row patches, short readers, no interactive read-compute-write
transactions, no cross-process writers.** That is the complement of the shape
MVCC is designed for.

## 2. What MVCC pays on every write

### 2.1 Full-row versions in memory

The engine's own GC design says it plainly: "The MVCC store keeps every row
version in memory: inserts, updates, deletes, and rolled-back garbage"
(`docs/internals/mvcc/GC.md`). Versions are full row copies, not deltas:
pre.8's `RowVersion.data` is `Option<ArcSlice<u8>>` holding the whole record
(`core/mvcc/database/mod.rs:647`); Turso's 2025-10 engineering post listed
"stores complete copies of entire rows" as a limitation at that time.

The 2025-10 post's mechanism description is stale: it described row versions as
managed by "a contiguous vector protected by a read-write lock". In pre.8 the
table map is a `SkipMap`, and each row chain is an `Arc<RwLock<VersionChain>>`
where `VersionChain` stores one version inline and only allocates a `Vec` for
two or more. The post also lists "no async I/O" and a non-wait-free version
store; re-check those against the current engine rather than repeating them
(group commit and chunked version rewrite now exist, but the per-chain lock
remains). What still holds, verified in pre.8 source, is the full-row copy and
the per-chain lock — enough to explain the memory and contention costs below.

The engine's own `perf/memory` tool measured, for a 100k-row × 100 B blob table,
roughly **662–1 048 B per written row** at insert/update (peak, uncommitted),
vs ~664–784 B after commit/GC (`2026-11-16-turso-0.9-delta.md` §1). A 20k-row
import therefore holds tens of MiB of versions until checkpoint/GC.

### 2.2 A per-operation logical log, not a per-page image

Every committed MVCC operation is serialized into `.db-log`: table row upserts
and deletes, and **separately each index upsert/delete**, each with a tag,
flags, table id, varint length, payload, plus frame header and chained CRC
(`core/mvcc/persistent_storage/logical_log.rs`). A checkpoint later replays
those versions through the pager/WAL into the B-tree.

WAL does the opposite: it appends each dirty B-tree **page image once per
transaction**. A 400-row insert touches far fewer pages than it has rows and
index entries, so WAL's write amplification per logical row falls as batch size
rises. MVCC's log/lookup work rises with rows × indexes.

### 2.3 Commit work the app cannot amortize

The commit state machine (`core/mvcc/database/mod.rs`) does, in order:
build the log frame (serialize every op), conflict-check every written row and
index key (first-committer-wins), append/commit the frame, mark the transaction
committed, **rewrite every live row version from transaction id to commit
timestamp** in chunks, publish it, notify dependents, release the commit lock,
then optionally checkpoint and run incremental GC.

A single-writer app still pays all of that. Group commit exists
(`core/mvcc/database/group_commit.rs`, enabled by default) but there is nothing
to group: `leas`'s gate guarantees one commit at a time.

### 2.4 Checkpointing is on the commit path

MVCC auto-checkpoints when the logical log passes **4.12 MB**
(`DEFAULT_LOG_CHECKPOINT_THRESHOLD = 4120 * 1000`). The commit that crosses the
threshold runs the checkpoint. `leas-db` opts into
`experimental_mvcc_passive_checkpoint(true)` (`database.rs::file_driver`), which
turns a blocking `Truncate` into a non-blocking `Passive` drain — it removes the
whole-database stall, not the work. A passive checkpoint writes the accumulated
versions through the pager (backfilling the WAL), fsyncs the DB, truncates the
logical log, and deliberately **leaves the WAL non-empty** for restart-on-write
(`TruncateWal` is gated by `mode.should_restart_log()`;
`core/mvcc/database/checkpoint.rs:3409-3435`, `:348-349`). Only the blocking
`Truncate`/`Restart` modes zero the WAL.

### 2.5 GC cannot fully clean up while the app is busy

The GC design is explicit: superseded versions are reclaimed under a
low-water-mark rule, but the **sole current** version is reclaimed only when
`lwm == u64::MAX` (no open snapshot) — "last-current reclaim is idle-only on
both Passive and Truncate" (`docs/internals/mvcc/GC.md` §Rules/Why Rule 3). A
desktop client that reads pages continuously has few truly idle moments, so
memory from an import burst can outlive the burst.

### 2.6 Reader cost

An MVCC reader that hits a row present in the version store reads the in-memory
chain and checks visibility; a row absent there falls through to the pager. WAL
readers use the wal-index and page cache and never visit a version chain. The
cost is small in the quiet case and large when a write/checkpoint/GC pass is
active.

## 3. Measured delta on this repo's workload

`turso09_lab`, release, system allocator, one run per arm. Pre.8 pin.

| Shape | WAL | MVCC | Reading |
|---|---|---|---|
| 20k-row import (400-row txns) wall | **1.08 s** | 1.68 s | MVCC +56 % |
| 20k-row import CPU | **1 660 ms** | 2 850 ms | MVCC +72 % |
| 20k-row import peak RSS | **65 MiB** | 160 MiB | **2.5×** |
| 20k-row import read p50 during | **27.03 ms** | 40.58 ms | MVCC +50 % |
| 20k-row import read p95 during | **30.43 ms** | 54.59 ms | MVCC +79 % |
| 500 one-row txns | 163.84 ms | **119.38 ms** | MVCC 1.37× faster |
| reader contention, WAL-mode writer: p50/p99 during | **307.67 µs / 789.61 µs** | — | stall 5.9× quiet p50 |
| reader contention, MVCC writer: p50/p99 during | — | 411.67 µs / **3.96 ms** | stall 23.3× quiet p50 |
| 20k import disk after | db 16.8 MiB + wal 13.8 MiB | db 11.6 MiB + wal 8.0 MiB + log 2.4 MiB | MVCC keeps a logical log in addition to WAL; no checkpoint implied |

The prior pre.6 study measured the same directions: import **+70…130 % wall**,
**+64…150 % CPU**, **2.6–2.7× peak RSS**, and MVCC's contention tail 3.3× WAL's
(`2026-11-16-turso-0.9-delta.md` §2). The pre.8 bump did not change the
conclusion.

**Do not attribute the import delta to checkpoint work.** The measured MVCC arm
ends with a 2 441 KiB logical log, below `DEFAULT_LOG_CHECKPOINT_THRESHOLD`
(4 120 KiB). `[INFERENCE]` no auto-checkpoint fired inside the measured +20k
burst (the preceding 40k seed may have fired one and reset the offset), so the
+56 % wall and 2.5× RSS are the costs of full-row versions, per-op logical-log
serialization, commit-time version rewrite, and incremental GC. The checkpoint
is a separate periodic tail hazard: a larger or wider import crosses 4.12 MB
mid-burst and pays the pager write, DB fsync, logical-log truncate, and GC on
the committing path. The lab does not measure that crossing.

**The single-row win is real and worth keeping in the model.** MVCC is not
uniformly slower: 500 autocommit one-row upserts are faster because a one-row
logical record is smaller than the multiple WAL page images that a one-row
update dirties (the row, its indexes, and page headers). The import reverses
that ratio because WAL amortizes one page image over hundreds of rows while
MVCC serializes every row and index entry.

The lab import is also **narrower than production**: the lab uses 400-row
transactions, while the live import driver flushes up to ~4,000 links per
transaction and does not take the 32-row MVCC shrink. The wider production
transaction is `[INFERENCE]` worse for MVCC (more versions, log bytes, version
rewrite per commit) and better for WAL (fewer page-image appends amortized over
more rows); the lab is a conservative probe, not an upper bound. Measuring that
width is the open experiment this report does not run.

## 4. Where MVCC shines

MVCC's wins all come from **overlapping writers** or **readers that must hold a
stable snapshot while writes continue**. Without one of those, the version
machinery is pure overhead.

| Data-flow shape | What MVCC buys | Measured example |
|---|---|---|
| Several writer transactions overlap, each with read/compute/write | compute runs outside the single write lock; conflicts checked at commit | Turso 4× SQLite at 8 threads + 1 ms compute; independent 5.3× (328 → 1 753 tx/s), p99 258 → 6.1 ms |
| Disjoint-row ingestion, `synchronous=FULL` | group commit merges concurrent writers' frames into one fsync | independent 192 (SQLite) → 1 722 tx/s MVCC at 8 writers, zero retries |
| Long-lived read snapshot beside writes | readers keep a stable view without blocking writers or checkpoint position | PostgreSQL default; MySQL consistent nonlocking reads; CockroachDB time travel |
| Stream materialization / batch augmentation | a slow writer does not stop other writers or readers | Turso's named use cases: telemetry/odds ingest, materialized views, ML label write-back |
| **Counter-shapes** | | |
| One writer, short transactions, no per-commit fsync | nothing to overlap, group commit has no group | SQLite 14 740 vs MVCC 4 397 tx/s (independent, `synchronous=OFF`, disjoint) |
| All writers hit the same row | conflicts replace waiting | SQLite 497 vs MVCC 417 tx/s, 1.23 retries/commit |
| Large batch import, single writer | WAL amortizes one page image; MVCC pays per row/index | leas lab: 1.08 s / 65 MiB WAL vs 1.68 s / 160 MiB MVCC |

### 4.1 Concurrent write transactions with compute inside them

Turso's engineering benchmark: 100-row inserts per transaction, 1 ms of CPU
work inside each transaction. Single-threaded SQLite is faster; at 8 threads
with compute, Turso MVCC is **4× SQLite**; with no compute and multiple threads,
only **16 %** faster (`turso.tech/blog/beyond-the-single-writer-limitation…`,
2025-10-06). The mechanism: WAL/SQLite holds the single write lock for the whole
transaction, so compute time serializes every writer; MVCC defers conflicts to
commit and lets the compute overlap.

An independent benchmark (Node, Windows 11, AMD Ryzen 7 5700U, 8 cores; 3 s
runs, median of 3) reproduced and strengthened it: read + 1 ms CPU + 10
inserts, 8 writers, FULL durability — SQLite **328 tx/s**, Turso MVCC
**1 753 tx/s (5.3×)**, p99 **258 ms → 6.1 ms**, zero retries
(`github.com/momina0/turso-concurrent-writes`). It measured
`@tursodatabase/database` **0.8.3** with SQLite **3.53.0** on Node **24.16** —
the 0.8.x engine, not pre.8 — so treat the ratios as the shape of the
concurrency effect, not as pre.8 numbers. At 1 writer SQLite won (347 vs
311 tx/s). With `synchronous=OFF`, SQLite won even at 8 writers for the
short-transaction shapes, because the engine itself is still slower per
statement.

### 4.2 Disjoint-row ingestion with per-commit durability

Same benchmark, `disjoint` (each writer owns its rows), 8 writers, FULL:
SQLite **192 tx/s**, Turso normal WAL **253**, Turso MVCC **1 722**, zero
retries. SQLite writers queue for the lock and fsync one at a time (~700
flushes/s disk ceiling); MVCC's group commit merges concurrent writers' log
records into one flush. This is the shape where MVCC wins *without* CPU work,
and it is exactly the shape `leas` does not have: it has one writer, so there is
no group to commit.

### 4.3 Long-lived snapshots and mixed read/write analytics

PostgreSQL's MVCC chapter states the general property: each statement sees a
snapshot, and "reading never blocks writing and writing never blocks reading",
even at serializable isolation. That is the property that makes MVCC the default
in server databases with long analytical scans, reporting, and mixed OLTP/OLAP
traffic: a multi-second aggregate does not freeze the writers.

MySQL/InnoDB uses the same shape for its default `SELECT`: a consistent
nonlocking read presents a snapshot, sets no locks on the tables, and "other
sessions are free to modify those tables at the same time" (MySQL 8.4 manual,
§17.7.2.3). CockroachDB goes further and stores MVCC values in its storage
engine itself, using HLC timestamps for versions, time-travel queries, and
GC-TTL-bounded history. Those systems are the population where MVCC is not an
optimization but a requirement: many long-lived concurrent sessions, each
needing a stable view.

SQLite WAL already gives a narrower version of this for a single writer:
readers keep their own end mark and do not block the writer. The difference is
that WAL's checkpoint must stop at the oldest reader's mark (SQLite `wal.html`
§2.2), so one long reader can starve checkpoint progress. MVCC keeps old
versions readable without holding the checkpoint at the reader's page position,
at the cost of retaining those versions in memory.

### 4.4 Stream materialization and continuous augmentation

Turso's practical post lists the fit: transactions that read, compute, then
write (checkout, booking, financial calculation), high-volume ingestion across
distinct rows (telemetry, odds feeds), stream materialization, and batch
augmentation jobs that run for seconds or minutes and write results back. All
share one property: **multiple writer transactions overlap in time**, or a
writer must run alongside continuous readers.

### 4.5 What MVCC does *not* fix

- **Hot rows.** Every writer updating the same counter row conflicts by design.
  The independent benchmark measured `hot`: SQLite **497 tx/s**, Turso MVCC
  **417**, 1.23 retries per commit. MVCC converts waiting into retries.
- **A single writer.** Turso's own post: "When there is no compute time, and a
  single thread is used, SQLite actually outperforms Turso." The independent
  benchmark: single-writer `disjoint` 14 740 tx/s SQLite vs 4 397 MVCC with
  `synchronous=OFF`.
- **Short transactions without per-commit fsync.** With `synchronous=OFF`, the
  group-commit advantage disappears and SQLite's simpler engine wins.

## 5. Mapping the findings back to leas

| Property | leas today | MVCC needs | Consequence |
|---|---|---|---|
| Writers in flight | 1 (gate) | ≥2 overlapping | no concurrency win |
| Write shape | 32-row patches, ~4k-link import windows | small/medium txns across disjoint rows | import pays per-row version/log cost |
| Compute inside txn | none (parse happens before staging) | read/compute/write inside txn | no overlap to exploit |
| Reader lifetime | statement/page | long snapshot | WAL already sufficient |
| Durability | `synchronous=NORMAL` | group commit under `FULL` | no fsync batching |
| Memory budget | desktop app, live idle ~120–130 MiB | versions are full rows in RAM | 2.5× import RSS |

The exact inefficiency is therefore not "MVCC is slow". It is:

1. **No concurrency to buy.** The app serializes writes itself; MVCC's
   conflict-at-commit model has nothing to overlap, while its fixed costs
   remain.
2. **Wrong write amplification.** Batch inserts favor page-granular WAL
   logging; MVCC pays per row/index op plus a full-row in-memory version.
3. **Commit-path overhead per window.** Conflict checks, version-id rewrite,
   and incremental GC run even with zero contention.
4. **Periodic checkpoint/GC hazard (not measured in the +20k burst).** Passive
   checkpoint removes the global stall but not the work; a larger import
   crossing 4.12 MB pays pager write, DB fsync, log truncate, and GC on the
   committing path, and readers can see that tail. The contention arm's 3.96 ms
   p99 versus 0.79 ms under WAL is the reader-side symptom, not proof that the
   measured import crossed a checkpoint.
5. **Memory retention until idle.** Sole-current versions are reclaimed only
   when no snapshot is open, which a continuously reading client rarely
   provides.

The one favorable shape in the current app is the **single-row patch**: MVCC's
logical record beats WAL's page images there. But the app's volume is dominated
by imports and page reads, where the ratio reverses. That is why the repo's
default stays WAL and MVCC remains an opt-in.

## 6. When to revisit

Re-open the MVCC decision only if one of these becomes true:

- More than one independent writer process/connection writes the same database
  (e.g. a sidecar importer, a second app instance, or a multi-tenant mode).
- A read transaction must hold a stable snapshot across seconds while writes
  continue (analytics/reporting over the live DB).
- The import path is split into disjoint writer partitions (ADR 0014's deferred
  T7) and measured with the micro-batch shape.
- `synchronous=FULL` becomes a requirement and concurrent commits exist to
  group.

If writers stay serialized, MVCC cannot pay for itself. The honest benchmark
for any future revisit is the repo's own `turso09_lab`, not a generic
concurrent-writer number: the lab controls the schema, the window widths, and
the reader mix.

## 7. Limits

- One run per lab arm; the MVCC contention p99 is noisy across runs (2.4–5.2 ms
  in the pre.5/pre.6/pre.8 studies), but the direction is stable.
- No per-phase CPU profile (log serialization vs conflict checks vs version
  rewrite vs GC). The attribution in §2 is from the engine's source and docs,
  not a flame graph; treat the split as `[INFERENCE]`, the total as measured.
- The lab import uses 400-row transactions, not the production ~4,000-link
  window; the production direction is inferred, not measured.
- No checkpoint-count probe: the measured MVCC import ends below the 4.12 MB
  log threshold, so the no-checkpoint-in-burst statement is `[INFERENCE]`, not
  instrumented.
- The independent benchmark measured Turso Node binding 0.8.3 / SQLite 3.53.0 /
  Node 24.16 on Windows 11; it is used for the *shape* of the result
  (concurrency wins, single-writer/hot-row losses), not for pre.8 numbers or
  absolute values that transfer to this machine.

## References

- Turso, "Beyond the Single-Writer Limitation with Turso's Concurrent Writes",
  2025-10-06. `https://turso.tech/blog/beyond-the-single-writer-limitation-with-tursos-concurrent-writes`
- Turso, "Concurrent Writes in Practice", 2026-08-27.
  `https://turso.tech/blog/concurrent-writes-in-practice`
- Turso docs, "Concurrent Writes". `https://docs.turso.tech/tursodb/concurrent-writes`
- SQLite, "Write-Ahead Logging". `https://sqlite.org/wal.html`
- PostgreSQL 19 docs, "13.1. Introduction" (MVCC).
  `https://www.postgresql.org/docs/current/mvcc-intro.html`
- MySQL 8.4 Reference Manual, "17.7.2.3 Consistent Nonlocking Reads".
  `https://dev.mysql.com/doc/refman/8.4/en/innodb-consistent-read.html`
- CockroachDB docs, "Storage Layer" (MVCC, HLC, time travel, GC TTL).
  `https://docs.cockroachlabs.com/docs/stable/architecture/storage-layer`
- Independent benchmark: `https://github.com/momina0/turso-concurrent-writes`
- Engine internals: `thirdparty/turso` @ `v0.9.0-pre.8`,
  `docs/internals/mvcc/GC.md`, `docs/internals/mvcc/DESIGN.md`,
  `docs/internals/mvcc/RECOVERY_SEMANTICS.md`,
  `core/mvcc/database/mod.rs`, `core/mvcc/persistent_storage/logical_log.rs`.
- Repo evidence: `docs/research/2026-11-16-turso-0.9-delta.md`,
  `docs/research/2026-12-07-turso-0.9.0-pre.8-delta.md`,
  `docs/aegis/adr/0014-micro-batch-mvcc-write-behind.md`.
