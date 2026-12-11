# 2026-12-09 — Write-contention triage

Question: why do leas DB writes fail at the busy ceiling and readers stall for
minutes during a feed-wide import/Real Test, and which structural changes
actually remove that contention?

Evidence base: code read (`crates/leas-db`, `crates/leas/src/ops`), the 2026-12-06→09
log store and DB snapshot from
[`2026-12-09-client-log-db-audit.md`](2026-12-09-client-log-db-audit.md), idle
baselines measured with the **app's linked engine** (turso 0.9.0-pre.8 via a
temp crate) and re-checked with the fresh **tursodb 0.9.0-pre.9** CLI on a copy.
Marked `[INFERENCE]` where an engine-internal claim is not directly proven.

## 0. Summary

- One database file, one SQLite/Turso writer. All producers share it: link
  flush (512-row windows), import (`IMPORT_FLUSH_BATCHES` 8 × `PERSIST_CHUNK`
  500 = ≤4,000 links per tx), `resolved_at` chunks (64), rank/purge sweeps.
- The width-4,000 import transaction is the longest lock holder, and it runs
  `endpoint_rank::refresh` **inside** the same transaction. The 512-row probe
  windows are short but numerous (1,943 in the 148 k-link batch) and account for
  the writer-vs-writer retries.
- The logged 129–158 s execs are **not** import writes: all three are the purge
  candidate `SELECT DISTINCT link_state ⋈ profile_stats`. Idle it runs in
  115–123 ms. The ~1,200× inflation is a stall behind the writer, not scan cost.
- A `link_state(domain, endpoint_id)` index makes that query **3.7× worse**
  (123 ms → 459 ms): `domain=0` is 76 % of 172,680 rows.
- `BEGIN` (deferred) is the default transaction shape; write transactions should
  take the write lock up front with `BEGIN IMMEDIATE`.
- Ranked fixes: defer/chunk the import rank refresh; stop rewriting
  `last_seen_at`/`updated_at` for unchanged links; defer rank refresh from probe
  windows; one writer actor + `BEGIN IMMEDIATE`; checkpoint off the commit
  thread. File split only if reads still stall.

## 1. Engine and versions

| Component | Version |
|---|---|
| app's linked `turso` crate | `0.9.0-pre.8` (`crates/leas-db/Cargo.toml`, `default-features = false`) |
| toasty pool | default 2 × cores = 40 on this 20-core host; `max_pool_size` never set |
| fresh CLI used for plans/timings | `tursodb` **0.9.0-pre.9**, installed from git tag `v0.9.0-pre.9` (`turso_cli`; no crates.io package) |
| stale CLI removed | `~/.turso/tursodb` **0.6.1** — 4.2–4.9 s on the reband join, a 42× engine artifact and **not** a valid baseline |

The 0.6.1 mismatch matters: its purge-join baseline (4.2–4.9 s) made the logged
143.9 s look like a 30× slowdown. On the app's engine the idle statement is
115–123 ms, so the real inflation is ~1,200×.

## 2. Writers and transaction widths

| Writer | Path | Transaction width |
|---|---|---|
| Link probe flush | `WriteBehind::flush` (`write_behind.rs:335`) | 512 patches (`DEFAULT_FLUSH_ROWS_WAL`) |
| Import | `SourceSpec::write_window` (`write_behind.rs:809`) | 8 batches × 500 links = **≤4,000 links**; all families in one tx |
| Rank refresh | `LinkSpec::refresh` / `upsert_links_bulk` | inside the source tx for WAL |
| DNS resolutions | `update_endpoint_resolutions` | 64 endpoints/tx |
| Purge/rank sweeps | rank rebuild, reband candidates | own transactions |

Two things inflate every source write:

1. **Derived state is written in the same transaction.** For WAL,
   `LinkSpec::should_refresh_in_tx` returns true (`write_behind.rs:1059-1063`),
   so each window reloads all links of the touched endpoints (join `protocols`),
   rewrites `endpoint_rank`, `DELETE`s and re-`INSERT`s `endpoint_rank_scope`,
   and writes `link_state`. The import path does the same via
   `upsert_links_bulk` (`database.rs:3334-3346`) and the comment there calls the
   import "already the wide-transaction shape". The MVCC path already defers
   this through the `on_commit` dirty set.
2. **Import rewrites unchanged links.** `LINK_SOURCE_CONFLICT_SQL` sets
   `last_seen_at` and `updated_at` on every re-seen link. A feed refresh with
   148 k existing rows rewrites the row (the PK leaf) and the `last_seen_at`
   index; the `(protocol_id, endpoint_id)` key and the `endpoint_id` index entry
   are unchanged, but the row and one index are still written for data that did
   not change.

The `DB upsert succeeded: 24,613 links` log line is **one `flush()` call summing
`written` across chunks**, not one transaction. Width is capped at
8 × 500 = 4,000 links (`stream_import.rs:506`, `subscriptions.rs:674`).

## 3. Logged vs idle (correct engine)

Idle baselines: temp crate linked against turso 0.9.0-pre.8 on a 200 MB
snapshot; repeated with the 0.9.0-pre.9 CLI (`.timer on`, per-statement
execution stats). Logged values are from the 2026-12-08/09 import + Real Test.

| Statement | Idle pre.8 crate | Idle pre.9 CLI | Logged | Inflation |
|---|---:|---:|---:|---:|
| `protocols` PK lookup | 0.29 ms | 63 µs (total) | 44.8 s | ~10^5× |
| `endpoint_groups GROUP BY` | 6.2 ms | **6 ms** | 21.1 s | ~3,500× |
| reband join (0 rows) | 115 ms | **115–123 ms** | 143.9 s / 158.3 s / 129.2 s | ~1,200× |
| rank reload, 4,000-id `IN` + `protocols` | — | 42 ms exec | inside import tx | read is cheap |

Slow-statement population (from `conn_timing`, which logs only checkout ≥250 ms
and exec ≥1 s — these are tails, not all statements): 2,581 exec lines
(Dec 8 p50 1.7 s, max 12.6 s; Dec 9 p50 3.0 s, max 158.3 s) and 10,327 checkout
lines (p50 1.5 s, max 7.6 s).

Failure counts: **27 write-behind flush windows** (all on 12-09 09:41–11:22),
308 `query failed` statements, 11 resolution-chunk failures (9 stale snapshot,
2 locked; 10 surface as `tui::ops::events` retry warnings). The 148 k batch on
12-08 committed 1,943 link windows; the 27 flush failures are not attributable
to that batch's windows from the logs, and fast statements are not logged, so
no reliable failure percentage exists.

## 4. Plans and the index experiment

`EXPLAIN QUERY PLAN` on the copy (pre.9):

- Purge join: `SCAN link_state AS ls` → `SEARCH ps USING INDEX
  sqlite_autoindex_profile_stats_1 (protocol_id=? AND endpoint_id=?)` →
  hash-distinct.
- Group count: `SCAN endpoint_groups USING COVERING INDEX
  index_endpoint_groups_by_group_id`; 6 ms.
- Rank reload: 4,000-id `IN` + `LEFT JOIN protocols` → **42 ms execution**; the
  cost is the rank/scope/link_state writes that follow, not this read.

Index test, run sequentially on a copy, each block its own stats:

| reband join | execution | plan |
|---|---:|---|
| no extra index | **123 ms** | `SCAN link_state` + PK lookup |
| `CREATE INDEX link_state_domain ON link_state(domain, endpoint_id)` | **459 ms** | `SEARCH ls USING INDEX link_state_domain (domain=?)` + PK lookup |

`domain` has two values: `0` = 131,936, `1` = 40,744. `domain = 0` therefore
covers 76 % of 172,680 rows, so the index adds a 132 k-entry B-tree walk plus a
table-row fetch for the join's `protocol_id` (the index is not covering) without
filtering most of the table; a sequential scan is cheaper. The index also adds a
write to `link_state`, which the rank refresh rewrites per flush window, so it
taxes the contended write path. Index dropped after the test.

A more selective shape drives from the other side:

```sql
SELECT DISTINCT ps.endpoint_id FROM profile_stats ps
WHERE ps.last_seen_at < ? AND EXISTS (
  SELECT 1 FROM link_state ls
  WHERE ls.protocol_id = ps.protocol_id AND ls.endpoint_id = ps.endpoint_id
    AND ls.domain = 0)
```

Plan: `SEARCH ps USING INDEX index_profile_stats_by_last_seen_at` +
PK lookup on `link_state`; **43 ms** at 21,220 matching rows. Better than 115 ms,
still irrelevant to 144 s.

## 5. Attribution

- **Longest holder: the import window.** At 11:08:54–11:09:03 the import wrote
  `profile_stats` and failed twice at the 5 s busy ceiling, and
  `INSERT OR REPLACE INTO endpoint_rank` took 6.7 s then 3.5 s; other statements
  in the same window are 3.0–5.0 s.
- **The 129–158 s lines are the reband SELECT**, not import statements. They land
  during imports because the reader waits behind the writer; their own idle cost
  is 115–123 ms.
- **Probe flush windows are short** (512) and cause the writer-vs-writer retries;
  they are not the minute-long holder.
- **`BEGIN` is deferred.** The driver's `TransactionMode::Default` emits
  `BEGIN` (`driver/mod.rs:469-478`); only schema migration/rekey and
  `endpoint_rank::ensure` (`endpoint_rank.rs:592-595`) use `Immediate`. A
  deferred transaction that upgrades to a write can get `SQLITE_BUSY` without
  the busy handler helping (sqlite.org forum, §1.1/§4). Write sites should use
  `BEGIN IMMEDIATE`.
- **[INFERENCE]** why readers stall in-process: all connections share one
  Turso `Database` with `shared_page_cache: Arc<RwLock<PageCache>>` and
  `shared_wal: Arc<RwLock<WalFileShared>>`; a long write/checkpoint holds those
  locks. The evidence is the idle-vs-loaded table above; cross-process CLI runs
  cannot reproduce the in-process lock, so this cause is not directly measured.

## 6. Ranked fixes

Implementation: [`2026-12-09-write-contention-results.md`](2026-12-09-write-contention-results.md)
(T2/T3/T4/T5/T6/T8 landed; measured lock-hold, WAL-volume and reband-shape wins).

1. **Defer or chunk the import rank refresh.** Commit import in one-batch
   (500-link) windows, or refresh touched endpoints in a post-commit pass.
   A fresh import's rank may lag one tick; the current in-tx refresh costs an
   `IN (…)` reload of up to 4,000 endpoint ids plus rank/scope/link_state writes
   under the single write lock.
2. **Stop rewriting `last_seen_at`/`updated_at` for unchanged links.** Add a
   distinct `last_imported_at` (or update only when the feed row changed); a
   re-seen link then becomes `DO NOTHING` instead of a row rewrite plus a
   `last_seen_at` index update.
3. **Defer rank refresh from probe flush windows** (same dirty-set shape MVCC
   already uses). Keeps the 512-row transaction short.
4. **One writer actor + `BEGIN IMMEDIATE`.** Route link, import, resolution,
   purge writes through one connection/queue, 256–1,000-row commits. Removes
   writer-vs-writer retries and the deferred-upgrade class.
5. **Checkpoint off the commit thread.** `PRAGMA wal_autocheckpoint=0` plus a
   PASSIVE checkpoint on idle; with `synchronous=NORMAL` the checkpoint is the
   only fsync and it can hold the WAL lock.
6. **Only if reads still stall after 1–5: split files.** Separate `Database`
   objects (`feed.db` / `results.db`) have separate page caches and WAL locks,
   but lose cross-DB joins/transactions, FKs and one-model-set toasty. ATTACH
   transactions are atomic per database only (SQLite WAL doc §1).

Rejected: hash sharding (global rank/aggregates fan out, migrations ×N) and
turning on `LEAS_TURSO_CONCURRENT_WRITES` by default (the repo's 2026-12-08 lab
measured MVCC 1.2–4.8× slower on this workload; sequential batches gain
nothing).

## 7. Limits

- Idle baselines are from a snapshot copy; they exclude the app's 40-connection
  pool and any checkpoint state.
- `conn_timing` percentiles are of the logged slow population, not all
  statements; no total-statement denominator exists in the log store.
- The in-process reader stall is inferred from timings; the CLI runs separate
  processes and cannot reproduce a shared `Database`.
- No lab measured pages written per window with/without rank refresh; the
  write-amplification ranking is from the code path and statement timings.

## 8. Reproduction

```text
# fresh CLI (git tag v0.9.0-pre.9; no crates.io package)
cargo install --git https://github.com/tursodatabase/turso \
  --tag v0.9.0-pre.9 turso_cli --bin tursodb --locked

cp ~/.config/leas/data.db* /tmp/leas-export/
~/.cargo/bin/tursodb -q /tmp/leas-export/verify.db \
  "EXPLAIN QUERY PLAN SELECT DISTINCT ls.endpoint_id FROM link_state ls JOIN profile_stats ps ON ps.protocol_id=ls.protocol_id AND ps.endpoint_id=ls.endpoint_id WHERE ls.domain=0 AND ps.last_seen_at<1796207212"

printf '.timer on\nSELECT DISTINCT ls.endpoint_id FROM link_state ls JOIN profile_stats ps ON ps.protocol_id=ls.protocol_id AND ps.endpoint_id=ls.endpoint_id WHERE ls.domain=0 AND ps.last_seen_at<1796207212;\n' \
  | ~/.cargo/bin/tursodb -q /tmp/leas-export/verify.db | grep -A3 "query execution stats"
```

## Sources

- SQLite WAL (one writer per file; readers concurrent; checkpoint starvation;
  ATTACH transactions per-database) — <https://sqlite.org/wal.html>
- SQLite forum, deferred read→write upgrade / `BEGIN IMMEDIATE` —
  <https://sqlite.org/forum/forumpost/e71e8bee49>
- Turso concurrent writes (MVCC; sequential single-writer gains nothing) —
  <https://turso.tech/blog/concurrent-writes-in-practice>,
  <https://docs.turso.tech/tursodb/concurrent-writes>
- Repo labs: `docs/research/2026-12-08-mvcc-vs-wal-workload-fit.md`,
  `2026-12-08-mvcc-optimization-experiments.md`
- Log/DB audit: `docs/research/2026-12-09-client-log-db-audit.md`
