# DB layer read/write optimization

- **Status:** Draft for review (no code changes authorized by this spec)
- **Date:** 2026-12-11
- **Evidence:** `docs/research/2026-12-11-log-db-audit.md` (live log+DB audit),
  `docs/research/2026-12-09-write-contention-triage.md`,
  `docs/research/2026-12-09-write-contention-results.md`,
  `docs/research/2026-12-10-mvcc-session-log-db-audit.md`
- **Related:** ADR 0002 (write-behind), ADR 0010 (materialized active band),
  ADR 0012 (owned turso driver/migrations), ADR 0020 (binary identity/prepared
  ingest), ADR 0021 (link state machine), `docs/reference/database.md`,
  `docs/reference/database-manual-sql.md`

## Aegis Visibility

One owner (`crates/leas-db`) holds every statement below; the pressure is
persistence/contract shaped (derived-table consistency, one-writer guarantee,
schema-step discipline), so the work needs a durable spec before code.

## Goal

Faster reads (UI page, sweeps, startup repairs) and cheaper writes (rank
refresh, marker clearing) on the live 200 MiB / 172k-link DB, **without**
weakening any consistency invariant in §2. Success is measured on the live
shape under load, not on an idle lab DB.

## 1. Baseline (measured, 2026-12-11)

Export: 36,202 log lines, 2026-12-09 09:36 → 2026-12-11 17:43 UTC. Slow
statements (`slow query`, ≥1 s): **3,935** (sessions 1–4: 360 / 2,250 / 1,302 /
23); **38 over 60 s** (3 / 20 / 14 / 1). Pool checkout waits ≥250 ms:
**10,073** lines (`db timing: stage=checkout`). `database is locked` task
lines: 2,547, against only 31 non-ENOSPC flush failures — per-attempt retry
noise, discounted (§2 invariant 6).

The same statements on an idle copy of the same file (tursodb pre.9 CLI):

| Statement shape | Idle (copy) | Live worst | Live count / >60 s |
| --- | --- | --- | --- |
| Reband sweep `SELECT DISTINCT ps… EXISTS(link_state)` (`endpoint_rank.rs:1330`) | 42 ms | 178.8 s (12-11 13:18:10Z) | 14 / 7 |
| Old join shape `link_state ⋈ profile_stats` DISTINCT (`database.rs:4431`) | — | 179.0 s | 21 / 12 |
| Orphan/never-observed sweep (`database.rs:2443`, keyset page 10,000) | 148 ms (unbounded scan) | 176.0 s | 24 / 9 |
| `sig`-projecting SELECT (page/identity path; site TBD in T0) | — | 88.4 s | 41 / 8 |
| `repair_missing_scopes` (`endpoint_rank.rs:1591`, SCAN `link_state`) | full-scan plan | startup path (§4 T2) | — |
| Clear-name-markers UPDATE (`database.rs:3265`, chunks of 500) | index plan via `endpoint_id` | 13.5 s | 1,951 / 0 |
| `endpoint_rank` INSERT OR REPLACE (drain chunks of 400) | — | 38.1 s | 703 / 0 |
| `PRAGMA wal_checkpoint(PASSIVE)` (`database.rs:932`, holds write gate) | — | 73.2 s (12-11 14:31:06Z) | 149 / 1 |
| Page read `SELECT ps.…` (profiles projection) | — | 43.0 s | 68 / 0 |

Headline fact: **idle plans are fine; loaded execs are ~10³–10⁴× slower.**
EXPLAIN on the copy shows index-driven plans for every sweep (reband: `last_seen_at`
index + PK probe; orphan: covering PK scan + `endpoint_id` index probe;
clear-name: `endpoint_id` index). No plan is a full-table-scan accident except
`repair_missing_scopes` (SCAN `link_state`, 172k rows, by design today).
Therefore this spec does **not** start with indexes or query rewrites; it
starts by attributing the loaded-exec blowup (T0), then applies the cheap
structural wins (T1–T3) that are valuable under either attribution.

Exact-literal reproduction (tursodb pre.9 CLI on the snapshot copy, WAL
1.6 MiB, `.timer on`): the logged reband literal `last_seen_at < 1796390111`
scans 24,016 `profile_stats` rows / 7,047 distinct endpoints and matches
**0** domain=0 links (every old link already sits in the purgatory domain) —
**42 ms** idle. The logged orphan literal returns 5,260 candidates —
**134–166 ms** idle. Cardinality reconciles with the 2026-12-09 lab
(115–123 ms at 21,220 matches): same ~24k-row scan, same index plans, idle
cost within noise. The live 178.8 s line is `stage=exec` (post-checkout;
the checkout/exec split is `driver/conn_timing.rs`, wired at
`database.rs:870`), so pool wait is excluded by construction and cardinality/
plan explain none of the ~4,000× gap. Remaining variables, in T0 order:
concurrent writers during batches, WAL size at sweep time (snapshot 1.6 MiB
vs the 128 MiB checkpoint cap during a batch), and cache state. Whichever
reproduces decides the lever: concurrency/WAL → scheduling, chunking, and
checkpoint cadence (T2/T5); cold I/O → covering composite index or a rollup
driven from materialized `endpoint_rank.rank_newest_seen` (T2). An index
alone is not the proposed fix for the exec blowup under any attribution.

Other baseline facts: DB file 51120 pages, freelist 11,830 (23 % free pages
inside the file); WAL is the mode (MVCC rollout closed, ADR 0012 lineage —
MVCC measured 1.2–4.8× slower at 32 writers, do not re-propose);
`endpoint_rank` carries 5 indexes (PK autoindex, `domain`, `sub_domain`,
`band_window`, `key_v2` composite); `protocols` has **no index on `sig`**
(PK only).

## 2. Consistency invariants (non-negotiable)

Any task below that cannot preserve all of these is out of scope:

1. **One writer.** All write transactions take `write_gate` +
   `BEGIN IMMEDIATE` (`database.rs` `write_guard`); reads stay deferred.
   No second writer, no sharding, no file split (revisit only if reads
   still stall after T0–T6, per triage doc).
2. **No in-transaction rank refresh.** Rank/link-state refresh happens
   post-commit in 400-id chunks (`endpoint_rank::refresh` drain); import
   transactions never refresh (2026-12-09 T2/T4). Link movers
   (rekey/merge) refresh explicitly.
3. **Import is `DO NOTHING`.** `LINK_SOURCE_CONFLICT_SQL` must not move
   `last_seen_at`/`updated_at` or clear/pass error state on re-import
   (verified live 2026-12-11: 130,919-link upserts ×3, zero restamps).
   Error-state clearing happens only via probe patches (`error.then_some(1)`
   writer, `database.rs:1198`: success writes NULL pair).
4. **WAL stays default.** No MVCC default-on; `LEAS_TURSO_CONCURRENT_WRITES`
   opt-in semantics unchanged.
5. **Derived tables are rebuildable, never authoritative.**
   `link_state`, `endpoint_state`, `endpoint_rank(_scope)` derive from
   `profile_stats` + `endpoint_groups` + `endpoint_ip`. Any optimization
   that skips a derived write must keep the rebuild path (`ensure_link_states`
   version+count guard, `repair_missing*`) able to reconstruct it exactly.
6. **Bounded retry.** `retry_on_busy` TOTAL budget 15 s
   (`BUSY_RETRY_BUDGET`) stands; a budget refusal fails the operation, never
   the process; write-behind re-stages its window.
7. **Schema discipline.** Real DDL change = `schema::steps` entry +
   `SCHEMA_VERSION` bump in one transaction; non-DDL data repair =
   `app_meta` marker behind the existing marker-gated step pattern
   (`invalid_shapes_purged` v4/v6 precedents). Index add/drop is DDL.
8. **No silent data loss on disk-full.** ENOSPC during a batch lost all
   persisted results in the window (2026-12-11 13:18–13:50Z, 0 rows
   persisted). Any change here must not widen that window; T7 shrinks it.
9. **Backup before any destructive or rebuild operation.** No VACUUM,
   no file swap, no migration step runs without, in order: (a) a
   *consistent* timestamped backup, taken one of two ways only —
   **(i) app process confirmed stopped** (no process holds the DB;
   verify, don't assume) and then copy `data.db` + `data.db-wal`, or
   **(ii) `VACUUM INTO '<backup-file>'`** executed against the live DB
   (consistent read snapshot; this file can also serve as the T9 path-A
   destination). A `cp` of the trio from a live process is **not** a
   backup, even after `wal_checkpoint(PASSIVE)`: PASSIVE copies frames
   but leaves the WAL active, so any commit between checkpoint and copy
   is lost or torn — and `quick_check = ok` on such a copy proves
   internal consistency, not completeness. The `-shm` file is never part
   of a backup set: it is a rebuildable index/cache the engine
   regenerates on open, and copying a stale one is at best useless.
   (Audit snapshots may still copy the trio for read-only analysis, with
   the race stated as a limit — that is evidence gathering, not a
   restorable backup.); (b) `PRAGMA quick_check = ok` **on the backup**,
   plus a completeness spot-check (max `updated_at`, per-table counts)
   against the source at backup time; (c) SHA-256 of the backup file(s)
   recorded in the log line that performs the operation; (d) free space
   verified **in bytes** before starting (the gate is a `statvfs`
   byte count, never a percentage — this rootfs reported 100 % used
   while holding 3.8 GiB free, where a 200 MiB rebuild fits easily, and
   a percentage pass on a nearly-full small volume could still ENOSPC):
   require `free ≥ 2 × source_size + 256 MiB` for a `VACUUM INTO` swap,
   because the old file is retained alongside the destination until (f)
   completes (peak usage = source + destination), plus margin for WAL
   growth during the operation. Below the threshold the migration
   refuses and logs the numbers; it never starts speculatively;
   (e) post-operation
   verification on the new file: `quick_check`, per-table row counts,
   `user_version`, `app_meta` markers, max ids — all equal to the source
   (page_size/autovacuum excepted only where the task says so); (f) the
   old file set retained until the first successful open + session on
   the new file; rollback is restoring it (delete any stale `-shm`
   first) and re-running (b). A failed or interrupted migration leaves
   the original file untouched and bootable.

## 3. Change Necessity

Docs/config cannot fix loaded exec times, the unconditional startup scan, or
the legacy-marker write loop. Minimum code boundary: `crates/leas-db` only
(statement shapes, chunking, one marker-gated data step, possibly one index
step) plus perf-lab arms in the same crate. No new crate, no new owner, no
public API change except possibly `clear_name_markers` retirement (§4 T1),
whose sole caller is `tui::ops::events` (NamesResolved handler).

## 4. Tasks (ranked: impact × safety)

### T0 — Attribute the loaded-exec blowup (perf-lab, no behavior change)

- **Where:** `crates/leas-db` `perf-lab` feature arms (existing pattern:
  `wc_*` labs in `database.rs` tests), `#[ignore]`d, `--features perf-lab`.
- **Step 0 (done, recorded in §1):** exact logged literals reproduced idle
  on the copy — reband 42 ms / 0 matches over 24,016 scanned rows, orphan
  page 134–166 ms / 5,260 candidates. Pool wait is *not* a hypothesis for
  exec time (exec is post-checkout by construction); it belongs to T6.
- **Arms:** (a) **WAL-grown sweep:** grow the WAL toward the 128 MiB
  checkpoint cap with uncheckpointed writes on a copy, then time the exact
  literals from a second connection; (b) **concurrent-writer lab**
  (release, perf-lab): write-behind flush loop (512-row windows,
  gate-held) running while the sweeps execute, exec timing per sweep;
  (c) **cold-cache variant:** sweep first-touch after cache pressure
  (parallel full-file scan), to price the cold-I/O hypothesis.
- **Decision rule:** (a)/(b) reproducing ≥100× inflation → lever is sweep
  scheduling/chunking/yield + checkpoint cadence (T2/T5), no index work;
  (c) reproducing → covering composite `profile_stats(endpoint_id,
  last_seen_at)` or rollup from `endpoint_rank.rank_newest_seen` (T2);
  none reproducing → engine-level issue: file the exact literal + copy
  shape against the pinned turso and stop DB-layer changes to sweeps.
- **Exit:** one paragraph of attribution with numbers. T2/T5/T6 shapes are
  chosen from its result; T1 proceeds regardless. T3 does **not** proceed
  regardless (see its lab gate).

### T1 — Retire clear-name-markers as a recurring write (delete-on-evidence)

- **Evidence:** 1,951 slow UPDATE lines (max 13.5 s); `error_kind='name'`
  has **no current writer** (legacy read-only; DNS failures book as
  `fast`/`dial`/`io` — 17,858 rows in the 2026-12-11 DB, zero `name`).
  `clear_name_markers` (`database.rs:3265`) still runs per NamesResolved:
  500-id UPDATE chunks + rank refresh, writing `updated_at` even when the
  chunk matches nothing.
- **Change (preferred):** one-time marker-gated DATA step clearing
  `error_kind='name'` rows (same pattern as `invalid_shapes_purged`), then
  `clear_name_markers` becomes a no-op behind the marker. The NamesResolved
  rank refresh stays.
- **Fallback (if reviewers want the live path kept):** partial index
  `… ON profile_stats(endpoint_id) WHERE error_kind='name'` + EXISTS
  pre-check per chunk; skip empty chunks. Still schema step for the index.
- **Consistency:** clearing semantics identical (rows are cleared once,
  permanently; no writer recreates them). Guard: assert zero `name` rows
  younger than the step in tests; if a future writer reintroduces the
  class, the marker must be versioned, not boolean-forgotten.
- **Retirement:** `events.rs:1114` handler keeps rank refresh; marker-clear
  call deleted with its tests replaced by migration tests.

### T2 — Sweeps: chunk, yield, and stop scanning at startup

- **Reband (`reband_expired`, `endpoint_rank.rs:1319`):** already one indexed
  pass; add keyset chunking over `endpoint_id`, and run the sweep only when
  the write gate is free or on the retention tick, not inline with batch
  flushes. Two attribution-dependent variants for reviewer choice:
  (i) *windowed sweep* — persist the last completed threshold
  (`app_meta`) and scan only `last_seen_at ∈ [prev, new)` on ticks, since a
  completed run already demoted everything older (the 2026-12-11 literal
  matched 0 endpoints: all 24,016 scanned rows were already
  purgatory-domain); the fresh-but-purged re-import case (ADR 0006) must be
  argued/tested explicitly before this variant is legal;
  (ii) *rollup* — drive demotion candidates from materialized
  `endpoint_rank(rank_newest_seen, band)` instead of probing
  `profile_stats × link_state` per row. Directional threshold logic and the
  startup full pass (`reband_all`) unchanged under either variant.
- **Orphan/never-observed (`database.rs:2435`):** page size 10,000 with
  `NOT EXISTS(last_seen >= cutoff)` forces near-full endpoint scans per page
  when candidates are rare (148 ms idle full scan; 176 s loaded). Drive from
  `index_profile_stats_by_last_seen_at` instead: endpoints whose newest
  `last_seen_at < cutoff` via the index's tail, or keep keyset but cap scan
  work per statement (`LIMIT` on probes scanned, resume token = last probed
  id). Deletion correctness (vacuous-truth linkless endpoints) must be
  preserved and test-pinned.
- **`repair_missing_scopes` (`endpoint_rank.rs:1589`):** unconditional
  `SCAN link_state` on every populated open. Add the `ensure_link_states`
  pattern: version+count guard (`rank_weight_meta` scope version vs
  `count(DISTINCT endpoint_id, domain)` equality) to skip when nothing can
  be missing; when it must run, keyset-page over `link_state` PK
  (`link_state_scope` index) in chunks so no single statement scans 172k
  rows beside startup reads.
- **Consistency:** all three are derived-state repairs; chunking changes
  statement granularity only. A crash mid-sweep leaves the same state as
  today (derived rows stale until next tick/open repair).

### T3 — Rank writes: stop REPLACE-ing unchanged rows

- **Evidence:** 703 slow `INSERT OR REPLACE INTO endpoint_rank` lines
  (max 38.1 s). REPLACE = delete+insert: every one of the 5 indexes is
  updated even when the recomputed key tuple is identical to the stored
  one. The drain already recomputes keys from links; most refreshed
  endpoints' tuples do not change between batches.
- **Change (lab-gated, see below):** compare-then-write in
  `endpoint_rank::refresh` drain. Preferred form needs **no pre-read**:
  `INSERT … ON CONFLICT(endpoint_id) DO UPDATE SET <key cols>
  WHERE endpoint_rank.<key cols> IS NOT excluded.<key cols>` — SQLite
  evaluates the guard inside the statement, so an unchanged row is a
  no-op conflict (no delete/insert, no index churn) and no extra indexed
  read enters the chunk. Fallback form (only if the guard form cannot
  express a needed case): fetch current tuples for the chunk first, then
  upsert only changed rows — but that read must happen **outside** the
  gate-held transaction (pre-read on a pooled conn, then a short write tx
  for changed rows only), never inside it: a loaded-cost indexed read
  inside the gate would lengthen gate hold exactly when T0 has not yet
  attributed loaded reads. Scope rows likewise.
- **Lab gate (adoption conditional, same pattern as T5 and the existing
  `wc_import_shape_ab` / `wc_reimport_volume_ab` arms):** release-mode
  perf-lab arm at real cardinality (400-row rank chunks against a
  ~172k-link DB), 3–5 loops, three arms — current REPLACE, guard-form
  upsert, pre-read-outside-gate (only if needed). Metrics per chunk:
  transaction wall, **gate-hold time**, rows actually written, WAL bytes.
  Adopt only if gate-hold is no worse than REPLACE (within noise) *and*
  written-rows/WAL materially drops; if gate-hold worsens, keep REPLACE
  and close T3 as no-change with the lab numbers recorded.
- **Consistency:** post-commit, same transaction per chunk as today;
  `link_state` writes in the same refresh keep their changed-only guard.
  A skipped row is byte-identical by construction (test: refresh is
  idempotent — second refresh writes 0 rows). The guard form keeps the
  compare and write in one statement, so no read/write race is introduced.
- **Index audit (same task, evidence-gated):** EXPLAIN the page read
  (`profiles_query.rs`) against each `endpoint_rank` index; drop
  (`domain`/`sub_domain` single-column) only if reproducibly unused.
  Index drop = schema step + version bump (invariant 7).

### T4 — `sig` lookup path (site confirmation first)

- **Evidence:** 41 slow `sig`-projecting SELECTs, max 88.4 s, 8 over 60 s;
  `protocols` (108,258 rows incl. binary config) has no `sig` index.
  If T0 confirms a `WHERE sig = ?` scan (identity resolution during
  import/rekey-shaped reads), add `CREATE INDEX … ON protocols(sig)`
  (schema step). If the slow lines are the page projection under load,
  T0/T6 own them and this task closes as no-change.
- **Consistency:** index is non-unique (sig collisions are handled by
  existing identity logic); no unique constraint implied.

### T5 — Checkpoint off the writer's critical path

- **Evidence:** `checkpoint_passive` (`database.rs:932`) acquires
  `write_gate`; worst observed 73.2 s (at session start, full disk) — during
  which all writers wait. `checkpoint_due` already requires 2 s quiet +
  gate-free, but a >2 s transaction makes the check race the gate.
- **Change (lab-gated):** measure PASSIVE concurrent with an active writer
  (extend `wc_checkpoint_arm`; that lab measures a reader during
  checkpoint, not a writer). If turso WAL PASSIVE is safe beside a writer,
  drop the gate acquisition (keep `checkpoint_due` advisory); if not,
  keep the gate but bound the wait: skip checkpoint if gate not acquired
  within N ms, retry next idle tick. Batch-end PASSIVE behavior unchanged.
- **Consistency:** PASSIVE never blocks readers by definition; the writer
  gate here is our own serialization, not a WAL requirement — the lab
  decides.

### T6 — Read path: pool starvation

- **Evidence:** 10,073 checkout waits ≥250 ms; page read max 43.0 s.
  Separate from the exec blowup (§1: execs are post-checkout): long
  statements hold pooled connections, and UI reads queue behind them at
  checkout. T2 chunking shrinks hold times; this task is the residual.
- **Options (pick from T0 data):** (a) raise pool size (config-only if
  toasty exposes it); (b) one dedicated read connection for the profiles
  page path, bypassing the pool queue (still WAL-deferred, still subject
  to busy budget); (c) statement timeouts for sweeps with resume tokens
  (pairs with T2 chunking).
- **Consistency:** reads never write; a dedicated read conn does not
  create a second writer. Snapshot consistency per statement unchanged.

### T7 — Disk-full guard (decision point)

- **Evidence:** 2026-12-11 13:18–13:50Z ENOSPC: 4,123 pwrite failures,
  1,360 flush failures, 0 rows persisted; rootfs still 100% at audit end.
  Write-behind re-stages while the process lives, but a batch ending inside
  the window loses its results silently.
- **Options for review:** (a) free-space preflight at `Database::open` and
  batch start, gated **in bytes** (`statvfs` free ≥ bytes-needed +
  margin, per invariant 9(d) — never a used-percentage threshold: at
  audit end this rootfs read 100 % used with 3.8 GiB free, enough for a
  200 MiB rebuild with room to spare; needs `rustix` in `leas-db`,
  in-graph only in `leas-oracles` today, safe-surface `rustix::fs` only);
  (b) WAL-size circuit breaker: batch refuses to start when
  `wal_bytes()` + projected batch WAL > `statvfs` free bytes − margin;
  (c) loud failure: batch-end summary gains `flushes-lost=` counter when a
  re-staged window is dropped at shutdown (observability only).
- **Recommendation:** (c) now (cheap, no dep), (a) as follow-up if
  reviewers accept the dependency.

### T8 — Freelist (evidence recorded; action folded into T9)

- 11,830 / 51,120 pages free inside the file (23 %, ≈46 MiB of 200 MiB).
  `auto_vacuum` is NONE (header byte 52 = 0, `PRAGMA auto_vacuum` = 0) and
  page_size is 4096 — both are creation-time properties: no in-place
  statement converts an existing file. Any remedy is a rebuild migration
  (T9). Priority stays low: 46 MiB of freelist is not what made sweeps
  slow (§1), so T9 fires only on the triggers below.

### T9 — Rebuild migration for creation-time-only settings (backup-gated)

Applies to: freelist reclaim (T8), `page_size` change, and — only if
reviewers reopen it — MVCC on existing data (creation-time journal mode;
the MVCC-closed recommendation itself is unchanged). `auto_vacuum=
INCREMENTAL` is **not** currently available: the pinned turso CLI refuses
it without `--experimental-autovacuum`, and the app builder exposes no
autovacuum option (`driver/mod.rs` has attach/vacuum plumbing only) —
recorded here so nobody specs it as a quick pragma.

Verified on copies with the pinned tursodb CLI (2026-12-12):

- `VACUUM INTO 'copy.db'` works unflagged and copies schema+data
  (destination inherits the source's creation pragmas — it is a
  same-shape rebuild, freelist reclaimed, nothing else changed).
- `ATTACH DATABASE` works with `--experimental-attach` (CLI) /
  `b.experimental_attach(true)` (app builder, `driver/mod.rs:224,338` —
  plumbing exists, **production enables neither attach nor vacuum**;
  enabling either is a review decision, §10).
- The app builder mirrors both behind options defaulting off
  (`experimental_vacuum(true)` at `driver/mod.rs:236,362`); no production
  caller sets them today.

Paths, in preference order:

- **A. `VACUUM INTO` swap (freelist only).** One statement, same-shape
  destination, ids and schema byte-equivalent. Run offline (app closed
  or pre-open maintenance step before any pooled checkout), then swap
  files per invariant 9.
- **B. ATTACH copy (selective rebuild).** `ATTACH` source to a fresh file
  created with the target pragmas (`page_size`, journal mode), copy
  source-of-truth tables with `INSERT INTO … SELECT …` (ids preserved
  exactly — `protocols.id`/`endpoints.id` are identity keys),
  let derived tables (`link_state`, `endpoint_state`,
  `endpoint_rank(_scope)`) rebuild through the existing open-time
  paths. Requires enabling `experimental_attach` in the production
  builder (decision §10).
- **C. Manual extract-load via typed reads/writes.** No experimental
  engine features, but the identity-preservation burden lands on
  application code (every id, BLOB config, marker). Rejected unless A/B
  are unavailable; recorded so the rejection is a decision, not an
  omission.

Trigger to run T9 at all (any one): T0 attributes material read cost to
file layout/freelist; disk pressure makes 46 MiB matter; or reviewers
approve a `page_size` change on perf-lab evidence. Absent a trigger, T9
stays a documented, rehearsed-on-a-copy procedure — the rehearsal itself
(copy → migrate copy → verify counts/`quick_check`) is worth doing once
before it is ever needed for real.

## 5. Compatibility boundary

- File format: WAL, schema steps only per invariant 7. No column changes.
  Candidate DDL: T1 fallback partial index, T3 index drops, T4 sig index —
  each a forward step; no downgrade path exists in this codebase, so each
  needs its EXPLAIN/lab evidence attached to the step.
- Wire/behavior: none. Probe, import, purge, rank outputs unchanged;
  acceptance tests are the existing `leas-db` suite plus seam tests per task.
- `clear_name_markers` public surface (T1 preferred arm) shrinks to no-op;
  sole caller is in `leas` crate (`events.rs`), updated in the same change.

## 6. TDD Route

- Mode: auto. Decision: **strict** for T1 (data step), T3 (write-shape
  change), T4 (DDL) — persistence/migration signals. Authority: this spec's
  review acceptance.
- Decision: **light** for T0 (lab arms are the test), T2/T5/T6 (chunking/
  gating with focused regression + lab). T7(c)/T8: light/skipped per arm.
- Each strict task lands RED (failing seam test) → GREEN (step/change) →
  suite. Perf claims require release `--features perf-lab` reruns
  (3–5 loops), never debug single-runs (triage-doc rule).

## 7. Verification

Per task, in order:

1. EXPLAIN QUERY PLAN before/after on a copy of the live DB (tursodb pre.9
   CLI from `~/.cargo/bin`, never the 0.6.1 build), idle timings recorded.
2. `mbx nextest run -p leas-db` (labs: `--features perf-lab --run-ignored`),
   then workspace gate before merge: `mbx nextest run --workspace` summary
   line + clippy workspace form (per AGENTS.md traps).
3. Live-shape check: rerun the log census on a subsequent long session —
   targets: >60 s statements ≤5 per session-day (from 38 in 3 days),
   checkout waits ≥250 ms down ≥10×, checkpoint max <5 s, zero ENOSPC
   flush windows without a `flushes-lost` line (T7c).

## 8. Risks and retirement

- **Attribution risk (T0):** if loaded execs are turso-engine lock waits
  inside statements, T2 chunking reduces statement duration but not total
  sweep cost; the honest outcome may be "sweeps move to idle-only" — still
  a consistency-preserving win, stated plainly at T0 exit.
- **Index-drop risk (T3):** a dropped index whose only user is a rare
  repair path reappears as a slow statement there; mitigation is the
  EXPLAIN-per-index evidence rule, no speculative drops.
- **T1 retirement risk:** if any out-of-tree build still writes
  `error_kind='name'`, the marker-gated no-op would stop clearing them.
  Mitigation: step asserts/clears all existing rows and is versioned;
  reintroduction of the class requires a new marker version (documented
  in the step).
- **Retirement track:** `clear_name_markers` write path (T1), REPLACE
  upserts (T3, only if its lab gate passes — otherwise REPLACE stays and
  the lab numbers are the record), gate-held checkpoint if T5 lab clears
  it, single-column rank indexes if T3 audit condemns them. Each retires
  in its own task commit with its test updated, not by later cleanup.

## 9. Out of scope

- MVCC default-on, file split, hash sharding (closed by prior evidence).
- Probe/network error taxonomy (DNS `dial/io` booking, `auth=2` never
  persisted) — client-layer defects, not DB-layer; tracked in research docs.
- Subscription parse rejects (5,359/hour on the largest feed) — ingest
  validation layer, not storage.
- Any change to `profile_stats` writer semantics beyond T1/T3.

## 10. Open decisions for reviewer

1. T1 preferred arm (retire with data step) vs fallback (partial index +
   pre-check)?
2. T7: accept `rustix` in `leas-db` for the free-space preflight, or ship
   observability-only (T7c)?
3. T2: hard idle-only gating for sweeps (may delay reband after long
   downtime) vs chunked-anytime with statement caps?
4. T8/T9: accept the freelist as recorded debt with a rehearsed rebuild
   procedure, or schedule the backup-gated migration now? If scheduled,
   approve enabling `experimental_attach` / `experimental_vacuum` in the
   production builder (`driver/mod.rs` options exist, both default off),
   or restrict migration to an offline maintenance step?
