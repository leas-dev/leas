# 2026-12-12 — DB-layer optimization outcomes

Implementation of `docs/aegis/specs/2026-12-11-db-layer-read-write-optimization.md`
per `docs/aegis/plans/2026-12-12-db-layer-read-write-optimization.md`, on the
evidence of `docs/research/2026-12-11-log-db-audit.md`. All changes in
`crates/leas-db` (+ one caller in `crates/leas`). No live-DB rebuild was
performed (the app's long-running session was left untouched); T9 was
rehearsed on the snapshot copy only.

## Headline

1. **The recurring name-marker write is dead in steady state.** The live
   clear path now probes a partial index first and writes nothing when no
   `error_kind='name'` rows exist (the steady state since the classifier
   retired); the caller refreshes ranks only when the returned cleared
   count is non-zero. A one-time backlog step clears legacy rows at open.
   Previously: 1,951 slow UPDATE lines (max 13.5 s) + a gate-held rank
   refresh per `NamesResolved` event.
2. **Sweep statements are bounded.** Reband now walks 7-day `last_seen_at`
   windows with 400-id refresh chunks; the never-observed purge scans at
   most 2,000 endpoints per statement (the old `LIMIT` counted candidates,
   so one statement could walk the whole table); startup scope repair
   pages over the `link_state_scope` index instead of one full join scan.
3. **Rank writes stop rewriting unchanged rows.** Guard-form upserts
   (`ON CONFLICT … DO UPDATE … WHERE … IS NOT …`, the `LINK_STATE_SPEC`
   pattern) replace `INSERT OR REPLACE` for `endpoint_rank` and
   `endpoint_rank_scope`. Lab (debug, 4,000 unchanged tuples, statement
   level): raw REPLACE 1.91–2.00 s vs guard-form 290 ms cold / 103–106 ms
   steady (≈19× statement cost; trial-0 WAL delta 391,400 B vs 0).
   End-to-end `refresh_endpoint_ranks` wall is unchanged (5.3–9.4 s in
   both eras — recompute-bound), so T3's win is statement/WAL work
   removed, not refresh latency. (An earlier draft of this report
   quoted the pre-T3 refresh wall as the REPLACE cost — the lab's
   first arm measured the old production refresh, conflating recompute
   with writes; caught in review, lab now carries a raw-REPLACE arm.)
4. **Idle checkpoint no longer queues behind a writer just to then block
   writers for its whole duration** (73.2 s worst observed): acquisition
   is try-lock-or-skip — except over the 128 MiB WAL cap, where it waits
   (repeated skips would starve the drain forever during a long batch;
   review catch). The gate is still held *during* the checkpoint
   — dropping it was not adopted (lab inconclusive, see T0).
5. **The loaded-exec root cause was NOT reproduced in the lab** and no
   index was added for it: at lab scale (24k rows, WAL grown to 31.6 MiB,
   concurrent gated writer) sweep execs were flat (~420 ms debug in every
   arm vs 42 ms idle on the live-shape copy via CLI). Chunking bounds the
   exposure regardless; re-measurement on the next long session is the
   remaining evidence step.
6. **Rebuild migration rehearsed and verified on a copy**: `VACUUM INTO`
   took the snapshot 51,120 → 37,043 pages (freelist 11,830 → 0,
   199.7 → 144.7 MiB), counts/`user_version` identical, `quick_check` ok
   both sides. Live rebuild remains a user action (stop app, invariant-9
   backup protocol); the byte gate (`free ≥ 2×source + 256 MiB`) passes
   easily at current free space.

## Per-task outcomes

### T0 — Attribution labs (perf-lab arms, `#[ignore]`d, print tables)

| Arm | Result (debug unless noted) |
| --- | --- |
| Idle literals on live copy (CLI, pre.9) | reband 42 ms (24,016 rows scanned, 0 matches); orphan 134–166 ms (5,260 candidates) |
| `wc_sweep_loaded_ab` idle | reband 415–425 ms, orphan 193–196 ms (24,000 rows; debug ≈10× release/CLI) |
| WAL-grown arm (WAL 31.6 MiB) | reband 420–430 ms, orphan 196–198 ms — no inflation |
| Concurrent gated writer arm | reband 429–438 ms, orphan 200–203 ms — no inflation |
| `wc_rank_chunk_ab` raw REPLACE statement (pre-T3 shape, reproducible arm) | 1.91 / 1.96 / 2.00 s; trial-0 WAL delta 391,400 B |
| `wc_rank_chunk_ab` guard (`IS NOT`, shipped shape) | cold 248–290 ms; steady 103–106 ms → adopted (T3) |
| `wc_rank_chunk_ab` production refresh (recompute + writes) | 5.3–9.4 s in BOTH eras — recompute-bound; T3 does not move this |
| `wc_checkpoint_writer_arm` gated | before T5: checkpoint 3.85 s, writer starved (2 ops). After T5: skip ≈1 µs when contended |
| `wc_checkpoint_writer_arm` raw PASSIVE | 1.26 s / 11.37 s across runs, 0 writer errors, writes verified landed — but writer batches too coarse to adopt gate-drop |

Attribution verdict: cardinality (~24k, matches Dec-09 lab), plan (index
plans confirmed by EXPLAIN), WAL size to 31 MiB, and a concurrent gated
writer at lab scale are all excluded as sole causes of the live 178 s
execs (all live lines are `stage=exec`, post-checkout). Remaining
candidates: live scale (172k links vs lab 24k, cache pressure), WAL at
the 128 MiB cap under a full batch, cold I/O on a full disk. The lab DB
was an order of magnitude smaller than the live file; a live-scale lab
was not run (seeding cost in debug >2 min/arm).

### T1 — Name-marker retirement (adopted, both arms combined)

- One-time DATA step `clear_name_markers_once` (marker
  `app_meta.name_markers_cleared=1`, no schema bump) clears the backlog
  at open and refreshes ranks, mirroring `purge_shapes_once`.
- Partial index `profile_stats_name_kind (endpoint_id) WHERE
  error_kind='name'` via the idempotent `ensure_raw_ddl` precedent
  (same pattern as `profile_stats_error_ttl`).
- Live `clear_name_markers` probes first (index-only), returns the
  cleared count (accumulated across `retry_on_busy` attempts — chunk
  UPDATEs autocommit, so a per-attempt local count could return 0 after
  a partial clear and skip the caller's refresh, stranding S4 bins).
- `tui::ops::events` refreshes ranks only when count > 0.
- S4 semantics preserved (existing test untouched in intent, now also
  asserts counts 2 → 0). New tests: backlog cleared at open + live
  re-clear; busy-retry count test (5,001 rows, lock held mid-loop,
  partial-clear asserted under lock, total == 5,001).

### T2 — Sweep chunking (adopted)

- `reband_expired` → `reband_below(threshold, window_secs)`: sequential
  7-day windows over `last_seen_at`, refresh in 400-id chunks. Windowed-
  by-previous-threshold and rollup variants **rejected this pass** (the
  fresh-but-purged re-import case, ADR 0006, breaks the watermark
  argument; recorded in code).
- Never-observed purge: scan-window semantics — at most `SWEEP_PAGE`
  (now 2,000) endpoints scanned per statement; loop advances by scanned
  id, deletes per candidate page as before. `purge_expired_pages` test
  seam preserved.
- `repair_missing_scopes`: keyset pages over `link_state_scope` index,
  per-chunk anti-join, single refresh at end. No skip-guard (count-stamp
  variant rejected: equal counts can hide composition changes).
- Discriminating tests: cross-window demotion + exact-threshold row
  untouched; purge across scan windows incl. linkless endpoint;
  scope repair at page size 1 boundary.

### T3 — Rank guard-form upserts (adopted, lab-gated)

`RANK_SPEC`/`SCOPE_RANK_SPEC` now guard-form with `IS NOT` (NULL-safe:
`band` is ALTER-added/nullable, `!=` would skip NULL→value changes).
Test: changed statistic propagates; unchanged refresh leaves tuple
identical. Index audit sub-item **deferred** (no index dropped; EXPLAIN
evidence per index not collected this pass).

### T4 — `sig` index: no-change (evidence)

No `WHERE sig = ?` site exists in `leas-db`/`leas` (grep: only
`parsed.sig()` constructors in rekey). The 88.4 s slow lines project
`sig` in page-shaped reads under load. Adding a `sig` index would be
speculation; closed with evidence.

### T5 — Checkpoint bounded acquire (adopted, gate-drop rejected)

`checkpoint_passive` now `try_lock`s the write gate and skips (deferring
to the next idle tick) instead of queueing then blocking writers for the
checkpoint's whole duration. Dropping the gate *during* checkpoint was
rejected: the writer-concurrency lab was inconclusive (coarse batches,
debug), so serialization stays — the safe half of the fix.

### T6 — Read pool: no-change beyond T2/T5

No pool reconfiguration. Checkout waits are expected to fall with
bounded sweep statements, but that is unverified until a live long
session is re-censused (see Limits).

### T7 — Disk guard: (c) adopted, (a) deferred

- `WriteBehind::dropped` counter counts only permanent FK-refusal drops
  in `flush` (the real drop site); batch summary gains `dropped=`.
  `staged-left=` remains the unflushed-at-exit signal (no shutdown-drop
  event exists to count). `discard_where` absorption is intentional and
  deliberately not counted.
- Byte-gate helper (`rustix` statvfs) **not implemented**: dependency
  decision deferred to reviewers; invariant 9(d)'s rule lives in the
  spec/T9 procedure meanwhile. Note the gate would have *passed* at
  audit end (3.8 GiB free ≥ 655 MiB threshold) — percentage framing was
  the error, corrected in spec.

### T8/T9 — Freelist + rebuild rehearsal (copy only)

Rehearsed on the snapshot copy: `VACUUM INTO` → 37,043 pages, freelist
0, 144.7 MiB (from 199.7 MiB), all counts/`user_version=25` identical,
`quick_check` ok. Live rebuild NOT performed: the app session was
running throughout; per invariant 9 it needs the app stopped (or
`VACUUM INTO` as the backup itself), free-space byte gate (passes now:
~56 GiB free after the user cleared mbx caches 2026-12-12, freeing
~52 GiB), and file swap with old-file retention. `auto_vacuum=
INCREMENTAL` remains unavailable (experimental in pinned turso, no
builder surface) — recorded, not attempted.

## Verification

- Targeted: 7 new/adjacent tests pass (T1 backlog/live/counts/busy-retry,
  T2 windows/cutoff/purge-windows/scope-boundary, T3 guard propagation).
- `mbx nextest run -p leas-db`: **343 passed, 1 skipped** (344 after the
  review-fix test additions; targeted 9/9 across the touched areas).
- `mbx nextest run -p leas`: **588 passed, 2 skipped**. After the final
  lint-only fixes (test-code reshuffles in `leas-db`, one `return`
  removal in `leas`), the touched subset re-ran green: 6/6 (backlog,
  S4 clearing incl. counts 2→0, busy-retry count at 5,001 rows,
  guard propagation, both batch-summary tests).
- `mbx clippy --workspace --exclude leas-oracles --all-targets
  --all-features -- -D warnings`: **exit 0** (after fixing 9 lints in
  the new lab/test code and 1 in the events handler — shipped shape
  unchanged).
- `mbx fmt` applied; `--check` clean on all edited files.
- `mbx nextest run --workspace`: **not completed** — stopped at
  181/3,949 tests (~10 min, no failures in the completed portion;
  the long tail is mostly oracle e2e + slow db-backed `leas` tests).
  The two crates this change touches are fully green individually
  (above); the workspace Summary line remains outstanding and is
  stated here rather than implied.

## Limits / remaining evidence

- Live loaded-sweep root cause unreproduced at lab scale; the numbers
  that would close it: next long session's slow-query census (baseline:
  38 statements >60 s in 3 days, 10,073 checkout waits ≥250 ms) re-run
  against this build.
- Lab numbers are debug single-runs except where noted; rank-guard
  adoption margin (~70×) is far above debug/release noise, sweep-arm
  equality margins are not release-grade.
- T3 index audit, T6 pool sizing, T7(a) byte-gate helper, T9 live
  rebuild: deferred with reasons above, not silently dropped.
- `clear_name_markers` returning a count is an API change with one
  caller (updated); out-of-tree callers would need the same gate.
- Post-implementation review (12-12) fixes, all re-verified: checkpoint
  over-cap fallback to blocking acquire (try-lock alone could starve
  the 128 MiB drain forever during a long batch); FK-fallback iterates
  only its own chunk (was double-writing later chunks and
  double-counting `dropped`); reband jumps over empty windows (a
  `last_seen_at = 0` legacy row no longer costs ~2,900 statements);
  busy-retry count test uses a deterministic injection seam instead of
  racing a real lock; reband test gained a last-window-only endpoint;
  purge test pins `transactions == 2`; `dropped_count` asserted in the
  FK tests incl. a two-chunk double-count discriminator.
