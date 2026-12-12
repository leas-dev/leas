# DB-layer read/write optimization — implementation plan

- **Status:** Approved by user replay ("make a full aegis plan, then proceed
  with implementation", 2026-12-12)
- **Spec:** `docs/aegis/specs/2026-12-11-db-layer-read-write-optimization.md`
  (invariants §2, tasks T0–T9, open decisions §10)
- **Evidence:** `docs/research/2026-12-11-log-db-audit.md`;
  `docs/research/2026-12-09-write-contention-triage.md`

## Aegis Visibility

One owner (`crates/leas-db`) holds every statement; persistence/schema-step
and consistency risks make the plan durable. Execution: inline, same session,
sequential tasks (shared crate state; no independent slices worth fanning
out). Git: current branch, no worktree; prior-session untracked docs
(`docs/aegis/`, `docs/research/2026-12-11-log-db-audit.md`) preserved, not
staged by the implementer unless the coordinator commits at the end.

## Goal and Architecture

Faster reads and cheaper writes on the live 200 MiB / 172k-link DB without
weakening spec invariants 1–9 (§2 of spec). Architecture unchanged: one
turso WAL file, one write gate, post-commit derived refresh, marker-gated
DATA steps. Change necessity (from spec §3): code change, minimum boundary
`crates/leas-db` (+ perf-lab arms there, one caller touch in `leas` only if
T1 requires it).

## Baseline / Authority Refs

Spec §1 measured baseline (idle copy: reband literal 42 ms/24,016 rows/0
matches; orphan 134–166 ms/5,260; live worst 179.0 s/178.8 s/176.0 s — all
`stage=exec`, post-checkout). Invariants: spec §2 items 1–9. TDD Route
(spec §6): auto; **strict** for T1/T3/T4 (persistence/migration), **light**
for T0/T2/T5/T7. Reviewer decisions from spec §10 resolved as: T1 preferred
arm (retire via data step); T7(c) now, byte-gate helper only if `rustix` is
already a `leas-db`-reachable dependency without lock churn; T2 chunked
anytime (no hard idle-only gate), windowed-reband only if correctness
argument + tests pass; T9 rehearsal-on-copy only in this run (live file
rebuild requires stopping the user's running app — a separate explicit
user action).

## Compatibility Boundary

WAL file, no column changes. Candidate DDL only via T1 fallback/T4 (each a
schema step + `SCHEMA_VERSION` bump with EXPLAIN evidence). `error` column
semantics unchanged (1/NULL writer). No public API change except possibly
`clear_name_markers` becoming marker-gated no-op (sole caller
`tui::ops::events` unchanged).

## Tasks

### Task 0 — Perf-lab attribution arms (light; lab is the test)

Files: `crates/leas-db/src/database.rs` (`#[cfg(all(test, feature =
"perf-lab"))]`, `#[ignore]`, pattern of `wc_reband_shape_ab` at :4401,
seed helpers `endpoint_struct`/`link_struct`/`protocol_struct`).

- `wc_sweep_loaded_ab`: seeded file DB (~24k old rows); arms: idle sweep;
  WAL-grown (uncheckpointed writes toward 128 MiB — bounded by tempdir size
  in lab, report achieved WAL bytes); concurrent writer (spawned flush-loop
  task using gated link patches while sweeps time `stage=exec` equivalent).
  Print table: arm, exec ms, matches.
- `wc_rank_chunk_ab`: 400-row `endpoint_rank` chunks at scale; arms current
  REPLACE vs guard-form `ON CONFLICT … DO UPDATE … WHERE … IS NOT …`;
  metrics per chunk: tx wall, rows written, WAL bytes delta.
- `wc_checkpoint_writer_arm`: live writer loop + reader during
  `checkpoint_passive()` (gate held today) and during raw PASSIVE without
  gate (lab-only conn); metrics: writer op latency p50/max, busy errors,
  checkpoint duration, post-check row counts.
- Verify: `mbx nextest run -p leas-db --features perf-lab --run-ignored all
  wc_sweep_loaded_ab wc_rank_chunk_ab wc_checkpoint_writer_arm --nocapture`
  (release rerun for adoption numbers: `--release`, 3 loops).
- Exit: attribution paragraph recorded in final report; gates T3/T5.

### Task 1 — Retire clear-name-markers recurring write (strict)

Files: `crates/leas-db/src/database.rs` (open steps near :489; new
`clear_name_markers_once` beside `purge_shapes_once` :638; `clear_name_markers`
:3255; tests near :5489 capability-clear tests).

- RED: failing test — seed `error_kind='name'` rows (raw SQL), reopen,
  assert cleared + marker `name_markers_cleared=1`; assert
  `clear_name_markers` after marker is a no-op (row re-dirtied raw stays).
- GREEN: marker-gated DATA step (select affected endpoint_ids, chunked
  UPDATE clearing error pair + `updated_at`, stamp marker, refresh ranks);
  `clear_name_markers` early-return when marker present (one `app_meta`
  read per call).
- Verify: `mbx nextest run -p leas-db clear_name` + full `leas-db` suite.

### Task 2 — Sweep chunking (light)

Files: `crates/leas-db/src/endpoint_rank.rs` (`reband_expired` :1319,
`repair_missing_scopes` :1589), `crates/leas-db/src/database.rs`
(`never_observed_candidates_page` :2435, `purge_expired_pages` :2515).

- Reband: time-slice the sweep (sequential `last_seen_at` windows from
  min to threshold; per-window SELECT+refresh in 400-id chunks). Same
  final set; windowed-reband-from-marker variant only if a test pins the
  fresh-but-purged case — otherwise rejected and recorded.
- Orphan sweep: bound scanned probes per statement (windowed endpoint-id
  scan set, then candidate filter); purge loop advances by scanned id.
  Preserve vacuous-truth linkless-endpoint semantics (existing tests).
- `repair_missing_scopes`: keyset-chunk over `link_state_scope` index
  (`endpoint_id` pages), per-chunk anti-join; no skip-guard (correctness
  over startup micro-win) unless counts-stamp variant proves composition
  safety in tests.
- Verify (discriminating, per review): chunk-boundary tests asserting the
  final band/purge set equals the unchunked reference computed in-test —
  (a) endpoint with matching old links in two different `last_seen_at`
  windows (cross-window dedupe, demoted exactly as unchunked);
  (b) row exactly at the cutoff (`last_seen_at == threshold` untouched,
  `threshold - 1` demoted); (c) linkless endpoint (vacuous-truth purge
  preserved); (d) paged orphan scan stopping mid-window (no missed or
  double-deleted endpoint at the scan-cap boundary, using the
  `purge_expired_pages(cutoff, page)` test seam); (e)
  `repair_missing_scopes` with a missing scope on an endpoint at a page
  boundary. Existing sweep/reband/purge tests + `leas-db` suite green.

### Task 3 — Rank diff-write (strict, lab-gated by Task 0)

Files: `crates/leas-db/src/endpoint_rank.rs` (`refresh`/`write` paths).

- Adopt guard-form only if `wc_rank_chunk_ab` passes its gate (gate-hold
  no worse, rows/WAL materially down). Index audit: EXPLAIN page read per
  `endpoint_rank` index; drop single-column indexes only with evidence
  (schema step). If gate fails: no-change, record numbers.
- Verify: refresh idempotence test (second refresh writes 0), `leas-db`
  suite, lab rerun release.

### Task 4 — `sig` site verdict (strict only if DDL)

- T0/grep must name the `sig`-projecting slow site. If `WHERE sig=?` scan:
  one index step `protocols(sig)` + EXPLAIN before/after on copy. Else
  close no-change with evidence paragraph.

### Task 5 — Checkpoint gate (light, lab-gated by Task 0)

- If `wc_checkpoint_writer_arm` shows PASSIVE safe beside a writer (no
  lost writes, busy within budget): `checkpoint_passive` drops gate
  acquisition (idle path only; batch-end force path unchanged).
  Else: bounded acquire (try-lock with short retry budget → defer to
  next idle tick). Existing limited-checkpoint invariant: never block
  writers >1 s on an idle optimization.

### Task 6 — Read pool (light, from Task 0 census)

- Implement only what T0 data indicts (pool size option, dedicated read
  conn for page path, or sweep statement caps already in T2). Else
  recorded no-change with census numbers.

### Task 7 — Disk guard (light)

- (c) Drop counter at the **real** drop sites only (review): `staged-left=`
  already signals unflushed-at-batch-end and there is no shutdown-drop
  event (the pending map dies with the process), so no counter is added
  for that path. Add `dropped=` to the batch summary counting only
  permanent per-patch drops in `WriteBehind::flush`'s FK-refusal arm
  (`write_behind.rs` FK path, warn already logged) via a new counter +
  accessor; `discard_where` absorption is caller-intentional and is NOT
  counted. Byte-gate helper in `leas-db` (invariant 9(d):
  `free ≥ 2×source + 256MiB`) only if `rustix` adds no lock churn;
  otherwise helper omitted and T9 procedure carries the manual check.

### Task 8 — Freelist record (no code)

- Numbers already in spec §1/T8. Closed by T9 rehearsal outcome.

### Task 9 — Rebuild rehearsal on copy (light; no live-file touch)

- On the snapshot copy in `/tmp`: `VACUUM INTO` rehearsal + verification
  (quick_check, counts, markers, freelist before/after) per invariant 9;
  record in final report. Live DB untouched (app running; rebuild needs
  explicit stop — user action, listed as pending).

## Verification (whole plan)

1. Per task: narrowest test first (`mbx nextest run -p leas-db <filter>`),
   then `mbx nextest run -p leas-db -p leas` for cross-crate seams (T1/T7).
2. Final: `mbx nextest run --workspace` Summary line (default members),
   `mbx clippy --workspace --exclude leas-oracles --all-targets
   --all-features -- -D warnings`, `mbx fmt --check` scoped diff.
3. Labs release rerun for any adopted perf claim.
4. Final report: `docs/research/2026-12-12-db-optimization-outcomes.md` +
   research INDEX row; per task: adopted/rejected/deferred + numbers.

## Risks and Retirement

As spec §8. Retirement only inside adopting tasks (T1 write path, T3
REPLACE if gate passes, T5 gate if lab clears). Drift stop: if T0 shows
engine-level exec inflation resisting all arms, remaining sweep tasks
shrink to chunking-only and the report says so — no index speculation.

## Execution route

Inline (user: "proceed with implementation"). User confirmation required:
no (live-DB rebuild excluded above; disk-space state changed by user
cache-clear during planning — 56G free at last check).
