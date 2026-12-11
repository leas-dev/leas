# 2026-12-09 — Write-contention fixes: implementation results

Plan: [`../aegis/plans/2026-12-09-write-contention-fixes.md`](../aegis/plans/2026-12-09-write-contention-fixes.md).
Evidence base: [`2026-12-09-write-contention-triage.md`](2026-12-09-write-contention-triage.md).

Status: **T2, T3, T4, T5, T6, T8 implemented, tested, and measured in a debug
single-run lab.** A release 5-run lab and a live-feed run remain open. No
schema/identity change.

## What changed

| Task | Change | Files |
| --- | --- | --- |
| T2/T4 | Rank refresh left the source transaction. `CacheSpec::refresh` and `should_refresh_in_tx` are gone; every spec marks touched endpoints in `on_commit`, and `WriteBehind::flush` drains the dirty set after the committed windows in `RANK_CHUNK` (400) transactions. `upsert_links_bulk` writes source rows only. | `write_behind.rs`, `database.rs`, `endpoint_rank.rs` |
| T3 | Import conflict action is `DO NOTHING`: a re-seen link no longer moves `last_seen_at`/`updated_at`. Import presence remains `endpoint_groups.last_seen_at`. | `database.rs` |
| T5 | One `write_gate` per `Database`; hot/bulk write sites use `BEGIN IMMEDIATE` (write-behind window, direct link patches with rank in its own immediate tx, resolution chunks and single resolution, purge pages, delete, group/DNS writes, `set_protocol_testability` with rank deferred, `refresh_source_links`). `persist_parsed` marks the persisted endpoints dirty after commit. | `database.rs`, `write_behind.rs`, `endpoint_rank.rs`, `crates/leas/src/state.rs` |
| T6 | `wal_autocheckpoint=0` on every WAL pool connection and the direct connection; `checkpoint_due()` + `checkpoint_passive()`; a 10 s monitor task checkpoints only when the writer has been idle ≥ 2 s or the WAL exceeds 128 MiB. Batch-end PASSIVE stays. | `driver/mod.rs`, `database.rs`, `crates/leas/src/main.rs` |
| T8 | Reband candidate query rewritten to the `profile_stats`-driven `EXISTS` shape. No index added. | `endpoint_rank.rs` |

## Measured

Lab: `cargo nextest run -p leas-db --features perf-lab --run-ignored all wc_ --nocapture`.
Synthetic DBs in `/tmp`; debug, single-run build. These are direction-of-effect
measurements, **not** the plan's release B1–B7 gates.

| Arm | Before / old shape | After / new shape | Reading |
| --- | ---: | ---: | --- |
| Import source transaction (2,000 existing links; rank refresh in the same tx vs post-commit) | **2.698 s** lock hold | **75.9–79.5 ms** source tx; rank drained after commit (total unchanged ~2.6 s; chunk bound is 400, per-chunk max unmeasured) | lock hold ~35× shorter; total rank work unchanged |
| Re-import of 2,000 existing links | old `UPDATE last_seen_at/updated_at`: **123,600 WAL bytes, 460 ms** | `DO NOTHING`: **0 WAL bytes, 173 ms** | the rewrite is gone |
| Reband candidate, real 200 MB snapshot (pre.9 CLI, 21,220 matches) | `link_state` join: **115–123 ms** | `EXISTS`: **43 ms** | ~2.7×; the plan's gate is ≤0.5× |
| Reband candidate, synthetic 5,000 rows | 79.7 ms | 84.5 ms | no win at this size; benefit appears at the real table size/plan |
| T5: 8 writers against a 6 s write holder | ungated (`apply_link_patches_tx`, no gate): **8 busy failures**, 0/4,096 rows, 5.8 s | gated+retry: **0 busy**, 4,096/4,096 rows, 12.2 s | the gate turns busy-timeout failures into queueing (the new arm waits out the ~6 s holder) |
| T6: 20 k patch writes + reader | write phase p50 760 µs, p99 2.16 ms, max 41.6 ms; WAL 45.1 MB | idle PASSIVE 1.38 s: p99 1.68 ms, max 2.25 ms | no reader stall >500 ms; WAL under the 128 MiB cap |

The synthetic reband arm is retained as a sanity check, not proof; the 200 MB
snapshot is the app's real cardinality. The real-snapshot numbers were measured
before the rewrite with `tursodb 0.9.0-pre.9` on a copy, and the `EXISTS` shape
is the same SQL now shipped.

## Verification

- `cargo nextest run -p leas-db -p leas --no-fail-fast`: **886 passed, 3 skipped**.
- `cargo clippy --workspace --exclude leas-oracles --all-targets --all-features -- -D warnings`: clean.
- `cargo fmt --check`: clean.
- New tests:
  - `reimport_does_not_move_last_seen_or_updated`, `reimport_still_inserts_new_link`, `import_group_stamp_still_moves` (T3)
  - `rank_refresh_failure_after_commit_keeps_source_rows_and_retries` (SourceSpec) and `rank_failure_does_not_roll_back_committed_patch` (LinkSpec; both fail on the old in-tx shape)
  - `reband_expired_demotes_only_the_domain_zero_endpoint` (T8, through the shipped function)
  - `write_gate_serializes_writers`, `wal_autocheckpoint_is_disabled_on_every_pool_connection` (two held checkouts), `checkpoint_passive_preserves_rows` (T5/T6)
  - `persist_parsed_row_appears_in_the_rank_driven_page` (blocker regression: Add/Edit/Batch row visible after the page drain)
  - `link_patch_inserts_a_missing_row_and_refreshes_its_key` now asserts the rank row.
  - `bulk_upserts_are_idempotent_and_preserve_owned_fields` updated to the new no-op semantics.
- `PRAGMA user_version` unchanged; no schema/identity change.

## Limits

- The A/B is in-code shape vs shape on the same build, not a pre-change checkout;
  the old import shape is reconstructed by running the rank refresh inside the
  test transaction.
- Lab is synthetic and small; the real 200 MB numbers are the reband-query
  baseline and post-shape SQL only.
- T5/T6 numbers are debug, single-run, and the T5 holder is synthetic; they show
  direction (a busy failure becomes queueing; checkpoint does not stall readers),
  not the release gates.
- No real-feed import/Real Test was run; the production logs in the triage note
  remain the before-picture.
