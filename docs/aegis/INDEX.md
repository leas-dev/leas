# aegis/

Aegis workspace: specs, plans, ADRs, baselines. ADRs and baselines predate
this index; specs/plans were historically kept outside the repo and this
index starts with the first in-repo spec.

| File | Contents |
| --- | --- |
| `specs/2026-12-11-db-layer-read-write-optimization.md` | Draft spec for review: DB-layer read/write optimization on the 2026-12-11 evidence — T0 loaded-exec attribution lab first, then clear-name-markers retirement, sweep chunking/startup-scan guards, rank REPLACE→diff-write + index audit, sig-index decision, checkpoint gate, read-pool starvation, disk-full guard. Consistency invariants (§2) frozen: one writer, post-commit rank refresh, import `DO NOTHING`, WAL default, marker/schema-step discipline |
| `plans/2026-12-12-db-layer-read-write-optimization.md` | Implementation plan for the spec above: T0 perf-lab attribution (sweep/WAL/concurrency, rank-chunk A/B, checkpoint-writer arm), T1 name-marker retirement (strict), T2 sweep chunking, T3 lab-gated diff-write, T4 sig verdict, T5 lab-gated checkpoint gate, T6 pool, T7 disk guard, T9 backup-gated rebuild rehearsal on copy only (live file untouched while the app runs) |
| `plans/2026-12-14-tui-lookup-fixes.md` | Implementation plan for the 2026-12-14 TUI lookup critique: full-hostname/IDNA/port search predicate, Enter/Esc/Ctrl+U/Ctrl+V search field, scope-change offset/selection/multi-select reset, filtered-empty message, and debounced reload with settled aggregate refresh (no schema bump) |
| `plans/2026-12-15-tui-ux-aesthetic-fixes.md` | Implementation plan for the 2026-12-15 TUI UX/aesthetic review: pane-2 auto-height and 80x24 fix, visible multi-select/filter state with FilterPopup Apply/Cancel, Sources date fix, capability-sweep startup gate, shared grid width solver and four-group row/variant card, contextual Help, contextual pane 2/Details/Sniffer cleanup, single status/hint owner, modal/Settings/Test-menu polish, and deferred ADR decisions |
| `adr/` | Accepted architecture decision records 0001–0021 |
| `baseline/` | Baseline snapshots (`2026-09-11-initial-baseline.md`, `2026-10-12-leas-repositioning.md`) |
