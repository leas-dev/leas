# TUI UX and visual-design fixes — implementation plan

- **Status:** Ready for execution (2026-12-15); scope is the findings and
  prioritized roadmap in the committed UX review
  (`docs/guides/tui/2026-12-15-ux-design-review.md`) plus validated follow-ups
  from this session.
- **Basis:** `docs/guides/tui/2026-12-15-ux-design-review.md`; evidence
  screenshots in `docs/guides/tui/artifacts/2026-12-15-ux-design/`; prior TUI
  scenario/review docs under `docs/guides/tui/`; current source symbols listed
  under each task.
- **Evidence:** 80x24 zero-row frame (`80x24-profiles.png`), identical
  multi-select before/after PNGs (`9a9189f6…`), identical Help/Test-menu-help
  PNGs (`1d3ecc9f…`), Sources `20802d ago` frame, and the full-feed startup
  comparison (107,909 protocols vs 2,115 protocols).

## Aegis Visibility

This plan crosses shared TUI state (`AppState`, `AppMode`, pane sizing),
layout/rendering owners (`ui/mod.rs`, `ui/profiles.rs`, `ui/status_bar.rs`,
`ui/details.rs`, `ui/sources.rs`, `ui/filter.rs`, `ui/settings.rs`), and the
startup/DB capability path (`main.rs`, `ops/capability.rs`, `leas-db`). Those
owners, the app_meta startup marker, and the documented user-visible contract
make a durable plan useful. Execution route: **inline**, same branch/workspace,
sequential tasks; T1→T2→T3→T4 are independent enough to verify separately, but
T5/T6 share `profiles.rs`/`widgets/data_table.rs` and T8 depends on T1’s pane
height helper, so no worktree or parallel fan-out is warranted.
`User confirmation required: no` for the listed code/doc work; deferred
product decisions stay explicitly out of scope.

## Goal and Architecture

Fix the user-visible defects from the 2026-12-15 review in priority order:

1. Make the default 80x24 terminal usable (Profiles must show rows; pane 2
   must cap/collapse instead of consuming the screen).
2. Make selection/filter state visible and modal actions predictable
   (multi-select feedback, active state mask, FilterPopup Apply/Cancel/save,
   contextual Help).
3. Stop large feeds blocking first paint with an unmarked capability sweep.
4. Make the Profiles grid a readable four-group row with a shared width solver,
   consistent units, safe clipping, and an honest expanded variant card.
5. Tidy chrome: neutral status state, one hint owner per state, transient shell
   log row, one modal surface, de-nested Settings, consistent Test menu naming,
   flat Sniffer, consolidated Details DB block.
6. Add non-colour verdict/focus cues so the UI remains legible without colour.

Architecture stays in place: `leas` owns TUI state/rendering (`crates/leas/src`),
`leas-db` owns the protocols/rank/state query and app_meta persistence
(`crates/leas-db/src`), and the native capability verdict stays in
`leas-native::capability`. No new UI framework, no table/schema change, no
generated-file edits. `docs/aegis/plans/2026-12-14-tui-lookup-fixes.md` already
covers search-field keys/scope reset; reuse its `begin_profile_scope_change`
and debounce state if present rather than adding a second owner.

**Change Necessity:** code changes are required. The review findings are
runtime layout, rendering, key-state, formatter, and startup-order defects;
documentation or configuration edits cannot fix them. The minimum code
boundary is the TUI files listed per task, plus `ui/sources.rs`,
`ui/details.rs`, `ui/sniffer.rs`, `ui/settings.rs`, and `main.rs` /
`ops/capability.rs` / `leas-db` app_meta marker for startup gating. Deferred
structural decisions (DNS home, keymap overloading, delete-confirm policy) are
ADR work, not code in this plan.

## Tech Stack

Rust 2024 workspace; ratatui/crossterm TUI in `leas`; turso/toasty async DB in
`leas-db`; `mbx nextest` for tests; `mbx clippy` + `mbx fmt` gates. No new
dependency is expected; use existing widgets (`DataTable`, popup/block helpers,
`ThemeStyles`) and existing formatters/helpers where possible.

## Baseline / Authority Refs

- `AGENTS.md`: bug fix includes a failing test; workspace lint/test commands;
  raw-SQL ownership; no generated-file edits; README changes reported
  separately.
- `docs/guides/tui/2026-12-15-ux-design-review.md` + screenshots:
  `docs/guides/tui/artifacts/2026-12-15-ux-design/`.
- Prior plans/reviews: `docs/aegis/plans/2026-12-14-tui-lookup-fixes.md`,
  `docs/guides/tui/2026-10-14-132534-review-tui-polish.md`,
  `docs/guides/tui/2026-10-14-144700-review-colour-resize.md`.
- Current owners/symbols: `crates/leas/src/state.rs` (`PANE2_DEFAULT_ROWS` :460,
  `previous_mode` :252, grid/multi-select/filter state),
  `crates/leas/src/ui/mod.rs` (`render` :1767, `help_content` :1909,
  `render_help_overlay` :2007, `SpeedTestMenu` dispatch :820-900,
  `previous_mode` use :1129-1135),
  `crates/leas/src/ui/profiles.rs` (`GridHeaderCache` :1829,
  `render_data_grid` :1891, `multi_selected` :1939, `render_filter_strip`
  :2206), `crates/leas/src/ui/widgets/data_table.rs` (`compute_widths` :279,
  `multi_selected`/`selection_style` :505),
  `crates/leas/src/ui/filter.rs` (:57-143, FilterPopup key handling),
  `crates/leas/src/ui/status_bar.rs` (:45-140, `fit_hints` :352),
  `crates/leas/src/ui/sources.rs` (`format_updated` :135),
  `crates/leas/src/ui/details.rs` (`render` :33, `render_compact` :125),
  `crates/leas/src/ui/sniffer.rs` (:51-57 block),
  `crates/leas/src/ui/settings.rs` (:389 section names),
  `crates/leas/src/main.rs:370-378` (`clear_stale_capability_verdicts`,
  `refresh_native_testability`),
  `crates/leas/src/ops/capability.rs:30`,
  `crates/leas-db/src/database.rs:720` (`capability_version` marker) and
  `:1674` (`protocols_for_capability`).
- Manual: `docs/guides/tui-manual.md` (key/hint tables :637-706, Help overlay
  :579, stale Settings > Subscriptions examples :626).
- Known test locations to extend: UI render/state tests in `ui/mod.rs`,
  `ui/profiles.rs`, `ui/details.rs`, `ui/settings.rs`, `ui/filter.rs`,
  `ui/sources.rs`; DB marker tests in `crates/leas-db/src/database.rs:6280+`.

## Requirement Ready Check

- Requirement source refs: the committed review’s Phase 1–2 fixes and testable
  findings; draft Phase 3 items are explicitly deferred to ADR decisions.
- Goals/scope: T1–T10 below; no DNS-home move, keymap redesign, destructive
  confirm rewrite, light-theme work, or motion capture in this plan.
- Acceptance scenarios: 80x24 shows Profiles rows; Space visibly marks rows and
  footer count; Esc in FilterPopup cancels; Sources shows correct relative ages;
  large-feed startup paints before capability sweep completes; Help fits/scrolls
  and is contextual; Exit values ellipsize at 120 cols; pane2 collapses on
  unrelated tabs; status never clips the state word and popups own their hints;
  expanded panel shows resolved IPs for every domain-based endpoint host and hides
  them for IP-literal hosts, and labels Outbound as exit;
  colour-only meaning has glyphs.
- Open blocker questions: none. Decisions taken here: FilterPopup `Enter`
  applies and auto-saves, `Esc` discards, `s` remains an explicit save without
  closing; app_meta startup marker stores the support revision (data marker, no
  schema cursor bump); Help uses focus-keyed content and scroll/page keys;
  Phase 3 structural items wait for ADR.

## Compatibility Boundary

- No schema version/`PRAGMA user_version` bump, no new tables/columns, no
  migrations. A new `app_meta` DATA marker (e.g. `capability_sweep_revision`)
  is additive and self-healing: missing marker runs the sweep once; only a
  successful sweep writes it; failed sweeps retry next boot. Existing
  `capability_version` marker semantics remain intact.
- Existing DB queries/indexes and protocol verdict writer remain unchanged in
  ownership; no second capability/rejection owner.
- User-visible changes are documented in `docs/guides/tui-manual.md`; stale
  `Settings > Subscriptions`/`Speed Test menu` wording is corrected where the
  task touches it. README is not edited; report any needed README change
  separately.
- Public TUI behavior: `Esc` reverts FilterPopup instead of applying; `Enter`
  applies/saves; `?` preserves the underlying mode; `F1`/pane sizing remains
  available; no keymap removals in T1–T10.

## Ripple Signal Triage

- **Shared contract/owner:** `AppMode`/`AppState` modal and filter state,
  `DataTable` width/multi-select rendering, status/hint ownership across
  overlays, and the startup capability sweep ordering. Canonical owners remain
  `ui/mod.rs` for mode/render chrome, `ui/filter.rs` for FilterPopup state,
  `ui/profiles.rs` + `widgets/data_table.rs` for grid columns/selection,
  `ops/capability.rs` + `leas-db` app_meta for the sweep marker.
- **Producer/consumer:** status-bar `fit_hints`/state text is consumed by every
  pane/overlay; grid width computation is consumed by `GridHeaderCache` and
  `DataTable` body rendering; startup sweep writes protocol verdicts read by
  capability badges. Verification must cover both sides of each seam (style
  and body, header cache and body widths, marker and sweep invocations).
- **Source-of-truth/fallback/retirement:** no duplicate filter-state owner;
  no old “Esc applies” filter branch; no old pre-draw unconditional sweep; no
  second status hint set inside modal popups; no nested Sniffer border. Remove
  obsolete branches in the same task rather than retaining compatibility shims.
- Expanded verification: render tests assert both computed widths and rendered
  cell text; capability tests assert marker skip/retry on a real temp DB.

## Change Necessity

- **T1–T10:** code required; see Goal/Change Necessity above. Each task names
  the minimal file set and observable test; no new module unless an existing
  helper cannot own the logic.
- **Docs task (T11):** docs/config-only change; no executable behavior.
- **Deferred (T12):** ADR/design-only; no code until accepted.

## TDD Route

- **Mode:** `auto`
- **Decision:** **strict** for T1–T10 where behavior/state/layout/rendering
  changes (bugfix + consumer-visible render/state/DB contracts), **skipped**
  for T11 documentation only, **not run** for T12 deferred ADR items.
- **Authority:** writing-plans auto policy + `AGENTS.md`: “A bug fix includes a
  test that fails without the fix.”
- **Test posture:** write a failing regression/render/state test for each
  user-visible case before implementation; use deterministic injected clocks
  (`format_updated` takes `now`), state fixtures, and render buffers rather
  than sleeps/screenshots in unit tests. Reuse existing TUI test harnesses and
  `TestBackend` patterns; do not add screenshot assertions to nextest.
- **Verification:** targeted `mbx nextest run -p leas <filter>` after each
  task; DB marker tests with `mbx nextest run -p leas-db capability` (or the
  new test filter); after the final edit, `mbx fmt`, authoritative workspace
  clippy, and `mbx nextest run --workspace` Summary line. Run a manual
  `tui-test` 120x40/80x24 color walkthrough against a sanitized sandbox for
  visual proof of T1/T6/T7/T8/T10 changes.

## Plan Pressure Test

- **Owner/contract fit:** existing owners cover every task; T2’s filter pending
  mask needs one field/helper in `AppMode::FilterPopup` (or `AppState`) and no
  second page-bits authority; T4’s marker belongs to `leas-db` app_meta beside
  the existing capability marker; T5’s solver stays in `data_table.rs` and is
  called by `GridHeaderCache`.
- **Higher-level path:** auto-height pane 2 + collapsible drawer replaces the
  fixed 16-row constant instead of adding terminal-specific hacks; one width
  solver replaces separate header/body arithmetic; one sweep gate replaces
  unconditional boot loading. No new architecture owner or dependency.
- **Verification scope:** layout tests at 80x24/120x40/100-width, render-buffer
  assertions for selection/hints/help/modals, formatter clock tests, DB
  marker skip/retry tests, full workspace gate plus a manual color walkthrough.
- **Executability:** tasks have exact files, bounded changes, observable
  outcomes, and explicit retirement lines; proceed in order T1→T11, with T12
  parked. Pass.

## Tasks

### T1 — Pane sizing: never render a zero-row Profiles grid (strict)

Files: `crates/leas/src/state.rs` (`PANE2_DEFAULT_ROWS`, pane-height helper),
`crates/leas/src/ui/mod.rs` (compact `<20`/layout render around :1750-1850),
`crates/leas/src/ui/profiles.rs` (`render_data_grid` :1891, inset guard).

- **RED:** add layout/state tests: at 80x24 with default state, Profiles gets a
  positive table body height and selects a row; at 120x40 the existing split is
  preserved; a user-resized pane2 height is clamped; the `<20` compact branch
  still renders full content; `render_data_grid` never early-returns because an
  inset consumed all rows.
- **GREEN:** add a pure `pane2_height(area, tab, user_height)` (or equivalent)
  that reserves pane-1 filter/footer and a minimum profile body, caps default
  16 to available height, and returns compact/collapsed height for tiny
  terminals; use it in both layout branches and clamp stored resize; keep F1
  compact working; ensure the grid body receives at least one row or renders
  an explicit empty-state message instead of a blank box.
- **Repair Track:** fixes 80x24 zero-row blocker and blank-grid confusion.
- **Retirement Track:** remove the fixed default assumption that pane 2 always
  owns 16 rows at small heights; no second height calculation in `profiles.rs`.
- **Verify:** new layout/render tests; `mbx nextest run -p leas` filtered to
  layout/profiles tests; manual 80x24 capture shows profile rows.

### T2 — Multi-select feedback, visible state mask, FilterPopup semantics (strict)

Files: `crates/leas/src/ui/profiles.rs` (`render_data_grid` :1939
`multi_selected`, `render_filter_strip` :2206, row/cell rendering),
`crates/leas/src/ui/widgets/data_table.rs` (`selection_style`/multi marker if
needed), `crates/leas/src/ui/filter.rs` (:57-143), `crates/leas/src/state.rs`
(multi-select/filter state and reuse of `begin_profile_scope_change`),
`crates/leas/src/ui/status_bar.rs` if footer count lives there.

- **RED:** tests: Space toggles a row and the rendered `DataTableState`
  contains that row index; the grid/style visibly marks selected rows; the
  filter strip shows `N selected`; active page-filter mask renders as visible
  chips/count (`States k/7`); changing scope clears multi-select and resets the
  view; FilterPopup `Esc` reverts pending bit edits and does not reload/save;
  `Enter` commits, reloads, and persists; `s` saves pending edits without
  closing; dirty indicator exists between edit and save/apply; empty-mask
  prevention remains.
- **GREEN:** map `AppState.multi_select` to visible row indices passed to
  `DataTableState`, apply a distinct row style/marker (`selection_style` or
  glyph), and show count in the filter strip. Give FilterPopup a pending
  mask snapshot (in the mode payload or state); `Esc` restores the committed
  bits with no reload/save; `Enter` commits, calls `begin_profile_scope_change`
  and reloads, then saves config (log on save failure); `s` saves pending
  without closing and marks clean; keep `r` reset limited to pending bits.
  Render active mask bits and multi-select count beside View/search. Update the
  popup hint line to advertise the exact keys.
- **Repair Track:** stops invisible selection and silent filter mutation.
- **Retirement Track:** delete the empty `multi_selected` literal and the old
  `Esc`-applies branch; no duplicate state-mask rendering path.
- **Verify:** state/render/filter tests; `mbx nextest run -p leas` filtered to
  filter/profiles tests; check Space before/after frames differ.

### T3 — Sources relative-date bug (strict)

Files: `crates/leas/src/ui/sources.rs` (`format_updated` :131-145 and tests).

- **RED:** clock-injected tests: `format_updated(Some(now - 2*86_400), now)` →
  `2d ago`; same-day/now → `today`; `None` → `—`; future timestamp degrades to
  `today` or `0d` without panicking; a Unix epoch value with a 2026 `now` does
  not render `20802d ago`; existing Sources table render assertions stay green.
- **GREEN:** change `format_updated(last_refreshed: Option<i64>, now: i64)` to
  compute `now.saturating_sub(secs) / 86_400` (with `now` supplied from the
  existing clock/`now_epoch` helper at call sites); clamp negative future ages
  to `today`; keep compact `Nd ago` formatting. Update call sites at source/
  group row construction; no timezone/formatting ownership change.
- **Repair Track:** fixes epoch-days-as-age trust bug.
- **Retirement Track:** remove the old `secs / 86_400` formula; no duplicate
  relative-date formatter in Sources (reuse DNS/Details helpers only if they
  already match semantics).
- **Verify:** Sources unit tests; `mbx nextest run -p leas sources` (or filter);
  sanitized Sources frame shows `3d ago`/`today`, never `20802d ago`.

### T4 — Gate capability sweep and keep large-feed startup non-blocking (strict)

Files: `crates/leas/src/main.rs:360-390`,
`crates/leas/src/ops/capability.rs:30`,
`crates/leas-db/src/database.rs` (app_meta marker helpers/tests :713-735,
:6280+), possibly `crates/leas/src/ops/events.rs`/status/Tasks for progress.

- **RED:** DB/capability tests on a temp DB: first call with revision R needs
  and performs the sweep, then stores the marker; second call with same R and
  no dirty stamp skips `protocols_for_capability` (assert no sweep/write);
  revision R+1 or a dirty import stamp runs again; a failed sweep does not
  stamp the marker and retries next time; the existing `capability_version`
  stale-verdict behavior remains unchanged. Add an ingestion test (extend
  `protocol_from_parsed_stores_the_final_capability_verdict` in `state.rs`)
  proving a newly imported protocol is classified at write time without waiting
  for a boot sweep, and a startup-order helper test proving the sweep decision
  is not awaited before the first frame decision (or isolate the sweep into a
  scheduled task).
- **GREEN:** rely on ingestion-time classification as the canonical path for
  new protocols: `state::protocol_from_parsed` (`state.rs:647-674`) already
  stores `ops::capability::verdict` and every import path uses it; add a
  regression test for that seam rather than introducing a version-only gate
  that could leave post-boot imports unclassified. Add an additive `app_meta`
  marker (e.g., `capability_sweep_revision`) plus an import-set dirty stamp for
  any writer that bypasses ingestion classification; skip the full
  `refresh_native_testability` sweep only when the stored revision equals
  `SUPPORT_REVISION` and the dirty stamp is clear. When a sweep is needed,
  start it outside the pre-draw path (after initial UI/event loop starts, e.g.
  a background task using the existing DB handle/event channel), publish
  progress to Status/Tasks or a startup toast when it exceeds a small
  threshold, and avoid blocking user input. On success stamp the marker and
  clear the dirty stamp; on error log and leave them stale for retry.
- **Repair Track:** removes minutes-long blank startup on large feeds.
- **Retirement Track:** remove unconditional pre-event-loop
  `refresh_native_testability` call; no second sweep path/owner.
- **Verify:** new marker/gating tests; `mbx nextest run -p leas-db capability`
  and targeted `leas` startup/capability tests; controlled large-feed timing
  check (protocol count vs first-frame time) after implementation.

### T5 — One grid width solver, safe clipping, separator removal (strict)

Files: `crates/leas/src/ui/widgets/data_table.rs` (`compute_widths` :279,
render :354-520), `crates/leas/src/ui/profiles.rs` (`GridHeaderCache` :1829,
`render_data_grid`, column builder around :1891-1960).

- **RED:** width tests for 15-column Profiles at 120, 100, and 80 cols:
  `sum(col_widths) + spacing + scrollbar + inset <= available`; no column gets
  width 0 before it is dropped; drop order removes separator/Exit/Out/Speed
  before protected Address/Real columns; header cache and body compute the
  same widths; Exit/IP cells ellipsize (`…`) rather than mid-token cutting;
  the synthetic 120x40 layout matches expected header/body alignment.
- **GREEN:** define a shared width solve in `data_table.rs` (or a private
  helper used by both `compute_widths` and `GridHeaderCache`) that subtracts
  inter-column spacing, scrollbar and grid inset before assigning fixed/flex
  columns; make `GridHeaderCache::rebuild` use it rather than summing widths;
  clamp `remaining` without starving trailing columns silently; pass an
  ellipsis-aware clipped cell for long exit/address values. Remove the three
  literal `│` separator columns from Profiles and adjust column definitions/
  drop priority. Keep Details pane widths unaffected.
- **Repair Track:** fixes Exit truncation/zero-cell columns and header/body
  disagreement.
- **Retirement Track:** remove duplicate width-sum logic and old separator
  columns; no compatibility hard-coded widths.
- **Verify:** new width/header/render tests; `mbx nextest run -p leas` filtered
  to data_table/profiles; visual 120x40/100-width check.

### T6 — Profiles row language, expanded variant card, unit consistency (strict)

Files: `crates/leas/src/ui/profiles.rs` (cell writers, expanded panel around
:750-1100 and :1214+), `crates/leas/src/ui/details.rs` (:229-250 fields and
formatters), `crates/leas/src/ui/widgets/data_table.rs` (grouped header/zebra
style if widget-level), tests in both UI files.

- **RED:** render tests assert: grouped/units header labels; a row exposes four
  scannable groups (status+flag, address:port, protocol+transport/security,
  verdict block) with real delay/stability readable; Speed/Exit no longer
  needed in the main row at 120 cols (or compactly shown without starvation);
  blank/missing values use one sentinel; grid and Details format the same
  speed/stability units (`10.7 MiB/s`, `6/6`); expanded panel shows the
  `Resolved IPs` line for every domain-based endpoint host (even when it
  repeats the Address) and hides it for IP-literal endpoint hosts, labels
  `Outbound` as the exit IP, shows a clean two-line variant card (no welded
  rule header, no duplicate active marker), and omits/zero-fills absent
  columns deliberately.
- **GREEN:** implement the four-group row and grouped header with units;
  add subtle zebra row styling and non-colour verdict glyphs/badges; add one
  shared speed/stability formatter used by grid, expanded panel and Details;
  rebuild the expanded panel rows as a two-line variant card with consistent
  labels/units; derive host kind (domain vs IP literal) to show resolved IPs
  for domains and hide that line for IP literals; keep detail pane facts
  unchanged except formatting consistency. Update help/manual column
  descriptions in T11.
- **Repair Track:** fixes ambiguous unitless verdicts and expanded-panel
  readability without changing data queries.
- **Retirement Track:** remove duplicated unit formatting and the old expanded
  rule-header renderer; no second panel-column definition.
- **Verify:** render tests; existing profiles/details tests updated for new
  visible labels/units; manual color 120x40 check (expanded and row states).

### T7 — Responsive, contextual Help overlay and mode preservation (strict)

Files: `crates/leas/src/ui/mod.rs` (`help_content` :1909,
`render_help_overlay` :2007, mode transitions :820-900 and `previous_mode`
:1129-1135, tests), `crates/leas/src/types.rs` if `AppMode` needs a stored
help-return state, `crates/leas/src/ui/status_bar.rs` (Help hints if needed).

- **RED:** render tests: Help dialog width fits terminal (`min(term-4,
  content-max + borders)`) and long descriptions wrap rather than truncate;
  wrapped-row count determines popup height; when content exceeds body height
  a page/scroll indicator and page keys work; at 80x24 the last rows are
  reachable; Help content differs for Profiles, each pane-2 tab, Settings
  sections, Test menu, FilterPopup and AddServer; `?` from SpeedTestMenu stores
  the menu mode and closing Help restores it (no jump to List/Profiles); `g`
  row describes the actual Sources destination; no Help popup renders a blank
  body (generic fallback still explains Tab/?/Quit).
- **GREEN:** add a wrapped-row layout helper for the Help popup and paging/
  scrolling state keyed to the active help overlay; render only on-screen
  wrapped rows with a `more` marker; key `help_content` on `(focused pane,
  active tab, mode, SettingsSection)`; use saved `previous_mode` for Help
  opened from menus/forms and restore on Esc; update flash/hint text
  accordingly. Replace the stale `g` copy and ensure FilterPopup/AddServer have
  explicit key rows. Update manual Help tables in T11.
- **Repair Track:** fixes clipped/stale help and lost menu state.
- **Retirement Track:** remove fixed popup width/height formula, stale
  `Settings > Subscriptions` string, and mode-losing Help transitions.
- **Verify:** Help layout/content/state tests; `mbx nextest run -p leas` help/
  mode tests; 120x40 and 80x24 manual frames.

### T8 — Contextual pane 2, consolidated Details, flat Sniffer (strict)

Files: `crates/leas/src/ui/mod.rs` (pane-2 layout/render and tab context),
`crates/leas/src/ui/details.rs` (:33-125, DB aggregate render and compact),
`crates/leas/src/ui/sniffer.rs` (:51-57), `crates/leas/src/state.rs` (pane2
height/context state if not from T1).

- **RED:** tests: on Sniffer/DNS/Sources/Logs with pane2 Details, pane2 renders
  collapsed/summary height unless user expands; on Profiles/Details/Metrics/
  Tasks expected heights remain available; T1’s 80x24 rows stay positive;
  Details DB block appears once with `Global | View` columns (no duplicated
  `proven/untested/failed/other` blocks); Link scroll shows overflow indicator
  when clipped; Sniffer renders no nested inner border glyphs and uses a flat
  empty-state; long server Address clips with ellipsis, not a mid-token cut.
- **GREEN:** add pane-2 contextual collapse/summary driven by active pane-1
  tab and user expansion, reusing T1’s height helper; consolidate Details DB
  aggregates into one `Global | View` render; add a subtle scroll indicator/
  continuation marker for clipped Link fields; give Sniffer a flat empty-state
  and remove its inner `Block`; ellipsize long address values in Details
  label/value cells. Keep `render_compact` consistent with the narrow layout.
- **Repair Track:** fixes wasted bottom half, clipped Details, duplicate DB
  block, and nested Sniffer frame.
- **Retirement Track:** delete duplicate DB block render branch and Sniffer
  inner border; no separate pane-2 height constant.
- **Verify:** layout/Details/Sniffer render tests; 80x24/120x40 manual check.

### T9 — One status/hint owner, neutral connection state, transient log line (strict)

Files: `crates/leas/src/ui/status_bar.rs` (:45-140, `fit_hints` :352, tests),
`crates/leas/src/ui/mod.rs` (shell log row around :1767 and overlay hint
ownership), `crates/leas/src/ui/logs.rs` (in-pane hint bar if duplication),
`crates/leas/src/ui/filter.rs` / popup renderers (hint ownership), Sources hint
call site.

- **RED:** tests: state label is full and neutral (`○ Disconnected`/`●
  Connected`) at 120 cols even when hints overfit; mode prefix is separated
  from connection state (`Speed Test · Disconnected` / neutral pill); `fit_hints`
  drops low-priority groups first and never starts with `…`; primary action
  and Help/Quit budget behavior matches the manual; modal popups (Test menu,
  Filter, Help, Settings) do not also print contradictory global action hints;
  Logs in-pane hints and status hints agree; shell log row hides when no event/
  idle and shows a transient recent message only when present.
- **GREEN:** implement a priority-aware hint fitting function (keep state label
  reserved before fitting hints), neutral styling for disconnected, separate
  mode/state formatting, a single hint owner per modal (popup footer only),
  and a transient shell log line (clear/auto-hide after timeout or next
  interaction; keep Logs tab authoritative). Remove leading `…` truncation from
  Sources hints by fixing the fitter/drop segments. Update hints manual in T11.
- **Repair Track:** fixes clipped state, red idle state, duplicated/confusing
  hint bars and permanent chrome row.
- **Retirement Track:** delete duplicated hint strings in modal renderers and
  permanent empty log-row rendering; no second state label path.
- **Verify:** status/fit_hints/log/modal hint tests; manual hint table check.

### T10 — Modal surfaces, Settings de-nesting, Test menu naming/hierarchy (strict)

Files: `crates/leas/src/ui/settings.rs` (render/popup sections),
`crates/leas/src/ui/mod.rs` (overlay frame/render around :1750-1770; Test menu
items :820-900 and :1540), `crates/leas/src/ui/filter.rs` (popup render),
`crates/leas/src/ui/tasks.rs` if empty-state wording lives there, tests.

- **RED:** tests: Test menu title/status/Tasks empty-state all use one name
  (`Tests`/`Test menu` choice recorded; pick `Tests` consistently or retain
  `Speed Test` everywhere); target editor has a compact summary mode with
  action rows grouped under `Selected`, `Batch`, `Maintenance`, `Danger`;
  destructive action carries a danger label/style and disabled row names its
  reason; Settings renders one outer surface without nested `Block` borders
  around Search/Sections/Values/Help (section bands/dividers instead), title
  shows dirty marker; Help/Filter/Test popups clear the backdrop and use one
  border + footer hints (no leftover shell border fragments).
- **GREEN:** implement the chosen Test menu naming/grouping and target summary;
  draw modal backdrop/filled surface before content, unify title/footer border
  rendering; restructure Settings layout to one panel with bands/rules and
  move field legend into a single help band; ensure key handling and button
  semantics remain unchanged except visual grouping. Update manual naming in
  T11.
- **Repair Track:** fixes modal visual clutter and terminology drift.
- **Retirement Track:** delete old Test menu copy/group separators and nested
  Settings/Settings Search/Values block wrappers; no duplicate title strings.
- **Verify:** render/copy tests; existing settings/help/filter tests; manual
  120x40 check.

### T11 — Manual and user-facing docs sync (skipped TDD)

Files: `docs/guides/tui-manual.md` (key tables :637-706, Help overlay :579,
Test menu wording :221-226, Settings examples :626, `g` key row :702, status
table :620-626, Sources/Help references), possibly `docs/guides/tui/` review
cross-link if needed.

- Update `Esc`/`Enter`/`s` FilterPopup semantics, pane 2 auto-height/F1, Help
  context/paging keys, `g` destination (Sources, not `Settings >
  Subscriptions` at manual lines :626 and :702), Test menu name/grouping
  (`Speed Test menu` / `Test menu` wording), neutral connection status (`Disconnected`
  red at :621), one hint owner, and non-colour verdict glyphs. Remove every
  stale `Settings > Subscriptions` reference where the key actually jumps tabs.
  Do not edit README; list any README updates separately in the final report.
- **Verify:** docs link check (resolve every relative link under `docs/guides/tui`),
  grep for stale strings (`Settings > Subscriptions`, old Test menu wording),
  manual scenario smoke against the sanitized fixture.

### T12 — Deferred ADR decisions (not execution scope)

No code until an accepted ADR records the decision:
1. One home for DNS (pane-1 DNS tab vs Settings → DNS): keep both only with an
   explicit ownership reason; Sources tab remains source manager and stale help
   is fixed in T7/T11.
2. Keymap simplification: reduce per-tab single-letter overloading and reconcile
   `Enter` set-active vs `Ctrl+Enter`/`Ctrl+G` connect.
3. Destructive confirmation policy across Profiles/Sources/Tasks/Routing
   rules (always confirm, inline confirm, or undo).
4. Any future pane-2 drawer persistence/telemetry decisions beyond per-session
   height.

## Verification Matrix

| Task | Targeted checks | Manual/evidence |
|---|---|---|
| T1 | pane/layout tests; profiles render tests | 80x24 frame shows rows |
| T2 | state/render/filter tests; multi-select before/after differ | filter popup/selected strip frames |
| T3 | clock-injected `format_updated` tests | Sources `3d ago`/`today` frame |
| T4 | DB marker skip/retry tests; capability tests | large-feed first-frame timing |
| T5 | width solver/header/body/ellipsis tests | 120/100-col layout check |
| T6 | render/label/unit tests | expanded row + aligned grid frame |
| T7 | help fit/context/mode tests | 120x40 and 80x24 help frames |
| T8 | pane2/Details/Sniffer render tests | tab walkthrough frames |
| T9 | hint/state/log tests | status/hint frames |
| T10 | menu/settings/modal render tests | Settings/Test menu frames |
| T11 | link/grep checks; docs diff | manual smoke |
| Final | `mbx fmt`; `mbx clippy --workspace --exclude leas-oracles --all-targets --all-features -- -D warnings`; `mbx nextest run --workspace` Summary line | sanitized tui-test walkthrough |

## Risks and Mitigations

- **Layout changes can regress 120x40 or compact `<20` layouts:** T1 tests both
  boundary sizes and keeps `F1`; T8 consumes the same helper rather than adding
  another height formula.
- **Filter pending-state change can interact with existing search/scope
  debounce:** reuse `begin_profile_scope_change`; tests cover search mutation,
  view cycle, page filter apply/cancel, and multi-select reset.
- **Capability marker semantics could hide a needed sweep after upgrade:** only
  stamp on successful sweep of the current `SUPPORT_REVISION`; retain retry on
  failure and test revision bump; existing `capability_version` clear remains
  untouched. Background sweep must not race import writers: route through the
  existing capability owner/DB single-writer path and test DB errors.
- **Width solver changes may clip Details/other tables sharing `DataTable`:**
  keep solver parameterized by spacing/scrollbar/inset and run existing
  data-table tests beyond Profiles.
- **Visual-only changes have no unit assertions:** widget render tests check
  borders/labels/hint ownership; manual sanitized `tui-test` frames verify
  palette/typography; never commit real-account screenshots.

## Retirement and Compatibility

- Obsolete branches removed in the task that replaces them: fixed pane-2
  height assumption; empty multi-select set; Esc-applies FilterPopup branch;
  epoch-days Sources formula; pre-draw unconditional capability sweep;
  separate header width sum and literal grid separators; old expanded panel
  rule header/unit formatting; fixed Help dimensions and stale Help copy;
  duplicated Details DB block and Sniffer inner border; duplicated modal hint
  strings/permanent log row; nested Settings/Settings Search/Values wrappers.
- No schema cursor bump, no retained compatibility fallback, no second owner.
  Existing data stays readable; a missing capability marker simply triggers
  one sweep as today.

## Self-Review

- Approved scope coverage: all review findings T1–T10 are assigned; deferred
  Phase 3 items T12 are explicit; docs and README separation named.
- Placeholders: none; every task names files, test focus, and verification.
- Owner/type consistency: no duplicate filter/height/width/capability owner;
  exact existing symbols are referenced.
- Compatibility: additive app_meta data marker only; no schema migration; no
  generated files; manual updated.
- Verification: strict tests for behavior tasks, clock/state/render/DB seams,
  full workspace gate after final edit; manual sanitized visual pass for
  presentation changes.
- Execution handoff: **inline** execution, same branch/workspace; sequential
  task verification and scoped commits after each verified task; do not start
  T12 without an accepted ADR.
