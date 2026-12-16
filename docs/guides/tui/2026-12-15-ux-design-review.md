# Review: leas TUI UX and visual design (2026-12-15)

A hands-on walkthrough of every pane-1 tab, every pane-2 tab, and the main overlays, driven through
`tui-test` at 120x40 and 80x24 with colour enabled. This pass covers layout, visual hierarchy, wording,
states and novice first-impression UX. It does not evaluate mouse input, light themes, animation, or
network behaviour.

All committed screenshots use a **sanitized synthetic snapshot**: schema 25, 582 endpoints / 2,115
protocols derived from a real store with every address, hostname, SNI, source name/URL and identifier
replaced (for example `example.com`, `203.0.113.x`, `198.51.100.x`, `example.net`). No real server
credentials, share URLs or account-specific hosts are committed. Full-feed startup evidence was measured
separately on the real store and is reported numerically only.

## Verdict

The dark theme, selection band and four-pane structure are coherent and recognisably a modern TUI. The
product still reads as a power-user ops console rather than an everyday client: too many surfaces
compete at once, the main grid encodes verdicts in hard-to-decode numbers, and several states are
either invisible or clipped. The 80x24 default view is currently broken for new users.

| Severity | Count | Findings |
|---|---|---|
| blocker | 1 | 80x24 renders zero Profiles rows |
| major | 8 | Invisible multi-select; large-feed startup blocks first frame; grid over-packing and clipped Exit; Help truncation/context; permanent 16-row pane 2 and clipped Details; status/hint duplication and clipping; Filter popup has no cancel and hides the active state mask; Sources `20802d ago` relative-time bug |
| minor | 7 | Sniffer nested frame; Settings nested boxes; Test menu naming/hierarchy; expanded-panel header and unit collisions; grid vs Details formatting drift; Sources leading `…` and column balance; colour-only verdict encoding |
| good | — | Coherent dark palette, strong full-row selection, clear active tab and pane borders, readable Details label/value contrast, clean DNS table |

## Method and limits

| Field | Value |
|---|---|
| Run at | 2026-12-15 16:00 +0500 |
| App under test | leas 0.1.0, debug binary `target/debug/leas` |
| Harness | `mcp-tui-test` driven in-process (Python 3.14, pyte) |
| Captures | 120x40 and 80x24, dark default theme, truecolor (`NO_COLOR` unset in the child environment) |
| Fixture | sanitized schema-25 snapshot: 582 endpoints / 2,115 protocols, `config.json` with `check_on_startup` off |
| Full-feed probe | real schema-25 snapshot: 82,432 endpoints / 107,909 protocols |
| Screenshots | [artifacts/2026-12-15-ux-design/](artifacts/2026-12-15-ux-design/) |

Limits:

- Only the dark default theme was captured. A light-theme pass is still needed.
- No motion or GIF capture was taken; all observations are still frames after reaching a stable screen.
- Full-feed screenshots were not committed because they contain personal endpoints/sources; the real
  run was used for startup timing, density and the truncated-Exit observation.
- `Input`/`Export`/`Tasks` destructive flows were only captured in their idle states.

## What looks good

- **Dark palette** is cohesive: deep near-black canvas, blue selection band, cyan focus borders,
  muted grey labels and white values. 2,491 cells carry colour in the Profiles capture, and the palette
  does not fight the terminal defaults.
- **Full-row selection** on Profiles, DNS and Sources is clear at a glance.
- **Active tab marker** via `[brackets]` plus the pane-title border is unambiguous, even without colour.
- **Details label/value columns** have good contrast and a calm rhythm; the Link column reads cleanly.
- **DNS tab** is the cleanest pane-1 screen: simple aligned columns, one status marker, no excess chrome.
- **Settings Help band** and the `· saved / ○ at default / * unsaved / › selected` legend explain
  provenance better than most TUIs.
- **Test menu domain selector** (`[Active] Purgatory All`) and checkbox states are legible.
- **Status colours** suit a terminal: green/red/amber are reserved for verdicts, not decoration, in the
  table body.

## Findings

### 1. Blocker: 80x24 renders zero Profiles rows

![Profiles at 80x24](artifacts/2026-12-15-ux-design/80x24-profiles.png)

At the default 80x24 terminal the Profiles pane shows:
- the tab strip and filter strip,
- an entirely blank grid area,
- the footer `Server: gw-316.example.com:2053   rows 1-200 of 447`,
- and the Details pane below.

No profile can be selected or acted on, yet the footer claims rows exist. The same result was
reproduced on the full 82k-endpoint feed (`rows 1-200 of 337`). Pane 2 defaults to a fixed 16 rows
(`PANE2_DEFAULT_ROWS`); at 24 terminal rows the compact layout does not trigger (it only compacts below
20 rows). Pane 1 gets 6 outer rows, leaves 4 inner rows; the filter strip and footer consume 2, leaving a
2-row grid area, and `render_data_grid` insets by 2, so the table receives height 0 and early-returns.
F1/compact is the only escape and nothing hints that it exists.

**Fix:** derive pane-2 height from available rows, cap it so pane 1 always keeps at least ~6 data rows,
and never render a table with zero body height. Keep user resize per session.

### 2. Major: multi-select is invisible

Before/after captures with identical content:
- [120x40-profiles.png](artifacts/2026-12-15-ux-design/120x40-profiles.png)
- [120x40-profiles-after-space.png](artifacts/2026-12-15-ux-design/120x40-profiles-after-space.png)

The two PNGs are byte-identical (SHA-256 `9a9189f6…`) and their captured text is identical after
pressing `Space` on the selected row. `Space` is advertised in Help (`Toggle multi-select`) and changes
`AppState.multi_select`, but the grid passes an empty `multi_selected` set to `DataTableState`, the row
style ignores `multi_select`, and no footer count appears. The only visible effect is a later `d`
deleting more rows than expected.

**Fix:** render a checked marker or row tint for selected rows and a `N selected` strip, or remove the
feature until it can be shown.

### 3. Major: large-feed startup blocks the first frame

Controlled comparison, same binary and config:
- Full real store: **82,432 endpoints / 107,909 protocols** → ~130 s to first frame, 100% user CPU
  sampled before the first frame (a 181 s script including all tab captures; the boot probe alone
  measured 129.8 s).
- Sanitized subset: **582 endpoints / 2,115 protocols** → **1.5 s** to first frame.

The source path matches: `main.rs` calls `refresh_native_testability` before entering the event loop,
and `protocols_for_capability` loads and decodes every protocol on each boot. A user with a large feed
sees a blank terminal for minutes with no splash, progress or cancel.

**Fix:** gate the full capability sweep on `app_meta.capability_version` / `SUPPORT_REVISION` so it runs
only after an upgrade, move what remains off the pre-draw path, and show startup progress if open takes
more than ~200 ms.

### 4. Major: Profiles grid is over-packed and clips its exit column

![Profiles at 120x40](artifacts/2026-12-15-ux-design/120x40-profiles.png)

The grid is the main workplace, but its language is too dense for a novice:
- three literal `│` separators consume cells for decoration,
- `Fast`/`Real`/`Speed` are unitless numbers (`34`, `249`, `10.7`),
- `Stab` is encoded as `6/6·6`, `7/11·6`, `2/3·1`,
- `Out` and `Exit` are separate columns; `Exit` is the first fixed column to starve.

Width arithmetic on a 120-column terminal: pane inner 118 → grid area 118 → after inset 116 →
scrollbar leaves 115 → minus 14 inter-column spacings gives 101 available cells, while the 15 fixed
columns sum to 109. `compute_widths` clamps `Exit` to 6 of its 14 cells, so the live real-feed frame
showed exit IPs clipped mid-octet with no ellipsis. At 100 columns, `Exit` drops and `Stab` is
truncated while `Speed` and `Out` get zero cells; all 15 columns only fit at 128 columns. The committed
sanitized frames have no geo lookup, so their `Flag`/`Out`/`Exit` cells read `—`; the Exit truncation
and flag behaviour are evidenced by the full-feed run and the width solver, not by these PNGs.

**Fix:** one shared width solver for header and body (columns + spacing + scrollbar + inset), drop the
`│` separators, ellipsize clipped addresses, and collapse the row into four groups:
`status+flag / address:port / protocol+transport+security / verdict block (delay+stab)`. Move Speed and
Exit to Details or the expanded panel; add units once in the column header or once in the value.

### 5. Major: Help overlay truncates and loses context

![Help overlay](artifacts/2026-12-15-ux-design/120x40-help.png)

- The dialog is fixed at width 52, cutting descriptions mid-word: `Navigate protocol variants (p`,
  `Set as active server / Activa`, `Open Settings popup at Subscr`, `Open speed test menu (endpoin`.
- Profiles help has 22 rows; at a 24-row terminal the bottom rows are clipped with no scroll indicator
  ([80x24-help.png](artifacts/2026-12-15-ux-design/80x24-help.png)).
- `g` is documented as `Open Settings popup at Subscriptions`, but the actual key jumps to the Sources
  tab; `SettingsSection` has no Subscriptions variant. This is stale copy, not a duplicated screen.
- Pressing `?` inside the Test menu opens the Profiles help and loses the menu state; closing help
  returns to List instead of the menu
  ([120x40-test-menu-help.png](artifacts/2026-12-15-ux-design/120x40-test-menu-help.png), byte-identical
  to `120x40-help.png`: both SHA-256 `1d3ecc9f…`).

**Fix:** size the dialog from terminal width and wrapped content, add scrolling/paging with a
`more` indicator, compute rows from keyed state `(mode, focused pane, active tab)`, save/restore the
previous mode, and correct the `g` copy. FilterPopup and AddServer need their own rows or an explicit
“no shortcuts here” state rather than falling through to a generic pane.

### 6. Major: pane 2 is permanent, clips, and duplicates the DB block

![Details pane](artifacts/2026-12-15-ux-design/120x40-details.png)

Pane 2 stays 16 rows tall on every pane-1 tab. On Sniffer, DNS, Sources and Logs it shows Details for a
selected profile from another view, consuming half the screen. Its own contents are clipped:
- Link cuts below `Stability 6/6` with no scrollbar or continuation cue.
- DB prints `proven / untested / failed / other` twice (global and `Active`), then the second block
  ends mid-list at `untested 187` in the committed synthetic frame (the full-feed frame ended at
  `untested 5`).
- Long server addresses clip at the column edge (`gw-316.example.com` becomes `gw-316.example.co`).
- Sniffer draws a second border inside the pane-1 border
  ([120x40-sniffer.png](artifacts/2026-12-15-ux-design/120x40-sniffer.png)), wasting 2 rows/cols and
  breaking the frameless rhythm of the other tabs.

**Fix:** make pane 2 a collapsible context drawer: one-line summary on unrelated tabs, auto-expanded
for Details/Metrics/Tasks, remembered height per tab. Replace the duplicated DB blocks with one
`Global | View` block; add a scroll indicator to Link; remove Sniffer’s inner `Block`. A compact
Details summary header (host/protocol/verdict/exit) that expands into the fact sheet would fit a
drawer better than a fixed 16-row sheet.

### 7. Major: status bar and hint bars compete, clip and duplicate

Evidence frames: [Profiles](artifacts/2026-12-15-ux-design/120x40-profiles.png),
[Test menu](artifacts/2026-12-15-ux-design/120x40-test-menu.png),
[Logs](artifacts/2026-12-15-ux-design/120x40-logs.png).

- At 120 columns the idle state is clipped to `Disconnecte` while hints survive; rendered in red like
  an error.
- Mode and state are glued together: `Speed Test Disconnected`, `Settings > GUI Disconnected`.
- The Test menu shows popup hints (`Space toggle · ←/→ domain · s save · r reset · Esc close`) plus
  status-bar hints (`[↑↓] Navigate [Enter] Select [Esc] Close`) plus the `Speed Test` mode prefix.
- Logs shows an in-pane hint bar, status-bar hints, a shell log row repeating the newest line, and the
  footer `Server` row.
- Sources hint starts with a bare `…` after left-side segments are dropped
  ([Sources](artifacts/2026-12-15-ux-design/120x40-sources.png)).

**Fix:** one hint owner per state (popup owns its keys; status bar owns global keys only). Render the
idle state as a neutral pill (`○ Offline` / `● Connected`) and never let a clipped state word lose to a
hint. Drop low-priority hints first, keep the primary action, and replace the permanent log/`—` row
with a transient toast.

### 8. Major: Filter popup has no cancel and hides the active state mask

![Page filter popup](artifacts/2026-12-15-ux-design/120x40-filter-popup.png)

`Esc` and `Enter` both apply the edited state mask and reload (`begin_profile_scope_change`); `Esc` does
not revert. `s` saves the mask without closing. There is no cancel path, and `Esc` silently mutates the
active filter. Meanwhile the strip above the grid renders only `View: Active [P]` and the search query;
the edited state mask is invisible, so rows can disappear with no visible reason or undo.

**Fix:** `Enter` = apply, `Esc` = revert/close; either auto-save on apply or show a dirty marker like
Settings; surface active mask bits as chips/count (`States 3/7`) and multi-select count in the strip.

### 9. Major: Sources relative-date bug and layout

![Sources](artifacts/2026-12-15-ux-design/120x40-sources.png)

Every refreshed synthetic source with a non-zero `last_refreshed` renders
`Updated 20802d ago` (~57 years) while `Default` shows `—`. The sanitized frame reproduces this from
real epoch-second values, so it is not stale fixture data: `format_updated` in `ui/sources.rs`
computes `secs / 86_400` — days since 1970 — instead of subtracting the timestamp from `now`.
That is a trust bug for a novice. Also:
- `Name` truncates (`Public DNS` is fine; longer names cut without clear ellipsis),
- `Status` column is oversized and mostly empty,
- URL truncation at the right edge is uneven,
- the hint row begins with `…`.

**Fix:** format missing timestamps as `never`/`—`, use compact age (`3d ago`), rebalance column widths
(Name | Kind | Status | Updated | Endpoints | URL), and fix hint dropping. The DNS tab is the cleaner
reference table ([120x40-dns.png](artifacts/2026-12-15-ux-design/120x40-dns.png)).

### 10. Minor: expanded endpoint panel is a dense rule-mash

![Expanded Profiles row](artifacts/2026-12-15-ux-design/120x40-profiles-expanded.png)

Observed structure:
- `IPs:` repeats the row’s inbound Address/resolved set; the `Outbound` column is a different value —
  the exit IP. (Earlier review wording that called `IPs` the exit IP was wrong; it is the inbound
  server address, same as the main row’s Address.)
- The header welds labels into one rule: `───ID───────Last Seen───────────Last Used──Protocol───Config───Delay───Speed───Traffic───Outbound`.
- The active `●` marker duplicates selection/state from the main row, and the single variant repeats
  protocol/config from the parent row.
- Units disagree with the main grid and Details: `249ms` here vs `249` in the grid; `Speed 85.6MB`
  (no `/s`) here vs `10.7MiB/s` in Details; `Traffic 237.2MB` is unlabeled as total/down.
- Trailing columns silently drop at 120 columns with no cue.

**Fix:** a two-line variant card per expanded row (`vless · tcp/reality · active` then
`real 249 ms · fast 34 ms · stab 6/6 · 10.7 MiB/s · ↓237 MB`), show the `IPs:` line for every
domain-based endpoint host and hide it when the host is an IP literal, put units in
labels/headers, and keep the card to per-variant deltas.

### 11. Minor: Sniffer, Settings and Test menu presentation

- **Sniffer:** nested border inside pane 1
  ([120x40-sniffer.png](artifacts/2026-12-15-ux-design/120x40-sniffer.png)); empty-state sentence is
  centred in a huge blank box. Flatten the background and use a short empty-state card with the action
  hint (`Ctrl+Enter` to connect).
- **Settings:** four nested borders (popup, Search, Sections/Values, Help) with shell border fragments
  peeking around the edges
  ([120x40-settings.png](artifacts/2026-12-15-ux-design/120x40-settings.png)). Use one outer surface,
  section header bands and horizontal rules instead of nested boxes; mark dirty state in the title.
- **Test menu:** title says `Test menu`, Tasks empty state says `pick one from the Speed Test menu`, and
  status mode says `Speed Test`
  ([120x40-test-menu.png](artifacts/2026-12-15-ux-design/120x40-test-menu.png)). The target editor
  occupies the top 10 rows before any action; separators are short dashes; `Stop Testing` is dimmed
  only; `Clear All Stats` looks like a normal action. Rename consistently, collapse the target editor
  to one summary line, group actions under Selected/Batch/Maintenance/Danger, and style destructive
  actions explicitly.

### 12. Minor: formatting and colour semantics drift

- Grid `Speed 10.7` vs Details `10.7MiB/s`; grid `Stab 6/6·6` vs Details `Stability 6/6`; missing
  values are blank in the grid and `—` in Details.
- Verdicts rely on colour alone (green/amber/red delays, port, SNI, whitelist). In a no-colour terminal
  the meaning disappears; in colour, green values compete with white identity columns.
- `Disconnected` is red although idle; red should be reserved for errors.

**Fix:** one formatter owner for units and values; add non-colour glyphs/badges (`✓`, `✗`, `!`, `◌`) and
reserve semantic colour for verdicts. Use muted grey for secondary metadata (ports, fast delay, ages)
so the host and real verdict are the first visual path.

## Design direction: fancier, but not noisy

Goal: **identity first, verdict second, metadata muted, one accent colour**. Concrete changes anchored
in the captured screens:

1. **Segmented tab strip.** Replace `1: [Profiles] Sniffer…` text with real tab cells: active tab
   filled accent with dark text, inactive muted; pane index as a bold badge; focused pane marked with
   `▸` or bold title, not colour alone.

2. **Grouped grid header + zebra rows.** Two-level/grouped header (`Identity`, `Route`, `Latency ms`,
   `Health`, `Exit`), right-aligned units, subtle zebra tint plus the existing full-width selection
   band, no `│` separators. Collapse to the four-group row described in finding 4.
   *(Zebra striping was rejected after implementation; header grouping and selection band remain.)*

3. **Unified modal surface.** One border per dialog with an accent title, popup footer keys inside the
   border only, backdrop that clears the shell behind it, and content-derived width/height (fixes Help,
   Filter, Test menu and Settings). Remove nested boxes and leftover shell fragments.

4. **Contextual bottom drawer.** Pane 2 becomes a drawer with a compact summary header
   (`● NL edge-01.example.net:443 · vless/tcp/reality · 249 ms · 6/6 · 10.7 MiB/s`); it expands into
   Details/Metrics/Tasks and collapses to one line on non-Profiles tabs. DB aggregates become one
   `Global | View` block.

5. **Variant card.** Expanded rows as clean two-line cards with labelled pairs and consistent units;
   `IPs:` shown for domain-host endpoints and hidden for IP-literal hosts; `Outbound` clearly
   labelled `Exit IP`.

6. **Status + toast.** A single status line with neutral `○ Offline` / `● Connected · native` pill,
   active profile, view/filter chips (`Active`, `States 3/7`, `12 selected`). Reuse the shell log row as
   a transient toast and remove the permanent `—` row and duplicate in-pane hints.

## Prioritized roadmap

**Phase 1 — fix first (blockers and trust bugs):**
1. Pane-2 auto-height/cap; 80x24 must show Profiles rows; never zero-height grid.
2. Render multi-select feedback and active filter-state mask; give FilterPopup explicit
   Apply/Cancel/save semantics.
3. One shared grid width solver; ellipsize clipped values; drop separators and move Speed/Exit out of
   the row.
4. Gate `refresh_native_testability` on capability version/revision and move it off the first-frame
   path; add startup progress for slow opens.
5. Responsive, scrollable Help keyed to context; fix stale `g` entry and preserve menu mode.
6. Status bar: neutral disconnect state, stop clipping the state word, one hint owner per state.
7. Fix Sources month/day formatter (`20802d ago`) and leading `…` hint.

**Phase 2 — presentation polish:**
8. Pane-2 drawer, Details summary header and single DB block; remove Sniffer inner border.
9. Four-group Profiles row; grouped header with units; zebra rows + glyphs for colour-only verdicts.
10. Expanded variant card; unified modal surface; Settings de-nesting; Test menu naming/hierarchy.
11. One formatter owner for grid vs Details values and units.

**Phase 3 — structural (ADR-worthy):**
12. One home for DNS (DNS tab vs Settings → DNS); keep Sources as the subscription/source manager and
    fix the stale help copy (Sources is not duplicated in Settings; only the help/manual says so).
13. Reduce per-tab single-letter key overloading and reconcile `Enter` set-active vs
    `Ctrl+Enter/Ctrl+G` connect; document in contextual help.
14. Unify destructive confirmation policy across Profiles, Sources, Tasks and Routing rules.

## Delta since the 2026-10-14 review

Earlier passes: [tui-polish review](2026-10-14-132534-review-tui-polish.md) and
[colour/resize review](2026-10-14-144700-review-colour-resize.md). Since then:

- **Fixed:** Settings popup replaced the blank `Esc` screen; filtered-empty vs store-empty message
  exists; modal hint sets and popups were reworked; colour theme tokens and xrat-parity Settings bands
  landed; Sources/Logs tabs and the current pane shell exist.
- **Still open / regressed under the current shell:** narrow layouts remain weak — the 80x24 default now
  renders zero rows because pane 2 defaults to 16 rows; the grid width math still starves trailing
  columns; hint bars still drop wrong items; Help still clips and carries stale `g` copy; Sources
  relative dates still overflow; status-bar clipping remains.
- **New in this pass:** the exact zero-row 80x24 capture, multi-select invisibility proof, Test-menu
  help context loss, `2026-12-15` colour screenshots for every tab, and controlled startup scaling
  (107,909 protocols vs 2,115 protocols) with the pre-event-loop capability sweep identified.

## Evidence

All screenshots live in [artifacts/2026-12-15-ux-design/](artifacts/2026-12-15-ux-design/):

- [120x40-profiles.png](artifacts/2026-12-15-ux-design/120x40-profiles.png)
- [120x40-profiles-after-space.png](artifacts/2026-12-15-ux-design/120x40-profiles-after-space.png)
- [120x40-profiles-expanded.png](artifacts/2026-12-15-ux-design/120x40-profiles-expanded.png)
- [120x40-sniffer.png](artifacts/2026-12-15-ux-design/120x40-sniffer.png)
- [120x40-dns.png](artifacts/2026-12-15-ux-design/120x40-dns.png)
- [120x40-sources.png](artifacts/2026-12-15-ux-design/120x40-sources.png)
- [120x40-logs.png](artifacts/2026-12-15-ux-design/120x40-logs.png)
- [120x40-metrics.png](artifacts/2026-12-15-ux-design/120x40-metrics.png)
- [120x40-tasks.png](artifacts/2026-12-15-ux-design/120x40-tasks.png)
- [120x40-details.png](artifacts/2026-12-15-ux-design/120x40-details.png)
- [120x40-test-menu.png](artifacts/2026-12-15-ux-design/120x40-test-menu.png)
- [120x40-help.png](artifacts/2026-12-15-ux-design/120x40-help.png)
- [120x40-settings.png](artifacts/2026-12-15-ux-design/120x40-settings.png)
- [120x40-filter-popup.png](artifacts/2026-12-15-ux-design/120x40-filter-popup.png)
- [120x40-test-menu-help.png](artifacts/2026-12-15-ux-design/120x40-test-menu-help.png)
- [80x24-profiles.png](artifacts/2026-12-15-ux-design/80x24-profiles.png)
- [80x24-help.png](artifacts/2026-12-15-ux-design/80x24-help.png)
