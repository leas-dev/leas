# TUI lookup fixes — implementation plan

- **Status:** Ready for execution (2026-12-14); scope is the critique findings
  and validated advisories from this session.
- **Basis:** 2026-12-14 critique of Profiles `/` search (`search_query` /
  `search_focused`) and the aggregated review findings confirmed against source.
- **Evidence:** `docs/guides/tui/2026-10-14-132534-scenario-profiles-menus-states.md:77`
  (filtered-empty message); `docs/guides/tui-manual.md:110-119,638-639,699,710-715`;
  `docs/aegis/adr/0011-db-rewamp-identity-and-column-retirement.md:53` (D6).

## Aegis Visibility

The search predicate is a shared DB contract read by the page query, footer
count, and aggregate panel; the UI also carries scope state (`page_offset`,
selection, multi-select). Those boundaries make a durable plan useful.
Execution: inline, same branch/workspace, sequential tasks (T1–T6 touch the
same crates/tests; no independent slices worth fanning out). No worktree: the
workspace is clean and the planning docs are the only new files.

## Goal and Architecture

Make Profiles `/` lookup find what the user types or pastes, keep the result
navigable, and stop filtering from hiding dangerous selection state:

1. Match a canonical full-hostname prefix (including `www.example.com`),
   normalize query input (trim, IDNA/punycode, case), and match numeric ports
   exactly.
2. Support `Enter` (apply and leave), `Esc` (clear and leave), `Ctrl+U`
   (clear while typing), `/` (edit an existing filter), and `Ctrl+V` paste in
   the focused search field.
3. Reset page offset, selection, and multi-select on every filter scope change
   (search, view, page filter); show the right filtered-empty message.
4. Debounce search reloads and gate aggregate refresh on settled page data so
   typing does not run several DB queries per key.

Architecture stays `leas-db`'s raw-SQL Profiles page owner
(`crates/leas-db/src/profiles_query.rs`, ADR 0001) plus `leas`'s UI/state
owner. No new module, table, column, or schema version. Full-host matching is
an SQL predicate extension over the existing `rank_sub_domain` / `rank_domain`
indexes; the ADR 0011 D6 contract is amended, not duplicated.

**Change Necessity:** code change required. The defects are in runtime SQL
matching, key/paste handling, filter-scope state, and render selection;
docs/config alone cannot fix them. Minimum boundaries:
`crates/leas-db/src/profiles_query.rs` (+ its tests), `crates/leas/src/ui/mod.rs`,
`crates/leas/src/state.rs`, `crates/leas/src/ops/profiles.rs`,
`crates/leas/src/ui/filter.rs`, `crates/leas/src/ui/profiles.rs`,
`crates/leas/src/ui/status_bar.rs`, plus manual/ADR updates.

## Tech Stack

Rust 2024 workspace; `leas-db` raw SQL over the owned turso driver; `leas`
TUI with ratatui/crossterm; tests with `mbx nextest`. SQL probing with
`~/.turso/tursodb`, never `sqlite3` (AGENTS.md).

## Baseline / Authority Refs

- `AGENTS.md`: test rule (bug fix includes failing test), raw-SQL ownership,
  workspace lint/test commands, no generated-file edits.
- `docs/aegis/adr/0001-raw-sql-profiles-page-query.md`: `profiles_query.rs` owns
  the page/count/search SQL.
- `docs/aegis/adr/0011-db-rewamp-identity-and-column-retirement.md:53`: D6
  current prefix-search contract (to be amended).
- Current code: `crates/leas-db/src/profiles_query.rs:473-514` (search
  predicate), `:268-315` (`ip_range_bounds`), `crates/leas/src/ui/mod.rs:748-770`
  (search keys), `:1277-1282` (`/`), `:559-562` and `:699-704` (paste),
  `:1262-1275` (Ctrl+A/G), `:1317-1323` (`p` view), `:337-342` (reload loop);
  `crates/leas/src/ui/filter.rs:113-116` (page-filter close);
  `crates/leas/src/ui/profiles.rs:525-555` (empty state), `:2223-2233` (filter
  strip); `crates/leas/src/ops/profiles.rs:175-290` (request/reload);
  `crates/leas/src/state.rs:42-53, 455-470, 1149-1158`.
- Evidence tests: `crates/leas-db/tests/profiles_query.rs:656-685`;
  `crates/leas/src/ui/mod.rs:2670-2728`.

## Requirement Ready Check

- Requirement source refs: this session's critique and validated advisories
  (2026-12-14).
- Goals and scope: TUI lookup defects listed above; no schema/data rewrite.
- Scenarios/acceptance: full hostname lookup, IDNA/whitespace input, paste in
  search, Enter/Esc/Ctrl+U/`/` editing, no empty page after filter scope change,
  no hidden multi-select deletion, correct no-match message, no per-key DB
  storm.
- Open blocker questions: none. Decisions taken in-plan: SQL-only host prefix
  clauses (no new column); numeric port exact match; Ctrl+A documented as
  loaded-page selection (DB-wide selection rejected as unsafe/expensive);
  resolved-IP search and URL parsing remain out of scope.

## Compatibility Boundary

- No schema version bump, no DDL migration, no new column/table. Existing
  `endpoint_rank` / `endpoint_rank_scope` prefix indexes serve the new clauses.
  If `EXPLAIN QUERY PLAN` shows a full scan, add an additive idempotent index
  in `crates/leas-db/src/schema/ddl.rs` (`ENDPOINT_RANK_PREFIX_INDEXES` /
  `ENDPOINT_RANK_SCOPE_PREFIX_INDEXES`), no cursor bump, and record the plan.
- Existing search behavior remains: domain prefix and sub-domain prefix match;
  IP/CIDR range unchanged. New: canonical full-host prefix; trimmed/normalized
  term; numeric port exact match instead of substring.
- `ProfilesPageRequest` public fields/binds unchanged. UI behavior changes are
  user-visible and documented in `docs/guides/tui-manual.md`; ADR 0011 D6 gets
  an amendment note.
- README is not edited; report any needed README change separately.

## Ripple Signal Triage

- Touches a shared DB contract (`base_from_where` search predicate) consumed by
  `profiles_page`, `profiles_count_with`, `profiles_anchor`, and the UI
  aggregate key (`state.rs::aggregate_key`).
- Canonical owner remains `profiles_query::base_from_where`; query normalization
  and clause construction live in one helper there. UI owns only display text
  and scope-state reset.
- Contract/source-of-truth: ADR 0011 D6 currently documents prefix-only
  domain/sub-domain matching; update the ADR amendment in T6. No second owner,
  fallback, or compatibility branch is added.
- Producer/consumer: DB predicate output feeds count/page/footer and aggregate
  counts; tests must assert both direct and toasty parity (`profiles_query.rs`
  existing parity pattern).

## Change Necessity

- User-visible need: pasted/typed full hostnames return zero matches; paste in
  search opens import; filter scope changes can leave an empty page or hide
  multi-selected rows; no-match text is wrong; typing can stall.
- No-change/docs-only insufficient: SQL predicate, key/paste handler, state
  resets, and message selection are runtime code.
- Minimum change boundary: `profiles_query.rs` search block + tests; UI search/
  paste/scope handlers + profiles render; state field/helper for debounce/scope
  reset; manual/ADR text.

## TDD Route

- Mode: `auto`
- Decision: **strict** for T1–T4 (behavior, bugfix, DB contract, state
  transitions); **skipped** for T5 documentation (no executable behavior);
  T6 is the verification gate, not a new route.
- Authority: writing-plans auto policy + AGENTS.md “A bug fix includes a test
  that fails without the fix.”
- Test posture: write failing regression tests first per user-visible case,
  then implement; keep tests deterministic and isolated (no sleeps; inject clock
  for debounce helper).
- Reason: every finding is a concrete behavior/contract regression with a
  plausible consumer-visible failure.
- Verification: targeted nextest filters after each task; workspace
  `mbx nextest run --workspace` Summary line, workspace clippy, and fmt after
  the last edit.

## Plan Pressure Test

- Owner/contract fit: existing `profiles_query.rs` owns search; existing UI
  handlers own keys/render; no new owner. ADR 0011 amendment resolves the
  contract change rather than keeping an undocumented behavior.
- Higher-level path: SQL-only dot-boundary clauses reuse existing indexes and
  avoid a schema/column rebuild; UI changes are small in-place helpers.
- Verification scope: DB predicate cases + UI key/paste/state/render cases +
  existing parity/UI tests + workspace gate. `EXPLAIN QUERY PLAN` checks the
  new OR clauses before accepting.
- Executability: tasks have exact files, observable tests, and bounded scope.
  Pass.

## Tasks

### T1 — DB lookup: full-host prefix, normalization, exact port (strict)

Files: `crates/leas-db/src/profiles_query.rs` (`base_from_where` search block
near :473, helper near `ip_range_bounds` :268), `crates/leas-db/tests/profiles_query.rs`.

- **RED:** add tests using a dedicated search fixture (do not add rows to the
  shared 8-row `seed_fixture`, whose totals other tests assert): endpoint
  `www.example.com` (domain `example.com`, sub-domain `www`) matches queries
  `www.example.com`, `www.exam`, `www.`, and `example.com`; mid-name `ample`
  still matches nothing; leading/trailing spaces are trimmed; Unicode
  `食狮.公司.cn` matches a punycode-seeded host; an overlong term (>253 bytes)
  returns no rows without SQL error; port query `443` matches port 443 but not
  a fixture with port `1443`. Keep direct-vs-toasty parity checks where the
  existing test harness supports it.
- **GREEN:** normalize the search term once in `profiles_query.rs`: trim,
  lowercase; for non-IP/CIDR terms normalize DNS spelling through
  `leas_proto::domain::split` when it yields an ASCII/punycode form. Keep the
  existing domain and sub-domain prefix ranges (preserves domain search). Add
  bounded canonical-host clauses for each dot boundary in the normalized term:
  `rank_sub_domain = head AND rank_domain` prefix `tail` (tail empty means
  `rank_sub_domain = head`), capped at 16 dot clauses and a 253-byte term;
  bind every value (no string interpolation). This is the no-DDL path: no
  materialized `rank_name` column, no cursor bump, no backfill; the first-dot
  clause covers `www.example.com`, and extra dot positions cover multi-label
  subdomains (`a.b.example.com`). Replace the port substring `LIKE` arm with
  exact numeric equality when the term fits `u16`; preserve the existing
  IP/CIDR packed range path. Keep the SQL subquery shape so the planner can
  MULTI-INDEX OR the range arms.
- **REFACTOR:** extract `normalized_search_term` and `host_prefix_clauses`
  private helpers; delete the D6 “never the assembled full host” comment in
  `profiles_query.rs` (replaced by ADR amendment in T6).
- **Repair Track:** fixes full-host IDNA/trimmed lookup without schema change.
- **Retirement Track:** remove the stale prefix-only contract comment and
  substring port arm; no old fallback query remains.
- **Verify:** `mbx nextest run -p leas-db search` and the existing
  `count_narrows_with_search_and_group_filters`; inspect `EXPLAIN QUERY PLAN`
  with `~/.turso/tursodb` on a seeded temp DB for the new clauses (record
  whether the existing domain/sub-domain indexes are used; if not, add the
  additive idempotent index in `schema/ddl.rs` and re-check).

### T2 — Search field keys and paste (strict)

Files: `crates/leas/src/ui/mod.rs` (`paste_into_focused_field` near :505-565
and call :693-704, search block :748-770, `/` arm :1277-1282, tests near
:2670-2728), `crates/leas/src/ui/status_bar.rs` (focused hints near :206-251).

- **RED:** tests: `/` focuses with the existing query intact; `Enter` leaves
  focus and keeps the query; `Esc` leaves and clears; `Ctrl+U` clears while
  focused; `Ctrl+V` while focused appends trimmed clipboard text and does not
  enter `ImportUrl`; `Ctrl+C` still quits from search; `q` still types; existing
  search tests stay green.
- **GREEN:** handle `Enter` (leave focus, keep query, restore default cursor),
  `Esc` (clear + leave + restore cursor), `Ctrl+U` (clear query), and pasted
  clipboard text (check `search_focused` before the Profiles import paste
  branch; append trimmed text, ignore empty; mark filter invalid). `/` no
  longer clears an existing query. Update status-bar search hints to advertise
  `Enter`/`Esc`/`Ctrl+U` while focused. Keep non-search `Ctrl+V` on Profiles
  opening the import screen.
- **REFACTOR:** one helper for leaving search/cursor shape; remove duplicated
  cursor restoration.
- **Repair Track:** paste/commit/edit lookup without losing filter.
- **Retirement Track:** remove the `/` clear-on-focus behavior; no second
  paste path.
- **Verify:** focused UI unit tests above; `mbx nextest run -p leas search`
  (and the existing search-box tests); `cargo`/`mbx` fmt check on touched files.

### T3 — Scope-change state reset, multi-select safety, empty state (strict)

Files: `crates/leas/src/state.rs` (scope-reset method/fields near :171-215,
:455-470), `crates/leas/src/ops/profiles.rs` (reload helpers :200-290),
`crates/leas/src/ui/mod.rs` (loop :337-342, search handlers, `p` arm :1320-1323,
Ctrl+A comment :1262-1271), `crates/leas/src/ui/filter.rs` (:104-143),
`crates/leas/src/ui/profiles.rs` (render empty state :540-555).

- **RED:** tests: changing search from a stale `page_offset` (e.g. 200/400)
  with fewer matches loads page 0 and shows matches, never an empty page;
  `p` view cycle and page-filter close reset offset/selection; changing scope
  clears `multi_select` and `selected_sub`; `Ctrl+A` remains limited to loaded
  rows and its comment matches the manual wording; empty-state render shows
  `No match for "<q>"` when a query filters all rows, and the existing add
  guidance when no query is active (no `unreachable!` path).
- **GREEN:** add one helper (e.g. `AppState::begin_profile_scope_change`) that
  resets `page_offset=0`, `selected_index=0`, `selected_sub=None`, clears
  `multi_select`, and marks a scope-reset flag so the next reload uses
  `reload_profiles` (no selection re-anchor) instead of
  `reload_profiles_preserving_selection`. The helper does not choose the reload
  trigger: view `p` reload and page-filter popup close (`Enter`/`Esc`) set
  `filter_cache_valid=false` for an immediate reload; search text mutation
  leaves that flag true and arms T4's debounce deadline. Keep external
  invalidation reloads preserving selection unless the scope-reset flag was
  set. Replace the empty-state
  branch with search-aware text (`No match for ...` when `search_query` is
  non-empty; otherwise existing no-profiles guidance); remove the impossible
  `filtered_len` branch/`unreachable!`. Update the Ctrl+A comment to “select all
  loaded rows” (the manual wording is updated in T6).
- **REFACTOR:** keep one scope-reset helper; no duplicate offset/selection
  resets at call sites.
- **Repair Track:** eliminates empty match pages and hidden-selection data-loss
  path; fixes filter-empty text.
- **Retirement Track:** delete the unreachable empty-state arm and stale
  “select every filtered profile” claim; no DB-wide select-all path added.
- **Verify:** new state/DB/render tests; `mbx nextest run -p leas search`;
  `mbx nextest run -p leas profiles`.

### T4 — Debounce search reload and gate aggregate refresh (strict)

Files: `crates/leas/src/state.rs` (new debounce field/helper near search
state :214 / state init :903), `crates/leas/src/ui/mod.rs` (loop :337-342 and
search handlers), `crates/leas/src/ops/profiles.rs` (reload trigger if helper
extracted).

- **RED:** deterministic state/helper tests (inject `Instant`): a printable
  search key sets a pending deadline ~120 ms while leaving
  `filter_cache_valid` true (search mutations do not use the immediate flag);
  before the deadline no reload is due; after it reload is due once; a
  non-search invalidation (`filter_cache_valid=false`) triggers the immediate
  reload path even while a search deadline is pending; `Enter` moves a pending
  deadline to now; `Esc` clears the query and requests an immediate reload.
  (Do not sleep; test the helper directly.)
- **GREEN:** add `search_reload_due: Option<Instant>` (or equivalent state
  helper) set only by search text mutations; those mutations call T3's scope
  reset and set the deadline but leave `filter_cache_valid` true. Loop decision
  has two explicit paths, in order: (a) `!filter_cache_valid` reloads
  immediately (external invalidation, ping, delete), cancelling any search
  deadline and using the scope-reset reload if T3 marked one; (b) otherwise an
  elapsed `search_reload_due` performs the scope-reset reload and clears the
  deadline. While the deadline is pending the loop keeps its 16 ms tick and
  skips the aggregate scope refresh; aggregates refresh only after a settled
  reload (`filter_cache_valid` true and no pending deadline). `Enter` sets a
  pending deadline to now; `Esc` cancels it and sets `filter_cache_valid=false`
  for an immediate full-list reload.
- **REFACTOR:** keep the debounce decision in one helper; no timer threads/new
  runtime.
- **Repair Track:** removes per-keystroke count/page/aggregate storm.
- **Retirement Track:** remove `filter_cache_valid=false` only from the search
  text mutation sites (not the ~20 external invalidation sites); no duplicate
  debounce state elsewhere.
- **Verify:** helper/state tests; `mbx nextest run -p leas search`; manual
  sanity of event-loop cadence (existing 16 ms tick).

### T5 — Docs and ADR amendment (skipped)

Files: `docs/guides/tui-manual.md` (:110-119 search, :638-639 empty hints,
:699 Ctrl+A wording, :710-715 keys), `docs/aegis/adr/0011-db-rewamp-identity-and-column-retirement.md`
(D6 item at :53), `docs/aegis/INDEX.md` (plan row added during save).

- Update search contract: prefix of canonical host/domain/sub-domain, trimmed
  and IDNA-normalized input, exact numeric port; IP/CIDR unchanged.
- Update key help: `/` edits existing query; `Enter` applies/leaves keeping
  query; `Esc` clears/leaves; `Ctrl+U` clears; `Ctrl+V` pastes into focused
  search; `Ctrl+A` selects loaded rows (not DB-wide).
- Amend ADR 0011 D6 with date 2026-12-14 and the no-schema-bump SQL clause
  approach; do not create a competing architecture owner.
- No README edit; report separately if any README mention is needed.

### T6 — Final verification and delivery

Run after the last code edit, in order:

1. `mbx fmt` (then confirm clean diff for touched files).
2. `mbx clippy --workspace --exclude leas-oracles --all-targets --all-features -- -D warnings`.
3. `mbx nextest run --workspace` and confirm its Summary line (per AGENTS.md,
   per-crate green is not enough).
4. Re-run the task-specific lookups/tests that cover T1–T4 edge cases if any
   file changed after them.
5. Check `git diff` only for intended files; remove throwaway probes; update
   plan completion notes only if the project convention tracks it.

## Risks and Out of Scope

- Full-host clause expansion is bounded (253-byte term, ≤16 dot clauses). A
  pasted URL (`https://...`) or `host:port` is not parsed; it searches as a
  literal and may match nothing unless the user types/pastes the host alone.
- Resolved-IP search for DNS-named endpoints, 1–2 octet partial IPv4 matching,
  bracketed `Event::Paste`, and DB-wide Ctrl+A selection are out of scope.
- The reload still awaits the DB on the UI task at settle time; only per-key
  duplicate queries and aggregate churn are removed. If measured latency on a
  large DB remains high, a future background load can reuse the existing
  `reload_gen`/`ProfilesRowsReady` path.
- Empty-state wording distinguishes an active search from a filtered view only
  by query presence; non-search page-filter-empty wording still needs a global
  store count and is out of scope.

## Execution Handoff

- Route: **inline** (`aegis:executing-plans`), current branch/workspace; T1–T6
  sequential because DB predicate, UI state, loop, and docs share the same
  search contract/tests.
- Fallback: if subagent execution is preferred later, T1 (DB) and T2/T3 (UI)
  are the only plausible independent slices; keep final verification and docs
  with the coordinator. No worktree needed.
- **User confirmation required: no** — scope is the validated 2026-12-14
  critique; out-of-scope items are explicit above.
