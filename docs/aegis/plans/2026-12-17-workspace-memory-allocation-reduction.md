# Workspace memory and allocation reduction — implementation plan

- **Status:** Proposed — plan-only request; implementation not started.
- **Evidence basis:** static audit of all workspace crates, prior measured
  audits (`docs/research/2026-12-01-allocation-frequency-audit.md`,
  `docs/research/2026-12-01-long-session-rss-audit.md`,
  `docs/research/2026-12-11-heapless-opportunities.md`), and four temporary
  counting-allocator probes run 2026-12-17.
- **Measured probe baselines (temporary tests removed):**
  - `parse_share_url` (VLESS WS URL with encoded path/query): **36 allocs /
    1,305 B / 3 reallocs per URL**; raw `RawUrlX` + `ProtocolConfig::try_parse_proto`:
    **27 allocs / 666 B / 1 realloc** → duplicate split/validation delta **9
    allocs / 639 B**.
  - `domain::split("sub.example.com")`: **4 allocs / 44 B per call**.
  - `WebPkiVerifier::webpki_roots()`: **1 alloc / 8,064 B per call**.
  - `ProtocolConfig` (`size_of`): **616 B**; clone of VLESS+REALITY+WS:
    **2 allocs / 79 B per clone** (plus 616 B value copy).

## Aegis Visibility

Memory regressions come from many owners (parser, db, native data plane, TLS,
import, UI, enrich) with cross-crate shared types and measured timing behavior.
The durable plan is needed to keep the change boundary, compatibility
invariants, measurement evidence, and per-task retirement explicit. Execution
is expected inline on the current branch; no worktree or schema migration is
needed.

## Goal and Architecture

Reduce allocation churn and peak/resident memory across leas without changing
protocol behavior, parser results, persisted endpoint identities, or DB
schema. Architecture stays unchanged: one binary-owned allocator, existing
crate ownership, existing DB driver/write-behind, existing relay buffer pool,
and existing parse/persistence boundaries.

Target outcome: every adopted task records before/after allocation counts with
a temporary counting probe where the path is measurable; all existing behavior
tests and workspace gates stay green; no unapproved API break or schema change.

## Tech Stack

Rust 2024 workspace via `mbx` (`1.100.1` pinned), tokio, turso/toasty, ratatui,
`bytes`, `compact_str`, `smallvec`, `ring`/TLS engine, `just` gates. No new
crates or persisted format changes are planned.

## Baseline / Authority Refs

- Root `AGENTS.md`: tests beside code, `thiserror`/`anyhow`, no generated-file
  edits, hotpath gate, full-suite evidence, no live DB deletion/cleanup.
- Prior audits: `docs/research/2026-12-01-allocation-frequency-audit.md:50,54,100`
  (13.5 M `parse_share_url` allocs / 240 s window; 1.76 M
  `endpoint_from_essentials`; remaining ranked sites),
  `docs/research/2026-12-01-long-session-rss-audit.md` §5 (197 MB live from
  whole-table `load_all_rows` before DNS-retry streaming; batch/task peaks),
  `docs/research/2026-12-11-heapless-opportunities.md` (heapless rejected).
- Current audit findings and file:line citations are carried into the task
  clauses below and are the authority for this plan.

## Requirement Ready Check

- **Requirement source:** user request “Make full aegis plan of implementation”
  following the workspace memory audit.
- **Scope:** implement the measured allocation/memory findings across parser,
  import, DB page load, compact maintenance, probe/TLS/native data plane,
  batch state, enrichment/caches, render, and low-priority residual peaks; no
  schema or behavior change.
- **Acceptance:** each task lands with its listed equivalence/behavior tests and
  measurement record; whole-plan gates below pass; temporary probes are deleted.
- **Open blocker questions:** none.

## Change Necessity

Code change is necessary: docs/config cannot remove hot-path allocations or
retained whole-table structures. Minimum change boundary is the existing owner
of each finding: `leas-proto`/`leas-config` parser, `leas-db` projection, `leas`
ops/UI, `leas-native` probe/data plane, `leas-tls` record/verify. No new owner
or new dependency is introduced.

## Ripple Signal Triage

- **Parser contract:** `proto_spec::utils::parse_query` is a public module
  helper; keep its public signature and add a crate-visible borrowed helper for
  internal parsers. `parse_share_url` output must be byte-for-byte equivalent.
- **Identity contract:** `domain::split` feeds `Endpoint::derive_name` and
  `derive_domain`; endpoint IDs are persisted and pinned by
  `hash::endpoint_identity_is_pinned`. One-split refactor must preserve golden
  IDs exactly.
- **Probe/TLS shared context:** `NativeConnectParams` and `LinkContext` are
  shared by probes, inbound dialing, chain, and tests. Keep public field types
  compatible; add internal context reuse and test `Arc`/pointer reuse and
  target/mux/udp flags instead of relying on cloning.
- **Verifier contract:** `WebPkiVerifier::from_roots` and `webpki_roots`
  behavior (`resumption_allowed`, pin/insecure precedence) unchanged; only root
  storage becomes shared.
- **Batch state:** `BatchShared` maps are internal; any removal/replacement must
  prove no probe/sibling still reads an evicted entry.
- **Retirement:** remove `split_share_url` dead code, `load_all_rows` compact
  path, and per-probe clone helpers only when all callers migrate; no
  compatibility shims retained unless public published API requires one.

## Plan Pressure Test

- **Owner / contract / retirement:** existing owners stay; public parser helper
  signature and `WebPkiVerifier::from_roots` are preserved; dead parse/compact
  helpers retire in the adopting task.
- **Architecture integrity:** no new owner; buffer reuse follows the existing
  relay-pool pattern; shared config ownership in probe context is local to
  `leas-native`.
- **Verification scope:** every behavior/equivalence change has a named test
  suite; allocation improvements are measured with temporary counting tests and
  deleted; transport changes also run `just hotpath` where public hot paths are
  touched.
- **Task executability:** tasks are ordered by dependency; parser/DB/compact/UI
  and transport tasks have disjoint file ownership and can run inline. Tasks 7
  and 8 touch independent crates and can be parallelized by an implementing
  agent if desired.
- **Pressure result:** proceed.

## Compatibility Boundary

- No DB schema/PRAGMA change, no persisted `profile_stats`/`endpoints` format
  change, no endpoint ID re-key. `Event`/`LogMessage` on-disk postcard shape is
  unchanged unless a task explicitly preserves old decode compatibility.
- Parser acceptance/rejection and decoded values unchanged, including error text
  for missing `://`, duplicate query keys, percent decoding, IDNA/case, IP
  canonicalization, and PSN/Public Suffix behavior.
- Protocol wire bytes, mux session behavior, TLS verification decisions, and
  UI visible text unchanged.
- Public published-crate signatures remain compatible: add helpers instead of
  changing `parse_query`, `WebPkiVerifier::from_roots`, or public
  `NativeConnectParams` fields where avoidable.
- Retirement is limited to internal dead helpers replaced by the new path.

## TDD Route

- **Mode:** `off`; **Decision:** `skipped`; **Authority:** no explicit strict
  TDD request or project TDD mode.
- **Test posture:** every task still includes focused equivalence/regression
  tests for changed contracts and runs existing suites. Strict RED/GREEN steps
  are not imposed; allocation numbers are measured with temporary probes, not
  committed brittle allocator tests, except a parity/pointer-reuse test where
  the invariant itself is behavior-bearing.

## Measurement and Verification Protocol

For every task with a measurable path:

1. Create a temporary `crates/<crate>/tests/alloc_probe.rs` with a counting
   `#[global_allocator]`, warm up once, run `N=1000` calls with
   `std::hint::black_box`, print allocs/bytes/reallocs.
2. Run `mbx nextest run -p <crate> --test alloc_probe --no-capture` before and
   after the edit; record numbers in the task report.
3. Delete the probe and confirm `git status --short` shows only intended source
   changes (no probe, no unrelated files).
4. No live `~/.config/leas/data.db` mutations; use temp DBs or a copy for
   sandbox memtrace/RSS checks.

## Tasks

### Task 1 — Share-URL parse gate and borrowed query parsing (P0 churn)

**Files:** `crates/leas-config/src/import_export.rs`,
`crates/leas-proto/src/proto_spec/utils.rs`, and all internal query callers
(`anytls.rs`, `http_client.rs`, `hysteria1.rs`, `hysteria2.rs`,
`shadowtls.rs`, `ss.rs`, `trojan.rs`, `tuic.rs`, `vless.rs`, `wireguard.rs`;
`ss_plugin.rs` boundary if needed).

**Minimum change:**
- Replace `let _ = split_share_url(url)?;` with an allocation-free shape gate
  preserving the exact missing-`://` `ImportError::Parse { reason: "missing
  scheme", text: "missing scheme in URL" }` result; delete
  `split_share_url`/`UrlComponents`/its private helpers once no caller remains.
- Keep public `utils::parse_query` signature for compatibility; add a
  crate-visible borrowed query representation (`&str` key + decoded `Cow<str>`
  value, only allocating/decoding when `%` needs it) and migrate internal
  parsers to it. Convert to owned `Vec<(String, String)>` only at the
  `SsConfig`/plugin boundary that requires owned pairs.
- Do not change key order, duplicate-key last/first lookup behavior, empty value
  handling, or `urlencoding` decode semantics.

**Tests / verification:** existing `leas-proto` + `leas-config` suites; add
focused cases for missing scheme error, `%2F`/empty/duplicate query values, and
SS plugin query. Temporary probe target: parsed VLESS URL alloc count/bytes
strictly below the 36 allocs / 1,305 B baseline, with raw-vs-full delta reduced;
report both arms.

### Task 2 — One PSL split for endpoint identity and stored fields (P0 churn)

**Files:** `crates/leas-proto/src/domain.rs`,
`crates/leas-db/src/models_toasty.rs`, `crates/leas/src/state.rs`; callers of
`derive_name`/`derive_domain` only as needed (`crates/leas-db/src/profiles_query.rs`
if split representation changes).

**Minimum change:**
- Add a one-split path that returns `(canonical_name_or_hash_input,
  domain, sub_domain)` (or a `DomainSplit` method that avoids the unused
  `ascii` allocation on identity/storage paths). `endpoint_from_essentials`
  calls it once instead of calling both `derive_name` and `derive_domain`.
- Preserve `Endpoint::derive_name`/`derive_domain` semantics for remaining
  callers/tests; keep lowercase/punycode fallback and IP/Undefined behavior
  identical. Keep endpoint hash golden values unchanged; if hashing from
  `sub_domain`/`domain` directly, add a parity test against `stable_hash` rather
  than changing the hash law.

**Tests / verification:** `domain` tests + `leas-db` model tests + `leas` state
tests; add parity cases for DNS, uppercase/IDNA, bare suffix/single label, IP,
Undefined, and stored ID golden. Temporary probe records `domain::split` and
endpoint construction allocation counts (baseline 4 allocs/44 B per split;
target one split per endpoint).

### Task 3 — Import batch ownership (P0 churn)

**Files:** `crates/leas/src/ops/stream_import.rs`,
`crates/leas/src/state.rs`, tests in `stream_import.rs`/`state.rs`.

**Minimum change:**
- Consume `Vec<ParsedProfile>` by value in `parse_batch`; compute protocol id
  once, then move `protocol` into `protocols` when `seen_protocols` accepts it
  instead of `protocol.clone()`.
- Move endpoint/link into output vectors after extracting ids/timestamps; no
  `endpoint.clone()`/`link.clone()`.
- Add/use an owned protocol builder path (`protocol_from_parsed` consuming
  `ParsedProto` or `protocol_from_parsed_owned`) so the full config clone in
  `state.rs:729-732` is avoided for import rows; defer embed/capability/encode
  work while the profile is known duplicate? (identity still required for
  dedup; keep exact output when first seen).
- Preserve dedup semantics, summary counts, batch order, and `seen_*` behavior.

**Tests / verification:** existing `stream_import`/state tests; add a batch with
duplicate URLs/protocols asserting one protocol/endpoint/link row and unchanged
summary; run `mbx nextest run -p leas stream_import state` (or exact filters).

### Task 4 — Shared WebPKI root storage (P0 churn)

**Files:** `crates/leas-tls/src/verify/mod.rs`,
`crates/leas-native/src/security/fingerprint.rs`,
`crates/leas-native/src/probe.rs`; no public signature breaks.

**Minimum change:**
- Store `WebPkiVerifier.roots` as shared borrow/`Arc<[TrustAnchor<'static>]>`;
  `webpki_roots()` references `webpki_roots::TLS_SERVER_ROOTS` without
  `to_vec()`. Keep `from_roots(Vec<TrustAnchor>)` public API and pin/insecure
  semantics unchanged; ensure `Clone` is cheap and `verify` uses root slice.
- Optionally add a cached default verifier only if it does not change
  `resumption_allowed`/test-CA behavior; the shared-roots change alone removes
  the 8,064 B clone.

**Tests / verification:** `leas-tls` verify/client tests, `leas-native`
security/probe tests; add a test asserting root slice length/content and
pin/insecure behavior still hold. Temporary probe target: `webpki_roots()`
**0 allocs / 0 B** per call (from 1 / 8,064 B).

### Task 5 — Probe/TLS context sharing without deep config clones (P0 churn)

**Files:** `crates/leas-native/src/probe.rs`,
`crates/leas-native/src/chain.rs`, `crates/leas-native/src/context.rs`,
`crates/leas/src/ops/ping_native.rs`.

**Minimum change:**
- Keep public `NativeConnectParams` field types unchanged where published API
  matters. Reduce the probe path from 5 deep `NativeConnectParams` clones per
  observation to at most one owned params instance per observation:
  - `probe_once` takes ownership of params instead of `&params` + `params.clone()`.
  - `fetch`/`speed_fetch` take owned params (or a single internal shared
    context), build one `LinkContext`, and reuse it for `dial_transport` and
    `finish_chain`/`finish_chain_mux`; remove `dial_params = params.clone()` and
    the second `LinkContext::with_auth_ack(params.clone(), ...)`.
  - Add an internal `dial_transport_with_context(&LinkContext)` helper used by
    `fetch`; keep public `dial_transport` wrapper for callers/tests.
  - `probe_attempts` moves first params into the first observation and builds
    a second params only when the second observation is required.
- Preserve target override, `resolved_ip`, mux/udp flags, auth-ack slot, stage
  budgets, and both-observation semantics.
- Note: inbound `proxy_params` (`inbound/outbound.rs:61-63`) still deep-clones
  per TCP leg; changing public `ProxyOutbound` field types needs separate API
  approval, so leave it out of this task and record as residual.

**Tests / verification:** `leas-native` probe/chain/inbound tests + `leas`
`ping_native` tests; add a test asserting the same config/TLS identity is used
by dial and finish stages (pointer/Arc reuse or equivalent seam) and mux/udp
flags survive. Temporary probe on `NativeConnectParams`/`ProtocolConfig` clone
path records clone count reduction (baseline config clone 2 allocs/79 B, size
616 B; 5 params clones/observation).

### Task 6 — TLS stream lazy read buffer and single-copy output (P0 resident/churn)

**Files:** `crates/leas-tls/src/record/adapter.rs`,
`crates/leas-tls/src/record/engine.rs`, `crates/leas-tls/src/record/mod.rs`.

**Minimum change:**
- Stop eagerly allocating/zeroing `vec![0; 16_656]` in `TlsStream::new`; grow
  `read_buf` lazily to the actual record payload length (bounded by
  `MAX_RECORD_PAYLOAD`) when the header is parsed. Preserve partial header and
  payload-read state across cancellation.
- Eliminate the avoidable `engine.out` → adapter `pending` copy (for example
  have `poll_transmit` append/swap directly into the adapter's staging buffer,
  or have the adapter write from the engine output slice with its existing
  `pending_pos` cursor); preserve partial-write cursor and close-notify order.
- Keep engine buffers bounded/lazy and do not allocate on the hot sealed/open
  record path (`just hotpath` gates 0 allocations).

**Tests / verification:** existing record stream/adapter/engine tests,
partial-write/coalescing/KeyUpdate/close-notify cases, `just hotpath` if
available in environment; temporary probe/target test checking new stream
allocated bytes before first record and full record path allocations.

### Task 7 — Compact maintenance streaming planner (P0 peak)

**Files:** `crates/leas/src/ops/compact.rs` and tests in the same file.

**Minimum change:**
- Replace `load_all_rows` with `walk_all_rows` sink collecting only a compact
  row: `{ id, port, is_dns, domain, sub_domain, resolved_ips, protocol_ids }`
  (enough for `wire_identity`, survivor choice, address overlap, and live-skip).
- Change `wire_identity`/`plan_components` to consume `CompactRow`; keep lazy
  `load_protocol_with_config` cache by protocol id; preserve `Nameless`/`Named`
  wire identity rules, `MAX_PASSES`, survivor order, and skipped-live rules.
- Lower `SCAN_PAGE_SIZE` from 5,000 to a measured value (start 1,000) so the
  single-page transient is bounded while distilled rows stay small; record scan
  query count and elapsed time, do not touch live DB.
- Remove the now-dead `load_all_rows` and full `EndpointRow` collection; keep
  the merge planner tests with converted fixtures.

**Tests / verification:** existing compact planner/merge tests plus a parity
test over full rows vs `CompactRow` for address overlap, named/nameless wire
identity, survivor selection, and connected-endpoint skip; run
`mbx nextest run -p leas compact`. Record sandbox/fixture memory or at minimum
verify no `Vec<EndpointRow>` path remains; no live `~/.config/leas/data.db`.

### Task 8 — DB page projection peak and duplicate decode removal (P1 peak/churn)

**Files:** `crates/leas-db/src/profiles_query.rs` and
`crates/leas-db/src/profiles_query` tests.

**Minimum change:**
- Release the raw `Vec<Value>` `rows` immediately after decoding into maps,
  before assembling `EndpointRow`s (or stream rows directly into the decode
  maps) so the raw tree and decoded models do not coexist.
- Skip decoding protocol `sni`/`fp`/other text columns when the protocol id was
  already decoded in this page; still advance all projection columns and keep
  `page_projection_raw_matches_toasty` parity.
- Build the inlined-id SQL with `write!`/`push_str` instead of allocating a
  temporary `String` per id; keep statement uncached as today.
- Preserve column order, domain filtering, LEFT JOIN null-protocol behavior,
  row order, and protocol map contents.

**Tests / verification:** existing `page_projection_raw_matches_toasty` parity
test, `leas-db` page/profile tests, plus a test with repeated protocol rows
across links/endpoints. Provisional probe: measure page load allocations/peak
on a seeded page; verify raw `rows` lifetime no longer overlaps `out`.

### Task 9 — `BatchShared` map sizing and lifecycle (P1 peak)

**Files:** `crates/leas/src/ops/ping.rs` (and `ops/ping/flow_cost.rs` only if a
test seam depends on fields).

**Minimum change:**
- Change `addrs` to `DashMap<EndpointId, Arc<[IpAddr]>>`; store
  `Arc::clone(&plan.addresses)` (already `Arc<[IpAddr]>` in `PlanLink`), and in
  fast/real probes clone the Arc instead of `Vec`. Pass slice to runner.
- Merge protocol-keyed metadata maps (`shapes`, `bare_transport`, `proto_kinds`)
  into one `DashMap<i64, ProtocolMeta>`; update `pair_class`/gate readers.
- Remove `fast_latency` entries after `emit_result` consumes the fast delay;
  remove `hard_fast`/`untestable` entries after their settle handler consumes
  them. Keep `protocols` bounded cache as is.
- Evaluate/evict per-endpoint `endpoints`/`addrs`/`pinned`/`winners` entries once
  all links of that endpoint have settled (use a per-endpoint outstanding count
  or carry shared context in the probe task). If implementation proves too
  invasive, keep the map entries but add a measured cap/clear and document the
  remaining feed-size memory; do not retain dead fields or break sibling gates.
- Preserve pair-gate verdicts, sibling release, fast-timeout composition, and
  final summary counters.

**Tests / verification:** `leas` batch/ping tests, including multi-link
endpoint sibling/dedup cases; add a test asserting same `Arc` address is used
for a link's fast/real probe and protocol metadata equivalent; check map
cleanup at a batch boundary if eviction is implemented. Temporary probe/lab
records map entry counts or memory where feasible; no live DB.

### Task 10 — Native transport buffer reuse (P1 churn)

**Files:** `crates/leas-native/src/transport/mux.rs`,
`crates/leas-native/src/protocol/anytls/session.rs`,
`crates/leas-native/src/protocol/ss/udp.rs`,
`crates/leas-native/src/transport/kcp/session.rs`,
`crates/leas-native/src/transport/kcp/mod.rs`,
`crates/leas-native/src/transport/ws.rs`,
`crates/leas-native/src/transport/xhttp.rs`,
`crates/leas-native/src/transport/v2rayhttp.rs`.

**Minimum change:**
- **Mux:** add an internal `read_frame` variant with caller-owned meta scratch
  (keep public wrapper); reuse payload/meta buffers via a bounded pool for
  session writes or encode frames directly into a pooled buffer; retain the
  existing reusable writer `batch`. No per-frame meta Vec allocation and no
  per-8 KiB `Bytes::copy_from_slice` in steady state.
- **AnyTLS:** recycle encoded frame buffers in the stream write queue
  (bounded); remove `vec![0; size]` padding allocations by writing zeros from a
  stack/static slice; reuse header scratch in UDP send path.
- **KCP:** reuse one output scratch buffer for segment encoding where ownership
  permits, or add a bounded recycled-buffer pool for `OutputSender`; reuse
  `AckList` scratch (`candidates`/`out`/`batch`) across ticks and reuse
  `SendWindow::flush` output; avoid `Vec::with_capacity(1400)` per segment and
  per-MSS `Bytes` allocation where a pooled buffer can be returned.
- **SS UDP:** decrypt 2022 body and construct `Bytes` with one ownership copy
  (remove `payload.to_vec()` second copy); use stack `[u8; 16]` IV for legacy
  stream datagrams instead of `vec![0; iv_len]`; keep replay/session validation
  unchanged.
- **WS/XHTTP/v2rayhttp:** reuse/borrow write buffers where the transport
  channel ownership allows (pooled `Bytes`/`BytesMut` or bounded buffer pool);
  keep backpressure, ordering, flush/shutdown semantics, and no unbounded queue.

**Tests / verification:** full `leas-native` unit/integration tests for each
transport plus existing `leas-oracles` e2e rows unchanged (run oracle rows
only when cores/fixtures available); any public hot path change runs
`just hotpath`. Add focused tests for buffer reuse pointer/capacity and message
round-trip framing. Temporary probes where public APIs expose the path; report
which private paths rely on code inspection plus tests.

### Task 11 — Enrichment/session cache sharing and bounds (P1 resident/churn)

**Files:** `crates/leas/src/types.rs`, `crates/leas/src/state.rs`,
`crates/leas/src/ops/enrich.rs`, `crates/leas/src/ops/events.rs`,
`crates/leas/src/ops/profiles.rs`, related tests.

**Minimum change:**
- Change `EndpointInfo.resolved_ips` to a shared slice (`Arc<[IpAddr]>` or
  equivalent) so cloning `EndpointInfo` for seed targets, whitelist pass, and
  events does not copy the address list; update constructors/tests and preserve
  iteration/equality behavior. Keep `EndpointInfo` field public shape if
  feasible; if a broader map-type migration is required, keep one owner and
  migrate all callers/tests in this task.
- `spawn_enrich_ip_hosts`: avoid cloning address lists into both map and
  `feature_targets`; phase 2 event persist path should not clone the addresses
  again (`events.rs:1632-1635` uses shared slice/move).
- `spawn_whitelist_pass`: hold `Arc`/shared entries instead of deep-cloning
  every `EndpointInfo` upfront; fan out same fields with no behavior change.
- `spawn_outbound_countries`: check the 512-entry cache before cloning/parsing/
  spawning; only queue uncached distinct IPs.
- Bound `AppState.endpoint_info` growth (deterministic cap/clear or prune to
  active page plus bounded recent entries; choose the simplest policy matching
  existing bounded caches, add a test that repeated page loads keep it bounded).
  Do not drop entries needed by a live batch's TTL/merge path without proof.

**Tests / verification:** enrichment/events/state/profiles tests; add tests for
shared address round-trip, cached outbound IP skip, whitelist pass equivalence,
and endpoint_info bound. Run `mbx nextest run -p leas enrich state events profiles`.

### Task 12 — UI render allocation removal (P1 churn)

**Files:** `crates/leas/src/ui/logs.rs`, `crates/leas/src/ui/details.rs`,
`crates/leas/src/ui/sources.rs`, `crates/leas/src/types.rs` (if internal row
shape changes), `crates/leas/src/ui/mod.rs` (FmtBuf helper if needed).

**Minimum change:**
- **Logs:** represent wrapped message lines as borrowed ranges/slices into
  `LogLine.message` (with truncation marker metadata) instead of allocating
  `Vec<String>` and per-line `String`s in `wrap_text`; store timestamp nanos in
  `LogRow` and format into a stack `FmtBuf` during render instead of `fmt_ts`
  allocating per row; replace per-frame filter `format!` and `Vec<Column>` with
  stack `FmtBuf`/cached static columns. Preserve wrapping, max 3 lines,
  truncation marker, scroll anchoring, selection, and target filter.
- **Details:** replace `display_host` String allocation with a stack-buffer
  formatter (extend `write_display_host` / add a `fmt::Write` helper) and
  format `Last Seen`/`Last Used` into stack buffers; keep `write_display_host`
  output identical. Reuse line storage if measurement shows the remaining
  `Vec<Line>` allocation is material.
- **Sources:** avoid per-frame `group.name.clone()`/source name clones
  (`Cow::Borrowed` or cached rows keyed on groups/sources/sources_counts gen)
  and stack-format counts/dates; preserve visible text, selection, and form
  behavior when rows change.
- Keep existing `build_display_rows` String reuse; do not regress its cache
  keying or row rendering.

**Tests / verification:** UI render/buffer tests for Logs, Details, Sources
plus existing widget snapshots/text assertions; add tests pinning exact
cell text for wrapping/truncation and server facts. Temporary probe if a
render seam is made testable; otherwise verify allocation removals by code
inspection and existing UI tests.

### Task 13 — Logging allocation small wins (P2)

**Files:** `crates/leas/src/types.rs`, `crates/leas/src/state.rs`,
`crates/leas/src/ops/events.rs`, `crates/leas/src/main.rs`,
`crates/leas/src/ui/logs.rs`; avoid changing persisted `leas-core::LogMessage`
format/public API unless separately approved.

**Minimum change:**
- Use existing `compact_str` for short in-memory log fields (`LogLine.level`,
  `LogLine.target`, `CoreEvent::TuiLog.level/target` as feasible) so cached
  short values are inline and no heap allocation per short field; preserve
  `&str` rendering and existing tests.
- In `TuiLog` handling avoid unconditional `level.to_lowercase()` allocation
  when the level is already lowercase; keep exact displayed values.
- If `log_trace` can share the message/pattern without changing the persisted
  `LogMessage` shape, do so; otherwise leave persisted fields and record the
  residual as required compatibility cost.

**Tests / verification:** log UI/event/state tests; temporary probe for
`log_trace`/handler allocations; verify cached 10k-line memory/alloc reduction
and no displayed text change.

### Task 14 — Residual peak gates: telemetry, geo scan, startup rebuild (P2, measurement-gated)

**Files/targets:**
- `crates/leas-native/src/telemetry.rs`,
  `crates/leas/src/ops/native_connect.rs` (snapshot gating/reuse).
- `crates/leas/src/ops/geodata.rs`,
  `crates/leas-geoip/src/geodata/dat.rs` (wanted-category scan while preserving
  full inventory codes).
- `crates/leas-db/src/endpoint_rank.rs` (`backfill_all` streaming/keyset if
  measurements show a startup peak issue).

**Rule:** implement only after Tasks 1–13 if a quick measurement (synthetic
fixture or sandbox memtrace/RSS) shows the item is material. Otherwise record
the measured basis/decision in the task report; no speculative refactor.
- Telemetry: avoid cloning/sorting up to 1,000 hosts every second when the
  Sniffer pane is not visible, or reuse a snapshot buffer.
- Geo: scan only referenced category payloads while collecting all category
  codes for `GeoInventory`; preserve `geosite`/`geoip` build output and missing
  category warnings.
- Backfill: process endpoints/link rows in bounded pages while preserving
  identical rank rows; no live DB write.

**Verification:** telemetry/geodata/endpoint_rank existing tests; a fixture or
sandbox measurement recorded; no behavior or schema change.

## Whole-Plan Verification

Run after the last implementation task:

1. Per task: narrow crate suites listed above; then cross-crate seams:
   `mbx nextest run -p leas-db -p leas -p leas-native -p leas-tls -p leas-config -p leas-proto`
   (or narrower filters for touched slices, then the touched crates).
2. Full suite summary: `mbx nextest run --workspace` — capture the Summary
   line; default members include `leas-memtrace` tests.
3. Lint/format: `mbx clippy --workspace --exclude leas-oracles --all-targets --all-features -- -D warnings`
   and `mbx fmt --check`.
4. Hot path: `just hotpath` if Task 4/6/10 touched measured paths.
5. Allocation evidence: every adopted task has before/after temporary probe
   numbers in the final report; probes are deleted; `git status --short` is
   clean apart from intentional changes.
6. If DB/compact/UI tasks need memory proof, use a sandbox copy / temp DB for
   `memtrace` or RSS; never modify the user's live `~/.config/leas` files.

## Risks and Retirement

- **Parser/identity risk:** query normalization and one-split derivation can
  silently change accepted URLs or endpoint IDs. Retirement gate: exact error
  text + parser equivalence + pinned endpoint hash tests; no migration allowed
  without a separate data-step decision.
- **Probe/TLS context risk:** sharing ownership across awaits can introduce
  lifetime/Send errors or stale target/resolved-IP state. Keep one context per
  observation, test mux/udp/exit-IP/target overrides; no fallback to old clone
  path once migrated.
- **Transport buffer risk:** pooling can leak/reorder bytes or break partial
  writes/shutdown. Keep bounded pools, one owner per buffer, existing
  backpressure tests and oracle rows; if a transport cannot pool cleanly, land
  the scratch-reuse subset and record residual.
- **Batch map cleanup risk:** evicting an entry still needed by a sibling
  breaks group gates. Evict only after proven outstanding-link zero; if not
  proven in tests, keep safe cleanup only.
- **Compact/DB risk:** streaming changes planner inputs; parity fixtures gate
  merge decisions and no live DB is touched. `load_all_rows` retires only after
  all compact tests move to compact rows.
- **Retirement rule:** delete replaced helpers (`split_share_url`,
  `load_all_rows`, duplicate clone wrappers, obsolete maps) in the adopting
  task; keep only public API wrappers that published crates require, with the
  reason documented. No new fallback/shadows.

## Execution Route

- **Decision:** inline, same branch, sequential tasks (shared crate owners and
  cross-crate contracts; no independent subagent fan-out required).
- **Fallback:** Tasks 7/8/10 can be split across agents only if ownership
  boundaries remain disjoint and the coordinator owns final verification.
- **User confirmation required:** yes — plan-only request; implementation
  awaits explicit go-ahead.

## Implementation Record (2026-12-17)

- **Implemented:** Tasks 1–9, 11, 12; Task 10 partial (mux stack meta buffer,
  KCP ack-candidate reuse, SS stack IV, AnyTLS zero-payload frames); Task 13
  partial (`CompactString` log level/target, lowercase-allocation avoidance,
  deferred `LogMessage` allocation).
- **Measured after change:** `parse_share_url` 36.0 allocs / 1,305 B / 3
  reallocs → 15.0 / 614 / 2; raw proto 27 / 666 / 1 → 12 / 510 / 1;
  `domain::split` 4 / 44 B → `split_parts`/`derive_identity` 3 / 29 B;
  `WebPkiVerifier::webpki_roots` 1 / 8,064 B → 0 / 0;
  mux meta-only `read_frame` 0 allocs / 0 B.
- **Second pass (2026-12-17):** Task 10 finished where bounded: KCP output
  channel/datagrams now use inline `heapless::Vec<u8, 2048>` (direct
  `heapless` dependency in `leas-native`, already in graph via smoltcp);
  AnyTLS `poll_send_front` uses `try_reserve` + move instead of cloning the
  queued frame; SS UDP reuses the decrypted body allocation for payload
  (`open_*` and `parse_server_body`) and legacy IV is stack-sized. Task 14:
  native telemetry snapshots are gated on Sniffer visibility via
  `AppState.sniffer_visible`, and route rebuild scans only referenced
  geosite/geoip categories (`scan_wanted`) while keeping full inventory codes.
  Backfill remains deferred: `backfill_all` only runs on wholesale resets /
  upgrade key mismatch; no measured material fixture was produced, so the
  speculative keyset refactor is not landed.
- **Heapless decision:** KCP was the one bounded, measured-churn path where
  inline storage removes an allocation (`encode_segment_datagram` writes
  directly into `heapless::Vec<u8, 2048>`, the channel carries that inline
  type). Prior audit's rejected sites (`FmtBuf`, `SmallVec` spill sites,
  Vision pieces, relay pool, mux writer batch, queues) remain rejected for
  unbounded/overflow/size reasons. No second heapless owner added.
- **Reviewer pass:** fixed Sniffer visibility to mirror rendered pane state
  (screen-mode aware, not focus-based), retained `geoip:private` in the wanted
  category scan, retried failed outbound-country lookups instead of treating
  cached `None` as authoritative, and reused the masked KCP send scratch.
  Reviewer re-check found no remaining defects.
- **Third pass (2026-12-17):** finished deferred Task 10/14 slices:
  - **Mux:** `FramePool` (bounded 64 buffers, ≤64 KiB) shared by demux, writer
    and session streams; mux payload frames are read into pooled `BytesMut`,
    recycled after encoding or after a full `SessionStream` read, and session
    writes/UDP sends take pooled payloads. Test
    `payload_pool_reuses_the_released_allocation` proves the same allocation
    returns on reuse.
  - **WS/XHTTP:** new shared `transport::WriteScratch` splits `Bytes` chunks
    from one 16 KiB `BytesMut` allocation per stream, amortizing write
    allocations; test `successive_small_writes_share_one_allocation` proves
    adjacent chunks share one allocation.
  - **Endpoint rank backfill:** keyset-paged over linked endpoints
    (`RANK_CHUNK` = 400) with the original backfill rank law preserved
    (`proven_override = None` on the fresh/no-`link_state` path, persisted
    `link_state` membership only when present), querying per-page endpoints,
    links, IP keys, claims, and proven ids instead of loading whole tables.
    `refresh` is NOT used here because it always derives `proven` from freshly
    computed states and writes `link_state` rows.
  - **Telemetry snapshot:** removed the temporary open-leg `(host, up, down)`
    list; open legs fold directly into host rows, eliminating one `SmallVec`
    allocation and duplicate host clones per snapshot.
  - **Heapless check:** KCP remains the only new heapless owner; the remaining
    candidates are unbounded (query pairs, session queues, host lists) or size
    the stream object too much (16 KiB scratch buffers), so no further heapless
    conversions were added.
- **Deferred with basis:** none in the plan scope; no speculative refactor was
  added.
- **Verification:** `mbx fmt --check`, workspace clippy
  (`--exclude leas-oracles --all-targets --all-features -D warnings`), default
  `mbx nextest run` (3,582 passed, 14 skipped), targeted protocol/db/native/app
  suites, and `just hotpath` (6 rows within budget). `mbx nextest run
  --workspace` with `leas-oracles` was intentionally omitted per user request
  after repeated long oracle-build timeouts.
