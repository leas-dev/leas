# Heartbeat system — implementation plan

- **Status:** Active
- **Date:** 2026-12-16
- **Spec:** `docs/aegis/specs/2026-12-16-heartbeat-system-design.md` (D1–D19)
- **Aegis Visibility:** new runtime actor, new config contract, a connect
  precondition every connect passes, and a new geo artifact — durable owner and
  compatibility surfaces, so a plan precedes code.
- **TDD Route:** mode `auto`, decision `strict`. Authority: behavior, contract,
  and persistence seams (gate, policy, cursor, settings round-trip). Every task
  below states its RED test before its GREEN change; tests land in the same
  commit.

## Goal

Deliver the spec's decisions in shippable slices: config + geo identity, pure
policy/gate core, activation gate on connect, check rounds, candidate
verification/switch actor, settings surface, and verification. No schema change,
no job-queue mutation.

## Architecture / owners

| Layer | Owner |
| --- | --- |
| Config | `crates/leas-config/src/heartbeat.rs` (new), re-exported from `app_config.rs` + `lib.rs` |
| Identity (ASN, continent) | `crates/leas-geoip/src/lib.rs` (`AsnDb`, `GeoIp::continent_by_ip`) |
| Policy, gate, cursor, checks, actor | `crates/leas/src/ops/heartbeat.rs` (new) |
| Connect precondition | `crates/leas/src/ops/connect.rs` |
| Probe result forwarding | `crates/leas/src/ops/events.rs`, `crates/leas/src/types.rs` (CoreEvent) |
| Startup/config plumbing | `crates/leas/src/state.rs`, `crates/leas/src/main.rs`, `crates/leas/src/ui/run` path already used by other loops |
| Settings | `crates/leas/src/ops/settings.rs`, `crates/leas/src/types.rs` (`SettingsSection`) |

## Compatibility boundary

- No DDL / no `SCHEMA_VERSION` bump; cursor via `app_meta`.
- Existing config files load with Heartbeat disabled (serde defaults).
- One deliberate behavior change: activation gate on every connect (spec D10).
- No change to ordering-law keys or the job queue.

## Tasks

### T1 — Config contract (`leas-config`)

Files: `crates/leas-config/src/heartbeat.rs` (new), `app_config.rs`
(`pub heartbeat: HeartbeatConfig`), `lib.rs` re-exports.

- `SwitchPolicy` enum: `SameAsn | SameCountry | SameContinent | Unrestricted`,
  kebab-case serde + `Display`/`FromStr`, `SELECT_CELL` const.
- `HeartbeatConfig` with the spec §3.4 fields and D19 defaults.
- RED first: `policy_round_trips_through_serde_and_str`, `defaults_are_d19`,
  `unknown_policy_is_an_error`.

Verify: `mbx nextest run -p leas-config heartbeat`.

### T2 — Identity artifacts (`leas-geoip`)

Files: `crates/leas-geoip/src/lib.rs` (+ `Cargo.toml` if a dep is needed — none
expected).

- `AsnDb`: second mmdb handle (same atomic fetch, mmap reader, bounded moka
  cache), URL `…/GeoLite2-ASN.mmdb` beside the city artifact, cap 64 MiB.
- `Asn { number: u32, organization: Option<String> }`, `asn_by_ip`.
- `GeoIp::continent_by_ip` decoding `continent/code`, own cache.
- RED first: `asn_number_normalizes_provider_spellings` (pure normalizer for
  `12668` / `"AS12668 LLC …"`), `asn_lookup_reads_the_artifact`
  (`real_assets_tests` gate, skipped without network).

Verify: `mbx nextest run -p leas-geoip`.

### T3 — Policy + gate core (`leas/src/ops/heartbeat.rs`, pure)

Files: new module, registered in `ops/mod.rs`.

- `Identity { asn: Option<u32>, country: Option<String>, continent: Option<String> }`
- `Policy::permits(baseline, candidate) -> bool` (restricted levels require the
  compared field on BOTH sides; `None` never satisfies a restricted level).
- `Activation::{Ready, Verify, Refuse}` from `ProfileStats`:
  `!purged && ring.latest_ok() == Some(true) && latency.ip.is_some()`.
- Check classification `CheckVerdict::{Reachable, Unreachable}` over
  `Result<reqwest::Response, reqwest::Error>` — any response is reachable.
- Failure text for logs: one line per decision class.
- RED first: `#[rstest]` tables for policy and activation, classification.

Verify: `mbx nextest run -p leas heartbeat`.

### T4 — Settings surface

Files: `ops/settings.rs` (`HEARTBEAT_DEFS`, `field_defs`, `config_value`,
`apply_settings_fields`), `types.rs` (`SettingsSection::Heartbeat` + Display +
tree group), `ui/settings.rs` if the section list is enumerated there.

- Fields: enabled, policy (Select), interval, check timeout, attempt cap,
  round K, backoff cap, check URLs (comma-joined), reserved slots.
- RED first: settings-defs parity test (every def key resolves through
  `config_value` and back), policy round-trip through the form.

Verify: `mbx nextest run -p leas settings`.

### T5 — Activation gate on connect

Files: `ops/connect.rs`, `state.rs` (`heartbeat` runtime struct), `types.rs`
(CoreEvent `HeartbeatProbeDone`), `ops/events.rs` (forward result, resume
pending activation).

- `connect_to_profile` consults `Activation`; `Verify` starts one single-link
  Real Test (`ops::ping::start_real_ping`) and records the pending pair;
  `Refuse` logs and returns.
- `connect_to_profile_verified` used by the heartbeat switch (its own fresh
  probe is the proof) — never re-tests (D11).
- Result handler resumes a pending activation on success with an exit IP.
- RED first: gate table drives connect/verify/refuse with a fake probe handle.

Verify: `mbx nextest run -p leas heartbeat gate`.

### T6 — Check round

Files: `ops/heartbeat.rs` (async check round), reuse
`ops::stream_import::http_client` with `LiveProxy`.

- Parallel checks with per-target timeout; all-fail → confirm after 5 s.
- RED first: a hermetic tokio test with three local listeners (one refused)
  proving classification and the all-fail rule; a unit test for confirm
  scheduling.

Verify: `mbx nextest run -p leas heartbeat check`.

### T7 — Candidate selection + cursor

Files: `ops/heartbeat.rs`.

- Query `Database::profiles_page` (`LinkDomain::Active`, `StateMask::ALL`,
  `PageSort::Test`) + `load_page_projection`; filter by policy with observed
  exit first, unknown second, observed-violating excluded; prefilter inbound
  identity via `GeoIp`/`AsnDb` without excluding.
- Cursor: `heartbeat.cursor` (rank-stream offset) + `heartbeat.visited`
  (bounded id list) in `app_meta`, reset when the eligible pool is covered.
- RED first: selection table over fabricated rows (observed-satisfying,
  unknown, violating, purged), cursor advance/clear.

Verify: `mbx nextest run -p leas heartbeat candidate`.

### T8 — Actor + switch orchestration

Files: `ops/heartbeat.rs`, `main.rs` (spawn when enabled), `state.rs`,
`types.rs` (events), `ops/events.rs` (handle switch request).

- Loop: tick → checks → confirm → active-link probe → candidates (≤4) →
  `HeartbeatSwitch { endpoint, protocol }` → main loop disconnects,
  `set_active`, connects verified; re-check; else next candidate.
- Backoff 1→2→4→8→10 min; one warning per round; disarm on user disconnect.
- Reserved slice: batch `real_concurrency` reduced by `reserved_slots` while
  armed.
- RED first: actor state machine with injected probe/connect fakes
  (verify → switch ordering, attempt cap, backoff, stay-dead).

Verify: `mbx nextest run -p leas heartbeat actor`.

### T9 — Verification + docs

- `mbx clippy --workspace --exclude leas-oracles --all-targets --all-features -- -D warnings`
- `mbx nextest run -p leas-config -p leas-geoip -p leas`
- Surface README/changelog needs in the final report (not edited here).

## Risks carried from the spec

Provider censorship keeps a working tunnel refused (D6/D9); continent treats RU
as EU; rotation coverage is N/K rounds; stale ring success passes the gate;
duplicate probe race accepted by the per-link gate.

## Execution route

Inline (`executing-plans`): the tasks share `ops/heartbeat.rs` and the connect
path, so one owner avoids merge churn. Review loop after each task, then a
scoped commit.
