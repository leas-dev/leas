# Heartbeat system — active-link liveness and policy-constrained switching

- **Status:** Draft for review (no code changes authorized by this spec)
- **Date:** 2026-12-16
- **Evidence:** code inspection of `crates/leas/src/ops/connect.rs`,
  `ops/events.rs`, `ops/enrich.rs`, `ops/ping.rs`, `ops/ping_native.rs`,
  `ops/scheduler.rs`, `ops/job_scheduler.rs`, `ops/settings.rs`,
  `crates/leas-config/src/{app_config,ip_provider}.rs`,
  `crates/leas-geoip/src/lib.rs`, `crates/leas-linkstate/src/{rank,event}.rs`,
  `crates/leas-db/src/{database,models_toasty}.rs`,
  `docs/reference/ordering-law.md`; plus one live provider capture from the
  development host on 2026-12-16 (see §1.4).
- **Related:** ADR 0002 (write-behind), ADR 0006 (purge evidence), ADR 0010
  (materialized active band), ADR 0021 (link state machine),
  `docs/reference/ordering-law.md`, `docs/reference/database.md`,
  `docs/reference/protocols.md`.

## Aegis Visibility

The feature adds a runtime actor that can change the user's network path, a
new connect precondition that touches every connect, a new configuration
contract, and a new identity source (ASN mmdb). Those are durable owner,
contract and compatibility surfaces, so the work is spec-first and
review-gated. Nothing in this document is implemented.

## Goal

Keep the client in a working tunnel state after the user has connected once.
While Heartbeat is enabled and a tunnel is live, periodically verify that the
tunnel still carries traffic, and when it does not, move to another stored
link whose **exit identity** satisfies a user-selected restriction, or stay
dead and say so if none does.

Success is observable, not inferred:

- a dead tunnel is detected and replaced by a verified link within the
  reaction budget of §4.7;
- each switch is a single, logged decision with the old and new exit identity;
- a switch that would violate the restriction does not happen;
- the user's own job queue is never paused, resumed or reordered by Heartbeat.

## Non-goals

- No automatic return to a preferred/original link (decided: never).
- No proactive quality switching (high latency, packet loss) — only
  unreachability.
- No persisted history table or identity-age column (logs only).
- No auto-connect on launch; Heartbeat arms only after a tunnel is up.
- No multi-hop, no load balancing, no per-destination switching: one active
  link, one switch decision at a time.
- No change to routing rules, DNS resolution policy, or the ordering law's
  comparator.

## 1. Current state (grounded)

### 1.1 What exists

| Primitive | Owner | Contract it gives Heartbeat |
| --- | --- | --- |
| Session connect/disconnect | `ops/connect.rs:26` `connect_to_profile`, `:221` `disconnect` | one active session; `state.connected`, `connecting`, `connected_protocol_id`, `disconnect_tx` |
| Live tunnel endpoint | `state.rs:100` `LiveProxy`, `:232` `state.live_proxy` | local SOCKS5 endpoint set on `Connected`, cleared on disconnect (`events.rs:487-528`); subscription fetches already ride it (`subscriptions.rs:409-414`) |
| SOCKS-proxied HTTP client | `ops/stream_import.rs:697` `http_client(user_agent, proxy)` | reused for Heartbeat checks (`socks5h`) |
| Real Test / exit-IP read | `ops/ping_native.rs:540` `fetch_exit_ip`, `:822` `fetch_ip_info` | provider fallback chain (`ip_provider.rs:128`), `"<ip> | <country>"` answer |
| Probe result application | `ops/events.rs:288-307` | a Real Test success stamps `last_seen_at`, clears the failure marker, appends the stability ring, stages the RESULT group |
| Ordering law | `docs/reference/ordering-law.md` §1-§6; `leas-linkstate/src/rank.rs:95-118` | `bin` ladder, `stab_bin`, `rank_alive`, `rank_proven`; Alive band 0 |
| Per-link probe gate | `ops/scheduler.rs` `TaskScheduler::schedule/complete` | at most one live probe per `(protocol, endpoint)`; DNS deferral |
| Job queue | `ops/job_scheduler.rs:58` `TaskSpec`, `:85` `is_busy`, `:120` `stop` | one running task, stop = pause; Heartbeat must not touch it |
| Settings registry | `ops/settings.rs` defs + get/set match; `types.rs:432` `SettingsSection` | new section = defs table + get/set arms + section entry |
| Geo mmdb | `leas-geoip/src/lib.rs:12` city artifact, `:55` `GeoIp`, `:106` `location_by_ip`, `country_sync` | mmap reader, bounded caches, heal-with-backoff, atomic validated download |
| Persisted key/value | `leas-db/src/database.rs:1303` get, `:1315` set (`app_meta`) | cursor/backoff state without DDL |
| Raw link writer | `database.rs:1078` `LINK_UPSERT_PREFIX`, `:1876` `apply_link_patches_tx` | the only writer of `latency.ip` |

### 1.2 What is missing

1. No liveness check that rides the **live session**; Real Test opens its own
   tunnel per probe.
2. No ASN or continent data. `leas-geoip` is country/city only; providers
   return `asn`/`asn_organization`/`continent_code` but `IpProvider::parse`
   (`ip_provider.rs:140`) collapses everything to `"<ip> | <country>"`.
3. No activation precondition in `connect_to_profile`.
4. No actor, config, settings section, policy enum, or backoff state.
5. `latency.ip` (`models_toasty.rs:328`) has **no observation timestamp**, and
   `last_seen_at` cannot substitute: it is restamped by any data-carrying
   success including Speed Test, which carries `ip_info: None`
   (`speed_test.rs:408`, `events.rs:288-307`).

### 1.3 Naming that already has an owner

The requested ladder (Alive → Degraded → New → Failed) must NOT be
re-implemented. It is the ordering law's `bin` ladder
(`ordering-law.md` §2) plus `band` (§5):

| Heartbeat tier | Existing predicate |
| --- | --- |
| Alive | `band = 0` (`rank_alive`, `rank.rs:112`) |
| Degraded (working but flaky) | real bin 0–5 or fast 6–11 with `stab_bin` 5–7 |
| New / never measured | bin 12 (or 15, DNS-unresolved) |
| Failed | bin 13/14 |

A second classification would be a second owner of "which link is best"
(ADR 0003). Heartbeat reads the law; it does not re-derive it.

### 1.4 Live provider capture (2026-12-16, development host)

- `api.ip.sb/geoip`: `asn` (number), `asn_organization`, `continent_code`,
  `isp`, `organization`, `region`, `region_code`, `city`, `postal_code`,
  `latitude`, `longitude`, `timezone`, `offset`, `country`, `country_code`.
- `api.ipapi.is/` (free tier): `asn` as `"AS12668 LLC KomTehCentr"`,
  `company`, `region`, `city`, `lat`, `lon`, `timezone`, `hostname`,
  `is_bogon`; paid flags (`is_vpn`, `is_proxy`, `is_datacenter`) are absent.
- `cloudflare.com/cdn-cgi/trace`: `ip`, `loc`, `colo`, `tls`, `http`, `warp`.
  No ASN.
- `ip-api.com/json/`: timed out from this host, with and without `?fields=`;
  `api-ipv4.ip.sb` answered `403`.
- Verified continent edge: Yekaterinburg, Russia reports
  `continent_code: "EU"`.

Consequence: exit identity of a link is available from the exit-IP answer plus
an offline mmdb lookup, but provider reachability itself is part of the threat
model.

## 2. Decisions (binding for the plan)

Each row is a user decision from the design interview. "Why" is the reason the
plan must preserve; changing a row requires a new decision, not an edit.

| # | Decision | Why |
| --- | --- | --- |
| D1 | A switch may only be triggered when **all** configured check targets fail, confirmed by a second full round | Separates "this destination is blocked" from "the tunnel is dead"; matches the existing two-observation confirm law |
| D2 | Check targets are 3 user-configured HTTPS URLs, 5 s each, evaluated in parallel; any complete HTTP response = reachable; transport/TLS failure or timeout = unreachable | ISP block pages over TLS interception surface as handshake errors; a status-code rule would fire on legitimate refusals |
| D3 | After a confirmed all-fail, the **active link is always Real Tested** first | A blocked check-target set must not cause a needless switch; the test also refreshes the active link's exit identity |
| D4 | Candidate ladder = ordering law bins, Alive first | One owner for "best"; no parallel classification |
| D5 | Every candidate is **verified by a full Real Test immediately before the switch** | Exit identity is the switch currency and can only be observed through that link |
| D6 | A candidate whose exit identity could not be observed is **ineligible** under any restricted policy | Strict by decision; an unknown exit is exactly the unbounded-alert case |
| D7 | Restriction levels: Same ASN < Same Country < Same Continent < Unrestricted | Continent is the loosest restricted level; RU=EU makes it weaker than country, never a substitute |
| D8 | Baseline identity is **rolling**: the exit of the link being replaced; **never** the inbound/server identity | Relays make inbound a wrong predictor; the destination sees the exit |
| D9 | If the connect-time exit fetch fails, the **last known exit IP** of the active link is the baseline, marked stale | Keeps switching possible during provider censorship without inventing an identity |
| D10 | Activation gate, applied to **every** connect: last real probe succeeded **and** an exit IP is known (`gate` §4.6) | Guarantees the baseline exists; no synchronous test at connect |
| D11 | Heartbeat pre-switch verification **is** the gate evidence; the gate never re-tests | One test, not two |
| D12 | Heartbeat probes use a **reserved 4-slot slice**; the job queue is never paused, resumed or reordered | A user's hours-long batch must neither starve Heartbeat nor be silently resumed by it |
| D13 | Backoff rounds test a **rotated window** of eligible candidates (K = 32), 1→2→4→8→10 min | Bounded rounds; full coverage over time instead of one hours-long batch |
| D14 | Max 4 candidates per switch attempt, one at a time, stop at first success | Bounds the outage; each attempt ≤ one probe budget |
| D15 | No candidate satisfying the policy → **stay dead**, warn; no silent downgrade | The policy is the user's risk decision |
| D16 | No automatic return to a previously preferred link | Each return is another identity change/alert |
| D17 | Persist policy + rotation cursor; no auto-connect on launch | Restart is a user action; state resumes on the next session |
| D18 | History is log lines only; no table, no identity-age column | The active-link confirm test refreshes the baseline before any comparison, so a timestamp column earns nothing |
| D19 | Defaults: interval 60 s, check timeout 5 s, attempt cap 4, backoff cap 10 min, 3 check targets | Interview parameters |

## 3. Architecture and owners

### 3.1 Components

| Unit | Owner | Change |
| --- | --- | --- |
| `HeartbeatConfig` + `SwitchPolicy` | `crates/leas-config/src/heartbeat.rs` (new module, re-exported by `app_config.rs:24`) | config section, serde defaults, policy enum with `Display`/`FromStr` for the settings cell |
| `AsnDb` (ASN lookups) + continent lookup | `crates/leas-geoip/src/asn.rs` (new) and `Location`/`GeoIp` extension | second mmdb artifact, same mmap/heal/cache pattern |
| Heartbeat actor | `crates/leas/src/ops/heartbeat.rs` (new) | tokio task; owns the round state machine; communicates through `CoreEvent` and the DB |
| Connect gate + exit refresh | `crates/leas/src/ops/connect.rs` | precondition before session spawn; post-`Connected` exit refresh that rides `LiveProxy` (provider chain through `http_client`), never a second tunnel |
| Single-link probe primitive | `crates/leas/src/ops/ping.rs` (extracted from the batch dispatcher) | one function that probes one link and emits the existing `SpeedTestResult` event |
| Settings surface | `ops/settings.rs` defs + get/set; `types.rs:432` section enum; `ui/settings.rs` | `Heartbeat` section |
| Persistence | `app_meta` keys `heartbeat.cursor`, `heartbeat.visited` | no DDL, no `SCHEMA_VERSION` bump |

### 3.2 Round flow

```mermaid
flowchart TD
    A[interval tick] --> B{connected?}
    B -- no --> A
    B -- yes --> C[check round: 3 targets in parallel through LiveProxy]
    C --> D{all failed?}
    D -- no --> A
    D -- yes --> E[confirm round after 5 s]
    E --> F{all failed again?}
    F -- no --> A
    F -- yes --> G[Real Test the ACTIVE link]
    G --> H{succeeded?}
    H -- yes --> I[refresh exit identity, log, reset backoff]
    I --> A
    H -- no --> J[candidates: law order, rotated window, policy prefilter]
    J --> K{eligible candidate?}
    K -- no --> L[stay dead, warn, backoff sleep]
    L --> A
    K -- yes --> M[Real Test candidate, attempt <= 4]
    M --> N{probe ok AND exit identity observed AND policy satisfied?}
    N -- no --> M
    N -- yes --> O[disconnect, set_active, connect]
    O --> P{Connected?}
    P -- no --> M
    P -- yes --> Q[immediate check round]
    Q --> R{healthy?}
    R -- yes --> S[log switch with old/new exit, reset backoff]
    R -- no --> M
```

### 3.3 Runtime owner and channels

`AppState` cannot be shared with a background task, so Heartbeat is an actor
in the existing style:

- spawned from `main` after `AppState` exists; holds `Arc<Database>`,
  `Arc<LiveProxy>`, `Arc<TaskScheduler>`, a `Sender<CoreEvent>`, a config
  snapshot, and the ASN/geo handles;
- outbound: `CoreEvent::HeartbeatDecision { .. }` lines (log + status) and
  `CoreEvent::HeartbeatSwitch { endpoint_id, protocol_id }` requests;
- inbound: nothing mutates `AppState` directly. The main loop applies
  verification results exactly like batch results, and performs the switch
  (`set_active` then `connect_to_profile`), because both need `&mut AppState`;
- settings save re-sends the config snapshot;
- disarm on `Disconnected` unless `heartbeat.switch_in_progress` is set for
  the round (the switch tears the old session down first by design);
  a user-initiated disconnect always disarms.

### 3.4 Configuration contract

Defaults are the interoperability boundary: a config with no `heartbeat` key
loads `enabled = false`, and every other field takes the D19 defaults, so the
only behaviour change for an untouched install is D10 (the gate), which is a
separate, deliberate decision.

```jsonc
"heartbeat": {
  "enabled": false,
  "check_urls": [
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://www.gstatic.com/generate_204",
    "https://example.com/"
  ],
  "interval_secs": 60,
  "check_timeout_secs": 5,
  "policy": "same-country",
  "attempt_cap": 4,
  "round_k": 32,
  "backoff_cap_secs": 600,
  "reserved_slots": 4
}
```

`policy` ∈ `same-asn | same-country | same-continent | unrestricted`.

### 3.5 Identity model

For an IP, the identity tuple is `(asn: Option<u32>, country: Option<ISO2>,
continent: Option<CC>)`:

- country and continent come from the city mmdb (`country/iso_code`,
  `continent/code`);
- ASN comes from the ASN mmdb (`autonomous_system_number`,
  `autonomous_system_organization`), normalized to the **number only** —
  providers disagree on spelling (`12668` vs `"AS12668 LLC …"`), and one
  normalizer must own it;
- an identity is **observed** only when produced by a probe through that link
  (exit IP) — never inferred from the endpoint's inbound address for policy
  comparison (D8);
- inbound identity (stored `endpoint_ip` address or a tunnel-free DNS lookup)
  is a **prefilter only**: it orders which candidates are worth probing, and
  never satisfies the policy on its own.

If a restricted policy is enabled and the ASN artifact is unavailable, ASN
levels are unsatisfiable: candidates are ineligible and the actor logs the
missing-artifact reason (D6, strict).

## 4. Semantics

### 4.1 Check round and classification

- Build one `reqwest::Client` via `http_client("leas-heartbeat", live_proxy)`
  for the round; `socks5h` means DNS for the target is resolved at the exit.
- Send all 3 `GET`s concurrently; per-target deadline `check_timeout_secs`.
- Reachable = any complete HTTP response (status ignored, body dropped);
  unreachable = connect timeout, read timeout, TLS error, SOCKS refusal,
  malformed response.
- One event line per all-fail round (not per target); a target that fails
  while others succeed contributes no user-visible line, only debug.
- Confirm round: repeat the full set after 5 s. A single failing target never
  acts (D1).

### 4.2 Active-link confirm

On confirmed all-fail, Heartbeat probes the **active link** through the
existing single-link Real Test primitive. Outcomes:

- success: the tunnel is fine and a check target set is what broke; refresh
  the exit identity (the probe's `ip_info`), reset backoff, log
  `heartbeat: checks failed, tunnel healthy (checks 3/3 down)`; no switch.
- failure: proceed to candidates. This test is the freshest possible baseline
  observation (D8/D9) and removes the need for an identity-age column (D18).

### 4.3 Candidate source, eligibility, ordering

1. Source: `BatchTarget::new(LinkDomain::Active, StateMask::ALL)` — the
   Active domain only, purged rows excluded; order = ordering law
   (`endpoint_rank_key_v2`), which puts Alive first (D4). Purgatory rows are
   never candidates: their feed stopped listing them.
2. Prefilter per row: exit identity if `latency.ip` exists, else inbound
   identity (stored address, else a single tunnel-free DNS lookup, bounded by
   the existing resolver semaphore). **Only an observed exit identity may
   exclude a row** (D8): an inbound address can order the window, never drop
   from it — a relay's inbound says nothing about its exit, and excluding on
   it would discard the one viable candidate. Inside the window the order is:
   rows whose observed exit satisfies the policy, then unknown/inbound-only
   rows (the relay case, verified by the pre-switch probe), and never rows
   whose observed exit violates it — probing those cannot pass the policy
   check, so they only consume the attempt cap. Such a row re-enters the pool
   only when a later user-driven Real Test writes a new `latency.ip`; Heartbeat
   itself never probes it.
3. Persist the resume position as `heartbeat.cursor` — the offset into the
   law-ordered stream, read and written through `app_meta` (no DDL). Rank
   drift between rounds is accepted: a probed row moves in the order, a
   re-probe is idempotent, and the attempt cap bounds the work. A window that
   reaches the end wraps to 0. The cursor stores no visited set; coverage is
   positional, not membership-based, precisely because rank drift makes any
   persisted membership set stale.
4. One candidate at a time (D14).

### 4.4 Verification and switch

For each candidate, in ladder order:

1. `TaskScheduler::schedule(&link, TaskKind::RealPing)`; on `Queued` /
   `QueueFull` / `DnsDeferred`, skip the candidate this round (never queue it).
2. Probe with the single-link primitive under the reserved slice.
3. Result must be: probe ok **and** exit IP parsed **and** identity policy
   satisfied against the rolling baseline. Otherwise the candidate is
   rejected with one debug line naming the class (probe / identity / policy).
4. On success: `disconnect` the current session, `profiles::set_active` to the
   candidate protocol, `connect_to_profile`. Wait for `Connected` under the
   existing connect budget. A failed connect counts as a candidate failure.
5. After `Connected`: immediate check round. Healthy → log
   `heartbeat: switched <old exit> (<old identity>) -> <new exit> (<new
   identity>)`, reset backoff. Unhealthy → next candidate.

### 4.5 Recuperation rounds

When no candidate qualifies or all 4 attempts fail:

- stay on the current (dead) link, do not disconnect;
- sleep 1, 2, 4, 8, then 10 min (cap), each round taking the next K = 32
  eligible candidates from the cursor (D13), stopping at the first success;
- one warning line per round with the tested/failed counts and the policy;
- the policy is never relaxed automatically (D15).

### 4.6 Activation gate (connect contract)

Predicate, evaluated from stored state (no network):

```
activable(link) = !link.purged
               && ring.latest_ok() == Some(true)        // last real probe succeeded
               && latency.ip.is_some()                  // an exit was observed at some time
```

- `connect_to_profile` consults this **before** spawning the session
  (`connect.rs:26`).
- Activatable → proceed exactly as today.
- Not activatable → start one single-link Real Test (same reserved slice
  semantics), log one line when it starts, and on success + exit IP connect;
  on failure refuse, log one line with the failure class, and stay on the
  current link or disconnected (D10).
- Heartbeat's own switch path evaluates the gate and is satisfied by the
  fresh facts its pre-switch test just produced, so it never runs a second
  test (D11).
- The connect-time exit refresh rides the live session (`LiveProxy` + the
  `http_client` provider chain), so it observes the real exit without opening
  a second tunnel. On failure the last known `latency.ip` stays the baseline,
  marked stale (D9).

The switch side effects (steps 4-5 of §4.4) are executed by the main loop when
it receives `CoreEvent::HeartbeatSwitch`; the actor never touches `AppState`.

### 4.7 Reaction budget (derived)

| Segment | Worst |
| --- | --- |
| interval tick | 60 s |
| check round (parallel) | 5 s |
| confirm delay + round | 10 s |
| active-link confirm test | 20 s (3 attempts × 5 s + exit phase) |
| 4 candidate verifications | 80 s |
| switch connect | 15 s |

Nominal detection-to-recovery (Alive candidate on first attempt) ≈
130 s; worst case ≈ 190 s, i.e. "about two to three minutes" with the
shipped defaults. These follow from the defaults in D19 and shrink with a
shorter interval; they are not user-tunable individually. `real_ping_retries`
= 2 means three attempts, which is why one verification is budgeted at 20 s.

## 5. Failure and recovery matrix

| Condition | Behaviour |
| --- | --- |
| Check targets all fail, active test ok | Keep link, refresh exit, log, no switch |
| Check targets all fail, active test fails, no eligible candidate | Stay dead, warn, backoff rotation |
| Candidate probe ok but no exit IP (providers blocked) | Ineligible, rejected (D6) |
| Candidate's observed exit already violates policy | Excluded from the window, never probed; needs a user-driven Real Test to re-enter |
| Candidate exit violates policy at verification | Rejected; baseline is rolling, never updated by a rejection |
| Connect to verified candidate fails | Candidate counted failed; next candidate |
| Switch succeeds but checks fail immediately | Next candidate; the previous link is not restored |
| ASN mmdb missing while policy ≠ unrestricted | No eligible candidate; warn naming the artifact |
| User manually connects during a round | Round aborts; new session becomes the baseline |
| User disconnects | Heartbeat disarms until the next `Connected` |
| Settings changed while armed | New config applied at the next tick; cursor preserved |
| User job queue running | Heartbeat probes run in the reserved slice; queue untouched (D12) |
| Baseline stale (connect-time fetch failed) | Compare against last known exit IP, mark stale in the log line |

## 6. Compatibility boundary

- **No schema change.** No new column, no `SCHEMA_VERSION` bump; cursor and
  visited state live in `app_meta` (`database.rs:1303/1315`).
- **Ordering law unchanged.** Heartbeat consumes `endpoint_rank` keys; it
  never writes rank inputs beyond what a normal Real Test writes through the
  existing event path.
- **One behaviour change for everyone:** the activation gate (D10) applies
  even with Heartbeat disabled. Existing Alive links with a known exit are
  unaffected; New/Failed links gain one Real Test before connecting, which
  is a deliberate, user-approved change and must be documented in the README
  and changelog.
- **New artifact:** `GeoLite2-ASN.mmdb` from the same P3TERX mirror as the
  city database (`leas-geoip/src/lib.rs:12`), lazily fetched like the city
  file, bounded by the same size cap pattern. It is only required for
  restricted policies.
- **Config compatibility:** missing `heartbeat` key → disabled with §3.4
  defaults; unknown `policy` value is a config error (fail closed, do not
  silently become `unrestricted`).

## 7. TDD route

Strict TDD on the seams that can silently pass while broken; light on pure
formatting/settings plumbing.

| Test | Type | Proves |
| --- | --- | --- |
| `activation_predicate_table` | unit `#[rstest]` over (purged, ring, ip) states | the gate is status-based and every combination is decided |
| `policy_compare_table` | unit `#[rstest]` | Same ASN/Country/Continent/Unrestricted at equal, differing, and unknown identities |
| `identity_normalizer_accepts_every_provider_spelling` | unit | numeric `asn`, `"AS12668 …"`, missing → one normalized form |
| `check_classifies_transport_failure_not_status` | unit over a classification function | a 500/403 response is reachable; a TLS/connect error is not |
| `candidate_window_rotates_and_clears_visited` | unit | cursor/visited semantics, no starvation, bounded work |
| `reserved_slice_reduces_batch_budget` | unit | effective concurrency when armed (D12) |
| `heartbeat_settings_round_trip` | unit + settings-defs parity | new section is visible, editable, defaulted |
| `asn_lookup_reads_the_artifact` | `real_assets_tests` gate | decode paths `autonomous_system_number`; no fixture mmdb is committed |
| `gate_refuses_and_connects_after_verify` | unit with a fake probe | connect path ordering: refuse vs verify-then-connect vs immediate |
| `oracle_heartbeat_switches_to_the_live_server` | leas-oracles e2e | acceptance §8 end to end |

## 8. Acceptance criteria (observable)

1. With Heartbeat armed and the tunnel's server stopped (oracle e2e), within
   the §4.7 budget the client disconnects the dead link, connects a verified
   candidate, and the next check round is healthy; the log carries exactly
   one switch line with both exit identities.
2. With only policy-violating candidates available, the system stays on the
   dead link, emits one warning per backoff round, and never connects to a
   violating link (asserted over ≥ 2 rounds).
3. With the active link healthy and all check targets blackholed, the system
   re-tests the active link, keeps it, and logs the "tunnel healthy" line
   without switching.
4. Connecting a New link performs one Real Test first: success connects,
   failure refuses and the previous state is unchanged.
5. A user Real Test batch running concurrently is never paused or resumed by
   Heartbeat (`is_busy`/`running_task` unchanged across a switch); the
   reserved slice is asserted directly (unit: effective batch concurrency
   drops by exactly `reserved_slots` while armed) rather than inferred from
   wall-clock throughput.
6. Heartbeat disabled → no checks, no actor work; the activation gate still
   applies.

## 9. Risks and retirement

- **Provider censorship is part of the threat model.** With all exit
  providers blocked, no switch can be verified and the policy keeps the
  client dead (accepted, D6/D9). Retirement path: a second identity source
  (e.g. a provider that answers through a plain TCP service) — not in scope.
- **Continent semantics.** Russia is `EU`; "Same Continent" is the loosest
  restricted level, not a country guard. Users wanting country granularity
  must select Same Country.
- **Coverage math.** N candidates / K per round, one round per backoff step
  capped at 10 min: N = 5 000, K = 32 → ~157 rounds ≈ 26 h worst case to
  cover the pool once.
- **Stale ring success.** A link whose last real success is old still passes
  the gate (status-based by decision); the first check after connecting will
  contradict it, and Heartbeat will switch again.
- **Duplicate probe race.** A user batch may probe the same link as a
  candidate; the per-link `TaskScheduler` gate is the first line (skip on
  `Queued`), and a residual duplicate is idempotent in the writer but appends
  two ring samples. Accepted, bounded by the 4-slot cap.
- **Check-host collateral.** A captive portal that answers any TLS request
  keeps checks "healthy" while the tunnel is broken; the active-link confirm
  (D3) is the backstop only after all checks fail, so a lying check set can
  delay detection. Accepted.
- **Retirement:** if the feature is removed, the gate is the only piece that
  changes existing behaviour; it must be retired together with the policy
  surface or kept deliberately.

## 10. Out of scope

- Automatic return / quality-based switching / load balancing.
- Identity history table, identity-age column, per-switch analytics.
- Region tables beyond continent; user-defined country groups.
- Auto-connect on launch.
- Changes to `IpProvider` parsing (providers remain the exit-IP source; ASN
  comes from mmdb, not providers).
- TUN-specific behaviour: checks ride `LiveProxy` and work identically in
  both inbound modes.

## 11. Open decisions for reviewer

1. **ASN artifact freshness:** pin the P3TERX release date like the city file
   (no update loop) or reuse the geo auto-update cadence (`geodata.rs:247`)?
   Recommendation: same cadence as the city database, one more asset.
2. **Reserved slice arithmetic:** reduce `real_ping_concurrency` by 4 while
   armed, or let Heartbeat exceed the cap by 4? Recommendation: reduce the
   batch's permits, so total network fan-out is unchanged (D12's literal
   reading).
3. **SameAsn with no ASN artifact:** refuse restricted policies at settings
   save with an explicit message, or accept and fail closed per candidate?
   Recommendation: accept the setting, fail closed at runtime, and surface
   the artifact status in the Heartbeat settings section.
4. **Task visibility:** should each Heartbeat verification appear as a line
   in the Tasks pane (it is not a queue task), or only in the log? The
   interview fixed "no queue mutation" but not UI presence.
5. **Check-host identity:** allow the same exit-IP providers as check targets
   (then one request yields both liveness and identity), or keep the two
   lists disjoint? Recommendation: disjoint by default, since a provider
   being blocked must not alone signal tunnel death.

## 12. ADR signals

Recommended once this spec is approved: an ADR (0022) recording
(a) the activation gate as a durable connect contract with the status
predicate verbatim, (b) exit identity as the switch currency and rolling
baseline, (c) Heartbeat's ownership boundary (actor outside the job queue,
reserved slice). Each is an owner/contract decision future code must not
silently reinterpret.
