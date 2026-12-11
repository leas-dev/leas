# ADR 0021 — Link state machine and grouping

- **Status:** Accepted
- **Date:** 2026-12-07
- **Supersedes:** none
- **Amends:** ADR 0003 (stored ordering keys), ADR 0006 (purge evidence / Purgatory), ADR 0015 (sibling barrier)
- **Related:** ADR 0002 (write-behind), ADR 0012 (owned driver/migrations), ADR 0016 (latency columns/auth flag), ADR 0020 (binary identity/prepared ingest)

## Context

The endpoint carried four jobs: page row, lifecycle unit, coverage scope and
test gate. A successful link retired every sibling; `rank_proven` hid untested
siblings from every scope; `PlanScope` had a gap (fast-only bins 6–11); the
sibling barrier ignored the pair-test table; source grouping was unused; and the
lifecycle was encoded by bin arithmetic across `profile_stats`,
`endpoint_rank`, `error_*`, `purge_reason`, the ring and the untestable text
marker.

The 2026-12-04 research and the 2026-12-04 pair-test table concluded that the
link, not the endpoint, is the only lifecycle and coverage unit, while the
endpoint remains the display projection. This ADR records the durable choices.

## Decision

1. **One pure heart.** `crates/leas-linkstate` is `#![no_std]`, zero-allocation,
   edition 2024, with no workspace dependencies (only `bitflags`). It owns the
   fact algebra, `apply(&Facts, Event) -> Result<Applied, TransitionError>`,
   `derive(&Facts) -> State`, `EvidenceClass`, link/endpoint keys, scopes,
   projections and `GateDecision`. `leas-db` maps rows and persists;
   `leas` maps native shapes and capability. The existing pure rank law moves
   into the core; SQL materialization stays in `leas-db`. No CGP: one law, one
   context.
2. **Seven evidence states + orthogonal purge.** `State` is `Alive`, `Degraded`,
   `TransportOnly`, `Unverified`, `Failed`, `Unresolved`, `Untestable`;
   `purged` is a flag from `purge_reason`, not a state. `EvidenceClass` is the
   existing 17-value ordering bin (`0..=16`, `Purged = 16`); the seven states
   are a separate partition, not the key. The link key and page order are
   unchanged. A fast error with a proven ring is `Degraded` with the fast
   error’s evidence class.
3. **Purgatory is a domain.** `newest_claim = max(source membership,
   last_used, success stamp)` across all links; a disabled source stops
   claiming. Purgatory = stale claim **or** every link purged. A claimed
   all-purged endpoint is Purgatory. Retention expiry deletes the row outside
   the state machine; no `Expired` state.
4. **Separate derived state.** `link_state(protocol_id, endpoint_id, state,
   purged)` with PK and one `(endpoint_id, state, purged)` index; written by the
   post-commit refresh in the same transaction as the endpoint rank, only for
   changed keys, guarded by the live `profile_stats` row. One-flush lag; import
   refreshes before returning. A delete trigger removes rows; rekey/merge
   rebuilds do an explicit rebuild. No `user_version` bump.
5. **Protocol-scoped testability.** `protocols.testability`/`reason_code` are
   protocol facts, written by the binary’s capability pass after open and after
   import, before link-state derivation; `Unknown` is not `Untestable`.
6. **Link-level scopes and independent filters.** Page filters are per-view
   seven-state masks; the view fixes the purge domain. The batch filter is a
   global `(state mask, purge mask)`, independent of the page/view, saved
   separately; any non-empty combination is valid, zero-match is allowed,
   empty is disabled. `PlanScope` is replaced by the link scope.
7. **Pair-table gate.** The gate is `(relation, failure stage/cause/
   transport_failed/credential_rejected)`. `Same` requires the identical pinned
   `DialTarget`; `Intersects`/`Unknown` test. R2 keeps the second account; R3/R4
   drop the exclusive shape on success; X-l4/mixed/front are independent. The
   sibling barrier is amended accordingly.

## Consequences

- The endpoint page and index shape survive; the link law is testable without
  I/O and can be model-checked.
- `rank_proven`/`rank_alive` become endpoint projections (`Working`/`RealLive`,
  both `!purged`); `newest_claim` reuses `rank_newest_seen` and the band index.
- A 100k feed gets one link-state backfill after a law change; startup is
  synchronous with a measured budget, background if it exceeds 2 s.
- Rollback is a backup restore: an older binary does not maintain
  `link_state`, and re-upgrade forces a rebuild. No cursor downgrade.
- The batch filter no longer inherits the page/view; coverage choices are
  explicit and saved separately.
- The state table is derived data: it is never exported and can be rebuilt.

## Amendment 2026-12-08 — link-level domain and one batch target

**Status: accepted and implemented 2026-12-08.**

Supersedes decisions 3, 4 and 6 on the domain/filter surface.

- **Purgatory is per link.** A link is Purgatory when `purged` is set **or**
  its own `last_seen_at` is older than the active TTL. Active is the
  complement. A mixed endpoint can appear in both page views; each view carries
  only its domain's links. `link_state.domain` and
  `endpoint_state.active_mask`/`purgatory_mask` materialize it.
- **Per-domain rank.** `endpoint_rank` remains the All rank;
  `endpoint_rank_scope(endpoint_id, domain, …)` carries the Active/Purgatory
  subset with a covering `(domain, band, …)` index. `rank_bin == 16` means all
  links **in that scope** are purged; the endpoint invariant remains
  “`endpoint_rank.rank_bin == 16` ⇔ every endpoint link purged.”
- **One target.** The batch target is `BatchTarget { domain, states }`,
  snapshotted into `TaskSpec`; there is no independent purge axis,
  `PlanScope`, `PurgatoryView`, or separate batch filter popup. The test menu
  is the only target editor. `Real Test (Purgatory)` is the generic Real Test
  with `domain = Purgatory`.
- **Compatibility.** Config v1 `batch_purge` maps to the domain selector; v24
  drops/rebuilds the derived tables and clears `rank_weight_meta` so an
  upgraded file repopulates states and scope ranks. No down migration.
