# Config grouping and ordering — root-principles review

Status: research (2026-12-04, `b0b9c240`). Read-only code and document audit; no
new runtime measurement. This file proposes a target model and a staged
migration. It does not change behavior. The normative decisions now live in
`docs/aegis/specs/2026-12-07-link-state-machine-design.md` and ADR 0021; this
file remains the evidence and rationale.

The pair-test decision table in
[`../reference/pair-test-expectations.md`](../reference/pair-test-expectations.md)
is an input: grouping must expose the listener, shape and credential relations
that table assumes.

## 0. Verdict

The model is not "too normalized". The problem is that **one key — the
endpoint — carries four jobs at once**: display row, lifecycle unit, coverage
scope, and test gate. Those jobs need different units:

- **Provenance** belongs to the source subscription (many-to-many).
- **Execution** belongs to the link (config × listener) and its socket.
- **Presentation** may stay the endpoint row, with links nested.

Concrete consequences of the current conflation:

1. One successful link retires every sibling of its endpoint, so a second
   account on the same server, or a UDP sibling on the same numeric port, is
   never measured (`ops/ping.rs`, `completed_endpoints`; default
   `real_ping_test_all_protocols = false`).
2. Coverage scopes are endpoint-level. A proven endpoint with untested siblings
   is `Successful`, not `New`; the hidden siblings are absent from every scope.
3. Fast-only links (bins 6–11) match no scope at all — a documented gap.
4. The sibling gate ignores the pair table: it drops same-shape/different-creds
   siblings that can both be alive, and it drops independent L4/mixed/front
   siblings.
5. Source grouping exists in the schema and in `PageRequest.group_id`, but the
   Profiles tab passes `None`; there is no per-source view or test scope.

**Recommendation:** keep `endpoints` as the discovery/display identity. Add a
first-class **link state machine** and **link-level scopes**, derive a
**listener/socket key** for gating, and keep `endpoint_rank` as the page
projection. Do not re-key endpoints. This is smaller than a listener-first
rewrite and addresses the root cause.

## 1. Method and limits

Inspected at `b0b9c240`:

| Area | Evidence |
| --- | --- |
| ordering law | `docs/reference/ordering-law.md`; `crates/leas-db/src/endpoint_rank.rs` (`RankLink::key`, `bin`, `representative_index`, `compute_rank`, `refresh`) |
| page query and scopes | `crates/leas-db/src/profiles_query.rs` (`PageRequest`, `PlanScope`, `order_terms`) |
| plan walk and sibling gate | `crates/leas/src/ops/ping.rs` (`PlanWalk`, `PlanSource`, `dispatch_page`, `run_real_task`, `completed_endpoints`) |
| link identity and state | `crates/leas-db/src/models_toasty.rs` (`Endpoint`, `Protocol`, `ProfileStats`, `EndpointRank`); `docs/reference/database.md` |
| source membership | `groups`, `endpoint_groups`; `PageRequest.group_id`; `ProfilesLoad` |
| pair-test rules | `docs/reference/pair-test-expectations.md`; ADR 0015 |

Limits: no fresh corpus counts, no query plans, no timing. Existing measurements
are quoted only where the repository records them. Claims about user-visible
behavior are from code paths, not from a new run.

## 2. What the model is today

### 2.1 Layers

| Layer | Key | Cardinality | Role today |
| --- | --- | --- | --- |
| source group | `groups.id` | M:N via `endpoint_groups` | provenance; Sources tab; no Profiles filter |
| endpoint | `stable_hash(name, port)` | 1:N links | page row, rank row, dial target, group for dedup |
| link | `(protocol_id, endpoint_id)` | 1 state row | per-config measurement, error, purge, stability ring |
| config | `protocols.id = sig ^ cred_hash` | 1:N links | shape+credentials identity |
| shape | `protocols.sig` | 1:N configs | non-credential half; unused as a grouping key |

An endpoint may carry a port set (`endpoints.ports`, empty when `port` is the
whole specification) and an address set (`endpoint_ip`), neither of which is
part of the endpoint key. L4 (TCP/UDP) is not stored at all; it is derivable
from `ConnectShape`.

### 2.2 Ordering

Two keys, one implementation:

- link key: `(bin, stab_bin, !weight, -seen, protocol_id)`;
- endpoint key: the representative link's `(bin, stab_bin, !weight)` plus
  `(domain, sub_domain, addr, endpoint_id)`.

`endpoint_rank` materializes one row per endpoint. `bin` folds measurement
class, error class, DNS-unresolved and purge (0–16); `band` is the freshness
view (Alive/Active/Purgatory); `proven` is an endpoint-level OR across links;
`alive` is the representative's newest outcome. The representative is live-first,
then the minimum link key.

### 2.3 Test plan

A feed batch freezes endpoint ids in page order, then loads every link of each
endpoint and dispatches endpoint-major. Within an endpoint, links arrive sorted
by the link key. The real phase holds siblings behind a group-entry barrier: a
success on the first protocol marks the endpoint completed and every later
sibling is retired without a probe; a non-success releases the siblings.

```mermaid
flowchart LR
    S[source groups] -.->|endpoint_groups| E[endpoint name:port]
    E --> L1[link config A]
    E --> L2[link config B]
    E --> L3[link config C]
    L1 -.-> P[profile_stats state]
    L2 -.-> P
    L3 -.-> P
    E --> R[endpoint_rank<br/>representative link]
    R --> PAGE[Profiles page]
    E -.->|sibling gate| BATCH[Real Test batch]
```

## 3. Critical findings

### F1 — One key, four jobs

The endpoint is simultaneously the page identity, the rank row, the coverage
scope and the test gate. `PlanScope` predicates run on `endpoint_rank`;
`PlanWalk` freezes endpoint ids; `dispatch_page` groups by `endpoint_id`; the
sibling barrier is keyed by `endpoint_id`. A link is a second-class citizen:
it has no independently selectable scope and no endpoint-independent gate.

Consequence: every improvement to coverage or gating has to be expressed as an
endpoint-level exception, which is why the pair table's listener/shape/cred
distinctions have nowhere to live.

### F2 — The representative hides links, and `proven` hides their scope

`compute_rank` reads all links and stores the best one. `rank_proven` is true if
**any** live link's ring holds a success. `PlanScope::New` is
`rank_proven = 0 AND rank_bin = 12`.

Concrete case: endpoint `E:443` carries two accounts, same shape, different
credentials (pair row R2, best `2/2`). Account A succeeds. B is retired by the
sibling gate, so B has no measurement and no error. `rank_proven` is 1, the
endpoint's representative is A, and the endpoint is `Successful`. B is not in
`New` (the endpoint is proven), not in `Failed` (no marker), and not in
`Successful` as a link. It is invisible to every coverage scope (only the All
view's endpoint panel shows the unmeasured row) until A fails or the user turns
dedup off; A's continued success keeps it unmeasured indefinitely.

This is the single most important root defect: **scope membership is a
statement about a link, but it is stored as a statement about all links of an
endpoint.** The endpoint's `proven` OR is correct for "this server works"; it is
wrong for "this config has been answered for".

### F3 — Scopes have a hole and no partition invariant

`PlanScope` has `Successful`, `New`, `Failed`, `SuccessfulAndNew`, `All`.
Bins 6–11 (fast success, no real success) match none of them; the ordering law
itself records this. There is no declared invariant that every link belongs to
exactly one coverage scope, so a gap is invisible until someone counts.

The same hole exists for `[n-a]`/untestable rows: they are persisted as a real
error marker, so they land in `Failed` by accident rather than by a stated
state.

### F4 — The sibling gate contradicts the pair table

On a real success, `completed_endpoints` marks the endpoint and every later
sibling is retired without a probe. On any real failure — including a transport
failure — `run_real_task` releases the siblings and probes them; a comment in
that path says a transport failure retires the endpoint's other links, but the
`release_siblings(..., succeeded)` call does not special-case it. Both arms
ignore the relation.

Against the pair table:

| Pair relation | Pair table | Current gate |
| --- | --- | --- |
| same socket, same shape, different creds (R2) | both can be alive (`2/2`); test the second | second is dropped on first success |
| same socket, different shape (R3/R4) | at most one (`1/2`); drop the other on success | dropped — correct |
| same numeric port, TCP vs QUIC (X-l4) | independent (`2/2`) | dropped on first success — wrong |
| `mixed` SOCKS + HTTP (X-mixed) | both can be alive (`2/2`) | dropped on first success — wrong |
| known front/CDN (X-front) | both can be alive (`2/2`) | dropped on first success — wrong |
| same socket, dial failure | no sibling can pass | released and probed — over-probing |

On failure the gate is uniformly permissive: every sibling is released,
including a sibling of a dead shared socket and an R3/R4 sibling after an
explicit auth rejection. The pair table narrows both; the failure arm needs the
same relation check as the success arm.

The gate is not a bug in isolation; it is the endpoint-centric assumption made
explicit. The pair table says that assumption is false in four documented cases,
plus the R2 case that does not involve a listener exception at all.

### F5 — "Same endpoint" is not "same dial target"

`endpoints.id = stable_hash(name, port)`. A name can resolve to several
addresses; two names can resolve to one address; a port set can carry several
ports; TCP and UDP can share one numeric port; a CDN can route one `host:port`
by path/SNI/ALPN. L4 is absent from the schema, and a measurement is not tied to
the address that was dialed (the real probe dials the name and lets the OS
resolve it without persisting the address).

Consequence: the endpoint is a *discovery alias*, not a server. Grouping and
gating need a derived listener/socket key:
`(dialed address, dialed port, L4, front/demux class)`. The endpoint stays the
display alias.

### F6 — Source grouping is present but unused

`PageRequest.group_id` exists, `endpoint_groups` has the membership and the
`(group_id)` index, and `ProfilesLoad` has a `group_id` field. The tab always
passes `None`; the field's own comment says "the Profiles tab has no group
selector today". The batch plan also sets `group_id: None`.

Consequence: a user with hundreds of thousands of links from many feeds cannot
order, filter or test by source. An endpoint in several sources has one rank;
per-source freshness and priority cannot be expressed.

### F7 — The lifecycle is encoded by bin arithmetic, not one state machine

The same fact is represented by `bin` (0–16), `band` (0–2), `rank_proven`,
`rank_alive`, `error_kind`, `error_stage/cause`, `purge_reason`, `stab_mask/len`,
`latency_real/fast`, `resolved_at`, and the untestable text prefix. Transitions
are spread across the ping writer, write-behind column groups, the error-TTL
sweep, the purge classifier, the reband sweep and the import.

The invariants are real but live in comments and tests: "measured DNS is never
bin 15", "purged never represents while a live link exists", "a fast failure
never samples the ring", "untestable never purges". There is no executable
transition table that lists the states and the legal events.

Consequence: a new writer can violate an invariant without touching a single
state; a new scope can be added without proving coverage; the UI reconstructs
the state from cells.

### F8 — Rank refresh is endpoint-scoped because the law is

`refresh` loads every link of the requested endpoints, then `compute_rank` picks
the representative. A link result triggers a refresh of its endpoint, which
re-reads and re-ranks all siblings. For a feed with many links per endpoint
(the duplicate/config-heavy case), the cost per result grows with the group
size; the derived row cannot be updated from one link alone.

Consequence: the materialized unit is the endpoint because the semantic unit is
the endpoint. Moving to link-level state (and an endpoint rollup) makes refresh
proportional to the changed link plus a small rollup, not to all siblings.

### F9 — The tail of the order is identity, not test value

Within equal `(bin, stab, weight)`, the link key uses recency and
`protocol_id`; the endpoint key uses domain, sub-domain and address. That is a
deterministic total order, but at 100k scale the tail is effectively arbitrary:
the static weight deliberately ignores protocol kind and sub-config facts, and
the tiebreak sorts alphabetically. The "exact place" of a config is real but not
meaningful once its evidence ties.

This is acceptable for display; it is not a scheduler policy. A hardened law
should say which term expresses "test this next" and which term is only a
deterministic tiebreak.

### F10 — Evidence is not tied to the dial target

A measurement's meaning depends on the address and port that were dialed. The
row stores the delay, the error and the exit IP, but not the tested address.
`endpoint_ip` can change or go stale; the OS can resolve a different address on
the next dial. The ordering law remains stable while the evidence's subject
changes.

Consequence: a success can be attributed to a target the endpoint no longer
uses. For grouping this is mostly a correctness caveat; for a listener-first
model it becomes a first-class version.

### F11 — Display representative and active link diverge

The rank/Test/Stab cells use the representative link (`representative_index`),
while connect and manual override use `active_link` (manual override first).
Pinning a sub-row changes what will be dialed, not where the endpoint sits.

This is defensible, but it means "the exact place of this config" has two
answers: its row position (representative) and its activation (override). The
state machine should say the override is a presentation/activation fact, never
an ordering input; today that is only a comment.

## 4. Root principles

**P1 — Three grouping questions, three keys.** Provenance (source), execution
(listener/link), presentation (endpoint/group). No key serves two jobs.

**P2 — The link is the only lifecycle and coverage unit.** Endpoint, listener and
source states are projections. A config is tested or not; a server is a summary.

**P3 — The endpoint is an alias, not a server.** `endpoints.id` remains the
discovery/display identity. A listener/socket key is derived from the dial
target; it must never re-key the world.

**P4 — One state machine; derive bins and bands.** States are explicit,
exclusive and total; `bin`, `band`, `proven`, `alive` and scopes are functions of
the state, not independent encodings. Every transition is table-driven.

**P5 — One total order per projection; no second comparator.** The link key is
the canonical order. The endpoint key is a composition (best link + identity
tail). A run may choose a scope, never a different comparator.

**P6 — Materialize the unit that changes.** Link state is materialized per link;
the endpoint page key is a rollup. A link write refreshes that link and its
rollup, not every sibling.

**P7 — Gate by relation and evidence stage, not by endpoint.** Test gating
follows the pair table: socket, shape and credentials decide what a success or
failure proves, and the failure's stage/cause/verdict decides whether the
sibling test is informative.

**P8 — Evidence carries its target and age.** A measurement records or is
invalidated by the dial target (address/port/L4) it tested; DNS drift must not
silently reuse evidence for a different target.

## 5. Target grouping model

| Layer | Key | Cardinality | Persisted? | Owner |
| --- | --- | --- | --- | --- |
| source | `groups.id` | M:N | yes (`endpoint_groups`) | provenance |
| endpoint alias | `(canonical name, port)` | 1:N links | yes (`endpoints`) | discovery/display |
| socket/listener | `(address set pattern, port, L4, front class)` | N endpoints | derived at plan time | execution |
| shape | `protocols.sig` | 1:N configs | yes | diagnosis |
| credentials | `protocols.id ^ protocols.sig` | 1 config | derived | diagnosis |
| config | `protocols.id` | 1:N links | yes | identity |
| link | `(protocol_id, endpoint_id)` | 1 state | yes (`profile_stats`) | execution/lifecycle |
| display group | endpoint, socket, or source | view | derived | presentation |

Rules:

1. Source membership is provenance. It never changes link identity and never
   implies exclusivity; an endpoint may be in zero, one or many sources.
2. The socket/listener key is derived, not a new identity table. It is computed
   from `endpoint_ip`, the dialed port, the protocol's `ConnectShape` and the
   front/demux class. It exists to gate and to group; it does not replace
   `endpoint_id`.
3. A link belongs to exactly one config and one endpoint. Its dial target is a
   socket selected at plan time; a measurement that does not name that target is
   stale evidence (see F10, phase 3).
4. Shape grouping uses `sig`; credential grouping uses `id ^ sig`. No second
   shape column.
5. The display may group by endpoint (default), socket, or source. The grouping
   is a projection, never a truth.

The existing pair-test table then becomes the relation algebra for the socket
layer: same socket + same shape + different creds (R2), same socket + different
shape (R3/R4), independent sockets (R5–R9), and the X-* demux exceptions.

## 6. Link state machine

### 6.1 States

The state label is semantic. The ordering key's first term is the **evidence
class** (legacy `bin`), which is derived from the same facts but is not the
state. Predicate order, first match wins: `Purged`, `Untestable`, `Unresolved`,
then a success ring splits `Alive`/`Degraded`, then `Failed`, `TransportOnly`,
`Unverified`.

| State | Predicate (from stored facts) | Evidence class (legacy bin) |
| --- | --- | --- |
| `Alive` | not purged/untestable; ring has a success; newest sample is a success; no error | 0–5 |
| `Degraded` | not purged/untestable; ring has a success; newest sample is not a success **or** an error marker is present (Real, Name or Fast) | 0–5, 6–11, 13, or 14 |
| `TransportOnly` | no ring success; fast measurement; no error | 6–11 |
| `Unverified` | no ring success; no measurement; no error; host resolved | 12 |
| `Failed` | no ring success; error marker | 13/14 |
| `Unresolved` | DNS host, no address, no measurement | 15 |
| `Untestable` | capability refusal marker | the legacy bin (usually 13; 15 when DNS-unresolved and unmeasured) |
| `Purged` | `purge_reason` set | 16 |

Notes:

- `Alive` and `Degraded` both use the real evidence bands; delay and stability
  order them, not the state label. A real/name error with a proven ring keeps
  its last-good band; a **fast** error keeps class 14 even with a proven ring,
  because a fast probe never samples the ring and so cannot cancel it.
- `Degraded` is the state for any link with a real success but a current
  failure or error. It includes the fast-error case; it is not "Failed".
- `TransportOnly` is evidence that the transport came up, not that the config
  works. It must not enter `Working`.
- `Untestable` is a local refusal, not a peer verdict; it must never purge and
  must not be counted as a failed server in a coverage report. It outranks a
  fast outcome; only a capability-version change or a real success clears it.
- `Purged` outranks every state for display; a real success clears it.

### 6.2 Events and transitions

The state after an event is always §6.1's predicate over the facts after the
event. The `To` column is the usual result, not an override: a fast success
with a persistent Real/Name error still fails the `Alive` predicate, so the
state stays `Degraded`/`Failed` even though the row's usual fast-only result
would be `TransportOnly`.

| Event | From | To | Effect |
| --- | --- | --- | --- |
| import / upsert | any | unchanged | stamps source `last_seen_at`; never resets evidence |
| fast ok | any non-purged, non-untestable | `Alive` if the newest ring sample is a success, else `Degraded` if the ring has a success, else `TransportOnly` | store fast delay; clear a fast error; no ring sample |
| fast fail (hard) | any non-purged, non-untestable | `Degraded` if the ring has a success, else `Failed` | fast error; may retire real probes **on the same socket** |
| real ok | any non-purged | `Alive` | append success; clear error and purge; stamp seen |
| real fail, confirmed | callers | `Degraded` if ring has a success, else `Failed` | append failure; persist pair; purge only with evidence |
| real fail, unconfirmed | callers | `Degraded` if ring has a success, else `Failed` | persist marker only; no ring sample |
| DNS fails | `Unverified` | `Unresolved` | only links with no measurement |
| DNS resolves | `Unresolved` | `Unverified` or measured state | TTL/attempt stamp |
| purge verdict | tested link | `Purged` | own evidence only |
| real success | `Purged` | `Alive` | clears the verdict |
| error TTL | `Failed` | `Unverified` / `TransportOnly` / `Degraded` | clear marker, keep measurement/ring |
| address change | measured link | unchanged state + `stale` flag | re-test before ranking on the old evidence |
| untestable marker | any non-purged | `Untestable` | no verdict, no ring sample |
| manual override | any | unchanged | presentation/activation only |

### 6.3 Invariants

1. **Totality:** every link has exactly one state.
2. **Purge evidence:** `Purged` only from that link's own real probe; never
   from a fast failure, a pair comparison, or an untestable refusal.
3. **DNS truth:** a measured link is never `Unresolved`.
4. **TTL truth:** the error TTL never changes a purge; a real success is the
   only purge-clearing event.
5. **Scope partition:** `Alive`, `Degraded`, `TransportOnly`, `Unverified`,
   `Failed`, `Unresolved`, `Untestable`, `Purged` partition every link. No gaps
   like bins 6–11.
6. **Projection:** endpoint state is a function of its link states; source state
   is a function of membership and freshness; socket state is a function of the
   links that share it. None is stored as a second truth.
7. **No writer writes a bin.** Writers persist facts (measurement, error,
   ring, verdict); the law derives state and keys.

Endpoint projection (for the page row): `Alive` if any link is Alive, else
`Degraded` if any, else `TransportOnly`, else `Unverified`, else `Failed`, else
`Unresolved`; `Purged` only if every live-capable link is purged; `Untestable`
only if every link is untestable. The representative remains "best link by the
link key", but scope membership is **any link in scope**.

## 7. Ordering law v2

### 7.1 Link key

```
(bin,
 stab_bin,
 u64::MAX - weight,
 -seen,
 protocol_id)
```

- `bin` is the **evidence class** from §6, not the state label. `Alive` and
  `Degraded` share the real delay bands and are ordered by delay and stability;
  a fast error with a proven ring keeps class 14. The state is not an ordering
  term, so the first implementation reproduces the current page order exactly.
- `stab_bin` applies where the ring has samples; neutral otherwise.
- `weight` remains the prior for `Unverified`; it is below stability.
- `-seen` is recency; `protocol_id` is the total tiebreak.

The state machine explains the existing key; it does not reorder it. A future
policy change (for example, preferring every `Alive` link over every `Degraded`
one regardless of delay) would be a deliberate key-input version bump, not a
side effect of adding states.

### 7.2 Composition and exact place

The display order over links is the composition
`(endpoint_key, link_key)`: endpoint-major, link-minor. That preserves the
current index-served page and keeps all configs of one server contiguous.

- `endpoint_key` is the representative link's `(band, bin, stab, !weight)` plus
  the identity tail (domain, sub-domain, address, endpoint id).
- The **exact place of a config** is its endpoint row plus its link row inside
  that endpoint. It is a total order over links once the endpoint key is fixed.
- A global interleaved link order is a separate projection. It is not required
  for coverage and would need a second index and a second comparator; this
  review rejects it for the first hardening pass.

### 7.3 Scopes

Scopes are link predicates. The endpoint page filter is `EXISTS` over links.

| Scope | Link predicate |
| --- | --- |
| `Working` | state in `Alive`, `Degraded` |
| `TransportOnly` | state `TransportOnly` |
| `New` | state `Unverified` |
| `Failed` | state `Failed` |
| `Unresolvable` | state `Unresolved` |
| `Untestable` | state `Untestable` |
| `Purged` | state `Purged` |
| `All` | every link |

`SuccessfulAndNew` is `Working ∪ New`; `Failed` and `Unresolvable` stay
separate so a UI can distinguish "tried and failed" from "never resolved". This
is the partition the current `PlanScope` lacks.

### 7.4 Batch order

- Keep the endpoint-major walk and the frozen endpoint-id snapshot; it is the
  page's index order and it keeps a server's configs together.
- Add a **link scope** to the plan. The walk visits endpoints that have at least
  one link in scope and dispatches only those links.
- A `New` run therefore reaches an untested sibling on an endpoint that is
  already `Successful`; today it cannot.
- Source-scoped runs use `PageRequest.group_id`; the endpoint set is intersected
  with the source membership. No new rank key is needed.
- If a run is stopped and resumed, the frozen endpoint list and the link scope
  are the snapshot. A link that changes state mid-run is still visited once;
  whether it is probed again is the gate's decision, not the walk's.

## 8. Test gating

The gate is a function of `(relation, event)`, where `event` is a real success or
a real failure. The failure input is `error_stage` × `error_cause`, the
`transport_failed` flag and the `credential_rejected` verdict; success and
failure ask different questions.

### 8.1 On first real success

| Relation | Action |
| --- | --- |
| identical config | one link after dedup; no sibling |
| R2: same socket, same shape, different creds | **keep and test** the sibling; both accounts can be alive |
| R3/R4: same socket, different shape (bounded A1) | **drop** the sibling; one socket serves one shape |
| R5–R9: independent listeners | test; the first result says nothing about the second |
| X-l4 / X-mixed / X-front / X-fallback | keep and test; independent |
| X-device | independent; no pair claim |

### 8.2 On first real failure

`Protocol explicit auth` means `error_stage = Protocol` with
`purge_reason = credential_rejected`. `Protocol no verdict` means
`(Protocol, Framing)` or `(Protocol, Config)` without that verdict — a wrong
shape and a credential rejection are indistinguishable there.

| Relation | Dial | Transport | Protocol explicit auth | Protocol no verdict | Target |
| --- | --- | --- | --- | --- | --- |
| identical | n/a | n/a | n/a | n/a | n/a |
| R2 | drop | drop | test | test | test (coverage) |
| R3/R4 | drop | test | drop | test | drop |
| R5–R9 | test | test | test | test | test |
| X-l4 | test | test | test | test | test |
| X-mixed | test | test | test | test | test |
| X-front | test | test | test | test | test |
| X-fallback | test | test | test | test | test |
| X-device | test | test | test | test | test |

Why:

- **Dial** on a shared socket means the socket is dead; no sibling on it can
  pass, whatever its shape or creds.
- **Transport** on R2 shares both the socket and the shape; different creds
  cannot change the transport. On R3/R4 the shape differs, so the other shape
  may be the served one.
- **Protocol explicit auth** proves the first shape is served; A1 excludes a
  shape-differing sibling. For R2 the creds differ, so the sibling is the only
  discriminator.
- **Protocol no verdict**: a wrong shape and an auth rejection look the same.
- **Target**: R2's first config is alive and the second account may be alive too
  (coverage); R3/R4's first shape is served, so A1 excludes the second.

A local config refusal (`config_invalid`) never reaches the peer: R3/R4 test the
sibling (its shape differs), R2 does not (the defect is in the shared shape).

This replaces "endpoint succeeded → drop the whole group". The setting
`real_ping_test_all_protocols` remains the user's override: it disables the
gate entirely. The default gate should preserve R2 because the pair table says
both accounts can be alive; the current default loses the second account while
the first keeps succeeding.

ADR 0015 owns the current barrier and must be amended, not silently changed.
The amendment should say: the barrier is keyed by **socket and relation**, the
failure arm by **stage/cause/verdict**; the R2 arm is a deliberate coverage
change; the X-* arms are independent.

## 9. Alternatives

**A. Patch the endpoint rank only.** Add `link_scope` predicates, fix the
sibling gate, leave the representative. Lowest cost; does not give every config
a place or a lifecycle. Rejected as root hardening; it leaves F2 and F7.

**B. Link state + endpoint rollup (recommended).** Add a link-level state and
scope, keep `endpoint_rank` as the page projection, derive the socket key at
plan time. Moderate schema change; fixes coverage, gating and refresh scope.

**C. Listener-first identity rewrite.** Make the socket the primary key and the
endpoint an alias. Correct long-term, but re-keys every endpoint, rewrites the
page, and requires address-version semantics. No proven feature requires it
now. Deferred; the derived socket key captures the needed grouping.

**D. Global link order with a second rank table.** Interleave all links across
endpoints. Better for a pure scheduler, worse for the page and for dial
locality; adds a second comparator, which the ordering law exists to prevent.
Not recommended for the first pass.

## 10. Migration path

**Phase 0 — law and gate, no schema.**
Add a `link_state` module that derives the state from existing facts and returns
`state`, `scope`, `bin`, `scope predicates`. Replace the bin arithmetic in
`endpoint_rank` with it; keep the numeric output identical. Add the pair-table
gate to `dispatch_page`; keep an e2e that proves R2 and X-l4 survive a winner.
Add the source filter to `ProfilesLoad` (it already has `group_id`).

**Phase 1 — link-level coverage (schema).**
Add `profile_stats.link_state` (small integer) and an index that serves the
scope query (`(link_state, endpoint_id)` or a covering variant). Backfill from
the state module. Change batch scopes to link predicates with an endpoint
`EXISTS`; keep the frozen endpoint snapshot. Bump the state version in
`rank_weight_meta` so an existing DB backfills once. No endpoint re-key, no
wipe: `SCHEMA_VERSION` migration.

**Phase 2 — socket key and source scope.**
Derive the socket key at plan time from `endpoint_ip`, the dialed port, the
protocol's `ConnectShape` and the front/demux class. Use it in the gate. Add
`PlanSource::Group` and a group selector to Profiles. If a persistent socket
view is wanted, materialize a key with an address-set version; do not add L4 to
`endpoints.id`.

**Phase 3 — evidence version.**
Record or fingerprint the dialed address/port/L4 on the measurement; mark a
link stale when the address set changes. This is the only phase that needs a
new fact on `profile_stats`, and it can be deferred until the UI needs it.

## 11. Acceptance

Static and unit:

1. The state predicate is total: every combination of facts maps to exactly one
   state, and every event leaves a state consistent with §6.1's predicate.
2. `Working`, `TransportOnly`, `New`, `Failed`, `Unresolvable`, `Untestable`,
   `Purged` partition every link; no bin gap remains.
3. The endpoint rollup equals the projection of its links for every fixture.
4. The link key is a total order; no two distinct links compare equal.
5. The new state law reproduces the current page order for all legacy fixtures
   (golden parity), then adds the new states only where the old law had no
   representation.

Behavior:

6. R2: two accounts on one socket; first succeeds; second is still tested and
   can succeed.
7. X-l4: VLESS/TCP succeeds; Hysteria2/UDP sibling is still tested.
8. X-mixed: SOCKS succeeds; HTTP sibling is still tested.
9. R3/R4: first shape succeeds; second shape is dropped on the same socket.
10. Dial failure on a shared socket drops siblings; a different socket does not.

The failure arm is tested separately: R2 drops after Dial and Transport, tests
after an explicit credential rejection, an ambiguous Protocol failure, and a
Target failure; R3/R4 drop after Dial, explicit auth and Target, and test after
Transport and an ambiguous Protocol failure. Target releases R2 only; R3/R4
drop it.

11. `New` scope selects an endpoint whose sibling is untested even when another
    link is proven.
12. Source filter/scope returns exactly the membership set; an endpoint in two
    sources appears in both views with one link state.

Performance:

13. The page query remains one covering index scan, no sorter; plan assertion
    as today.
14. A link write refreshes the link and its endpoint rollup, not all siblings;
    measure a 100k-endpoint / 200k-link fixture.
15. The scope query is index-served; no full `profile_stats` scan.

## 12. Open decisions

1. Is `Successful` "any proven link" or "any alive link"? The state machine can
   support either; the UI label must say which.
2. Should the default gate keep R2 siblings, or should that be a setting? This
   review recommends keeping them; `real_ping_test_all_protocols` remains the
   override.
3. Where does `Untestable` rank: after `Unresolved` (no test possible) or before
   `Failed` (not a network verdict)? The state definitions are independent of
   the rank; pick one and freeze it.
4. Link state as a column on `profile_stats` or a separate `link_rank` table?
   The column is smaller; the table isolates write churn and can carry the full
   key. Measure the refresh/write cost before choosing.
5. How deep does address versioning go: a fingerprint on the link, or a
   per-dial target row? Phase 3.
6. Should source groups carry a priority/weight in the endpoint key? The
   provenance layer is currently unordered; a source priority is a product
   decision, not a law.

## 13. Evidence index

- `crates/leas-db/src/endpoint_rank.rs` — `RankLink::key`, `bin`,
  `representative_index`, `compute_rank`, `refresh`, `stab_*`.
- `crates/leas-db/src/profiles_query.rs` — `PlanScope::predicate`,
  `PageRequest.group_id`, `order_terms`.
- `crates/leas/src/ops/ping.rs` — `PlanWalk`, `PlanSource`, `dispatch_page`,
  `run_real_task`, `completed_endpoints`, `plan_row_links`.
- `crates/leas/src/ops/job_scheduler.rs` — one-job queue (the task-level gate,
  not the link gate).
- `crates/leas-db/src/models_toasty.rs` — `Endpoint`, `Protocol`,
  `ProfileStats`, `EndpointRank`.
- `docs/reference/ordering-law.md` — the current law, bins, bands, scopes.
- `docs/reference/database.md` — identity, groups, endpoint_rank, flows.
- `docs/reference/pair-test-expectations.md` — R1–R9 and X-* gating rules.
- ADR 0015 — the current sibling barrier; ADR 0006 — purge evidence.
