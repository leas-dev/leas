# Pair-test expectations

Status: reference (2026-12-04). Core decisions are settled. §6's sibling-gate
tightening is a proposal, not shipped behavior; §7's scenarios are candidates,
not written tests. §8 records the evidence-backed recommendations. This
file owns the decision table for testing an arbitrary pair of server configs.
Owners it must stay consistent with: ADR 0006 (purge evidence), ADR 0015
(merged test pipeline), and [database.md](database.md) (identity and link
state).

## Scope

- Two configs, chosen independently. They may come from different sources and
  do not need to be links in this client.
- One run of the pair, in an order: test the first config; if it fails, decide
  whether the second is informative.
- Outputs: the pair's best possible outcome, the `Test second?` decision, the
  diagnosis of the second result, and a retention decision.
- Non-goals: no new persisted verdict, no cross-link deletion, no claim that a
  local probe can prove DPI, and no sequencing of more than two configs (apply
  the table pairwise).

## 1. Terms and stored keys

| Term | Meaning | Where it lives |
| --- | --- | --- |
| listener | one L4 socket: `host`, `port`, and TCP or UDP | `endpoints.id` plus the L4 family derived from the protocol's connect shape |
| shape | non-credential config identity: protocol kind, transport, security, and every other non-credential identity field | `protocols.sig` |
| creds | credential identity: UUID, password, PSK, … | derived, `protocols.id ^ protocols.sig` |
| config | shape + creds | `protocols.id` = `sig ^ cred_hash` |
| link | config × listener | `profile_stats(protocol_id, endpoint_id)` |

Derivations used by this table:

- `same endpoint` ⇔ equal `endpoint_id`.
- `same socket` ⇔ same endpoint, equal dialed port, and same L4 family.
  `endpoints` does not store L4; derive it from the protocol:
  `ConnectShape::Quic` (Hysteria1/2, TUIC) is QUIC/UDP and
  `TcpStream`/`HandshakeOwn` are TCP (`leas-native/src/shape.rs`).
  `DeviceTunnel` (WireGuard, Tailscale) is an L3 tunnel, not a stream listener;
  keep it out of the pair relation unless both sides are device tunnels.
- `same endpoint` is not `same port set`: `endpoints.ports` is the full port
  spec (`Vec<u16>`, empty when the single `port` is the whole spec). A link can
  carry several candidate ports, so compare the port the probe actually dialed;
  a non-empty `ports` makes the relation `unknown` unless both dials pin the
  same port. The native dial currently pins the base `port`.
- `same shape` ⇔ equal `protocols.sig`.
- `same creds` ⇔ equal `protocols.id ^ protocols.sig`.
- `same config` ⇔ equal `protocols.id`.

`sig` is already a stored column and is part of the Profiles page projection
(`pr.sig`), so pair classification needs no config parse. `cred_hash` is not a
stored column; it is the xor above. Do not add a second shape key: the existing
one is materialized, and the identity writer is the only owner of what it
covers.

Limits, stated because they change what the UI may claim:

- `sig` is a hash. It answers equal / not equal only. It cannot name the field
  that differs. The scalar projection (`proto_kind`, `transport_type`,
  `security_type`, `security_sni`, `security_fp`) is the display source; parsing
  `Protocol.config` is the last resort.
- A `host` is an endpoint name, not a resolved address. Two names can resolve to
  one IP and two IPs can be stale DNS results for one name. When both endpoints
  have `endpoint_ip` rows, the relation is at best `same socket` if the address
  sets intersect; otherwise it is `unknown`. Pin one resolved address for both
  dials when the pair test needs a sound comparison.
- `error_stage` × `error_cause` cannot separate a credential rejection from a
  config defect: both are `(Protocol, Config)`. Read `purge_reason =
  credential_rejected` for the auth fact, and treat an absent verdict as unknown.
- `credential_rejected` exists only where the peer answers authentication
  explicitly (AnyTLS before a session frame; hysteria2's status). A wrong VLESS
  or VMess secret ends the tunnel with `TunnelClosed`, whose evidence is `None`,
  so it persists as `(Protocol, Framing)` — indistinguishable from a framing
  fault. For a same-shape, different-creds pair this means **any** Protocol-stage
  failure must test the second config; the second result is the discriminator,
  not the persisted pair.

## 2. Best possible outcome

`1/1` = one distinct config; only one meaningful test. `2/2` = both can be
alive. `1/2` = at most one can be alive.

| # | Host | Port | Shape | Creds | Best | Why |
| --- | --- | --- | --- | --- | --- | --- |
| R1 | same | same | same | same | 1/1 | identical config; one identity after dedup |
| R2 | same | same | same | diff | 2/2 | one listener, one shape, two accounts |
| R3 | same | same | diff | same | 1/2 | one listener serves one shape (A1) |
| R4 | same | same | diff | diff | 1/2 | same listener; shape is the exclusive dimension |
| R5 | same | diff | same | same | 2/2 | two independent listeners |
| R6 | same | diff | same | diff | 2/2 | two independent listeners |
| R7 | same | diff | diff | same | 2/2 | two independent listeners |
| R8 | same | diff | diff | diff | 2/2 | two independent listeners |
| R9 | diff | same | same | same | 2/2 | two independent servers, unless the resolved address sets intersect and the L4 matches (then use R1–R4) |

**A1 (assumption, bounded).** One L4 socket terminates one proxy shape. Three
documented exceptions, all of which make R3/R4 `2/2`:

1. **Protocol demux.** Xray's `mixed` inbound is a SOCKS server that parses a
   non-SOCKS first byte as HTTP (`thirdparty/Xray-core/proxy/socks/server.go`,
   `infra/conf/xray.go` maps `"mixed"` to it); sing-box's `mixed` inbound is the
   same SOCKS + HTTP combination (`thirdparty/sing-box/docs/configuration/inbound/mixed.md`);
   mihomo has the same local `mixed` listener; and this client's own
   `crates/leas-native/src/inbound/mixed.rs` binds one TCP listener where the
   first byte selects SOCKS5 or HTTP CONNECT. `ProtocolKind::Mixed` exists in
   `leas-proto`. A SOCKS config and an HTTP config on that port can both be
   alive.
2. **L4 split.** One numeric port can carry a TCP service and a QUIC/UDP service
   independently (VLESS/Trojan on TCP, Hysteria2/TUIC on UDP). `endpoints`
   collapses them into one row; the pair relation must not. A `DeviceTunnel`
   (WireGuard/Tailscale) is L3 and out of this comparison.
3. **Front proxy / CDN.** One `host:port` can route by path, SNI or ALPN to
   different backends (for example Cloudflare Origin Rules). Two HTTP-family
   shapes behind such a front can both work.

A fourth, config-dependent case: Xray VLESS/REALITY `fallback`/`dest` forwards
unauthenticated traffic to another local port. That is a web target by default,
but if `dest` runs another proxy inbound, one public port serves two proxy
protocols (`thirdparty/Xray-core/proxy/vless/inbound/inbound.go`).

When no exception applies, R3/R4 are `1/2`; when one applies, they are `2/2`.
Detecting an exception from the client is best-effort: a known CDN host, a
`mixed`/SOCKS+HTTP pair, or a different L4 family is enough to classify it.
When the front or port set is unknown, test the second config rather than
defaulting to the `1/2` skip.

## 3. Test-next law

Test the second config after the first fails **iff the first failure could be
explained by a dimension the pair does not share**, or the first config proved
itself alive and the pair's best outcome allows the second to be alive too. If
every plausible cause of the first failure is shared, the second test cannot
discriminate and is not run. Under bounded A1 (same L4, no demux), an explicit
auth answer proves the first shape is the served one, so a shape-differing
second config cannot succeed even when the credential half differs.

Failure classes below use the persisted pair (`error_stage`, `error_cause`) plus
the verdict (`purge_reason`). "Inference" labels are UI-only; they are never
stored.

| First failure | Persisted shape | Explicable by |
| --- | --- | --- |
| Dial | `Dial` × timeout/refused/no-route/nxdomain/io | listener (host or port) |
| Transport | `Transport` × alert/status/framing/config | shape, or listener |
| Protocol, explicit auth | `Protocol` × config + `purge_reason=credential_rejected` | creds |
| Protocol, no verdict | `Protocol` × framing (a VLESS/VMess wrong secret lands here) | creds, shape, or a genuine framing fault — unresolved |
| Protocol, local config | `Protocol` × config + `purge_reason=config_invalid` | the first shape's local defect |
| Target | `Target` × timeout/status/io | nothing in the pair; the config is alive |

A local refusal (`config_invalid`, capability `[n-a]`) is not a peer failure and
is out of this table's scope.

## 4. Decision table

`KEEP` means both rows stay. The pair comparison never deletes a row and never
sets a verdict on a link; `purge_reason` is still earned only by that link's own
real probe (ADR 0006). "n/a" = the second test is not run.

### 4.1 Same endpoint (R1–R4) and demux exceptions

Rows R3/R4 below are bounded-A1 only: same endpoint, same dialed port, same L4,
known bare origin. The `X-*` rows are the exceptions and are self-contained —
`Best` 2/2, test the second at every stage; §4.2 only supplies the stage
diagnosis wording, not the decision.

| ID | Relation | Best | First failure | Test second? | If second succeeds | If second fails |
| --- | --- | --- | --- | --- | --- | --- |
| R1 | identical | 1/1 | any | no — same identity, nothing to compare | n/a | n/a |
| R2-dial | R2 | 2/2 | Dial | no — same listener | n/a | n/a |
| R2-transport | R2 | 2/2 | Transport | no — same listener and shape | n/a | n/a |
| R2-auth | R2 | 2/2 | Protocol, `credential_rejected` | yes — creds is the differing dimension | second is alive; first's own `credential_rejected` is confirmed; KEEP | both secrets explicitly rejected; no new verdict; KEEP |
| R2-other | R2 | 2/2 | Protocol, no credential verdict (framing, incl. a VLESS/VMess wrong secret) | yes — the pair cannot tell auth from framing, so the second test is the only discriminator | the first failure was a credential rejection the peer did not name; first keeps no `credential_rejected` unless its own evidence earned one; KEEP | both fail against the same shape; no cross verdict; KEEP |
| R2-target | R2 | 2/2 | Target | coverage only — first is alive, second's liveness is unknown | both alive (2/2); KEEP | first alive, second failed on its own evidence; KEEP |
| R3-dial | R3 | 1/2 | Dial | no — same listener | n/a | n/a |
| R3-transport | R3 | 1/2 | Transport | yes — shape is the differing dimension | second's shape is served; first's shape is not served on this listener; no pair-level verdict; KEEP | neither shape is served, or the listener is blocked; KEEP |
| R3-protocol-auth | R3 | 1/2 | Protocol, `credential_rejected` | no — the peer parsed the first shape and rejected the shared creds; A1 excludes the second | n/a | n/a |
| R3-protocol-other | R3 | 1/2 | Protocol, no verdict (framing; wrong shape) | yes — a Protocol-stage failure without an auth answer does not prove the first shape is served | second is the served shape; first's shape is not; KEEP | neither shape reached a working protocol; no cross verdict; KEEP |
| R3-target | R3 | 1/2 | Target | no — first is alive; A1 excludes the second | n/a | n/a |
| R4-dial | R4 | 1/2 | Dial | no — same listener | n/a | n/a |
| R4-transport | R4 | 1/2 | Transport | yes — shape is the differing dimension | second's shape is served; first's shape is not; creds untested; KEEP | neither shape is served; KEEP |
| R4-protocol-auth | R4 | 1/2 | Protocol, `credential_rejected` | no — the first shape is served and its creds were rejected; A1 excludes the second | n/a | n/a |
| R4-protocol-other | R4 | 1/2 | Protocol, no verdict (framing; wrong shape) | yes — ambiguous failure, second shape may be the served one | second is the served shape; first's shape is not; creds untested; KEEP | neither shape reached a working protocol; no cross verdict; KEEP |
| R4-target | R4 | 1/2 | Target | no — first is alive; A1 excludes the second | n/a | n/a |
| X-l4 | R3/R4, same endpoint and numeric port, one side TCP and the other `Quic` | 2/2 | any | yes — separate sockets | second alive; first's failure belongs to its own socket; KEEP | both failed on their own sockets; no cross verdict; KEEP |
| X-mixed | R3/R4, same endpoint/port/L4, pair is SOCKS + HTTP (`mixed`) | 2/2 | any | yes — separate protocol faces | second alive; first's failure stays its own; KEEP | both failed; no cross verdict; KEEP |
| X-front | R3/R4, host marked CDN/fronted | 2/2 | any | yes — shapes may reach different backends | second alive; first's failure is backend/path-specific; KEEP | both failed independently; KEEP |
| X-fallback | R3/R4, fallback chain to another proxy inbound | 2/2 | any | yes | second alive via the fallback target; KEEP | both failed; no cross verdict; KEEP |
| X-unknown | R3/R4, front or port set unknown | 2/2 | any | yes — do not skip | second alive; this run's relation is independent; KEEP | no conclusion; KEEP |
| X-device | either side is a `DeviceTunnel` | n/a | any | yes — independent whole chain | no pair verdict; KEEP | no pair verdict; KEEP |

A local refusal (`config_invalid`, capability `[n-a]`) never reaches the peer:
for R3/R4 test the second config, because its shape differs; for R2 do not,
because the shape — and so the defect — is shared.

### 4.2 Independent listeners (R5–R9)

The second test is always informative here: the listeners are independent, so
the first failure says nothing about the second. `Test second?` is `yes` at
every stage. The `X-*` rows in §4.1 use this same stage diagnosis.

| First failure | Test second? | If second succeeds | If second fails |
| --- | --- | --- | --- |
| Dial | yes | first listener is dead or blocked, second is alive. Same host, different port → port-level block (inference). Different host → endpoint-level failure. KEEP | both unreachable. Same host → host/IP-level block or host down (inference, possibly DPI/TSPU); different host → independent failures. KEEP |
| Transport | yes | second serves its shape; first's transport/security is wrong for its listener, or that listener is blocked. KEEP | both fail independently; each keeps its own evidence. KEEP |
| Protocol | yes | both configs are alive and authenticated (2/2). KEEP | each link keeps its own verdict; no cross-link conclusion. KEEP |
| Target | yes (coverage) | both tunnels are alive (2/2). KEEP | first is alive; second failed beyond its own tunnel. KEEP |

**R9.** Different host, same port/shape/creds: `Best` 2/2. The first failure is
a stale DNS result or an address-level failure (inference). Test the second
`[x]`; if it succeeds, the first endpoint failed at its address and the second
is alive; KEEP both. If the resolved address sets intersect and the L4 matches,
it is not R9 — use the R2/R3/R4 rows.

Diagnosis labels such as "port blocked", "IP blocked" and "DPI/TSPU" are
inferences from the pair result. They are shown in the UI at most; they are
never written to `purge_reason` or the failure pair.

## 5. Retention

1. KEEP is the default for every row. A pair test is evidence about a
   *combination*; it is not the per-link evidence ADR 0006 requires for a purge.
2. A purge is still per link, from that link's own real probe. The pair can
   confirm a verdict already earned (R2-auth) but cannot create one.
3. A purged row stays in Purgatory. "Keep both" includes a purged row.
4. A second success proves the second link alive and may explain the first
   failure. It does not prove the first config dead; the first link's own
   evidence decides that.
5. Two names that resolve to the same address are one candidate socket for
   this table only when they also share the L4 family; they remain two
   `endpoints` rows. A shared address and L4 still do not prove a shared shape
   (front proxy, `mixed`). Do not purge either on the strength of the other.

## 6. Architecture consequences

- **No pair table.** The relation is computed from `endpoint_id`, `protocols.sig`
  and `protocols.id`; all are stored or derivable. A durable pair fact is not
  required by this table. If one is ever added, it needs its own owner,
  migration and retirement plan.
- **Shape equality is cheap; shape detail is not.** `sig` is already projected,
  so a UI can decide "same shape" without reading `Protocol.config`. Only a
  field-level explanation of a shape difference needs the scalar projection or a
  config parse. Do not materialize a second key for equality.
- **The sibling gate can be tightened.** ADR 0015 releases an endpoint's
  siblings after the first protocol fails. Under this table, for siblings that
  share the socket (endpoint + dialed port + L4): a Dial failure drops them; a
  Transport failure releases them only when `sig` differs; a Protocol failure
  without a `credential_rejected` verdict releases any non-identical sibling (a
  wrong shape is indistinguishable from an auth or framing failure), while an
  explicit credential rejection releases only a same-shape sibling whose
  credential half differs; a Target failure releases them only for coverage when
  `sig` is equal (different accounts can both be alive), never a shape-differing
  sibling under bounded A1. A sibling on a different L4, a different dialed
  port, a `mixed`/front port, or a device tunnel is independent: release it and
  test it. This is a proposed change to the merged pipeline, not current
  behavior.
- **UI.** Show `Test second?` only when the law in §3 says yes; label the
  diagnosis with the persisted stage/cause/verdict and mark inference labels as
  such. Never derive "expired creds" from `(Protocol, Config)` alone, and never
  from `(Protocol, Framing)` either: that is where a VLESS/VMess wrong secret
  lands. Only `purge_reason=credential_rejected`, or a successful second config
  where the first failed at Protocol on the same shape, supports the conclusion
  — and the latter is a pair inference, not a stored verdict.
- **Fast probe.** The fast level already dedups one TCP probe per
  `(address, port)`, which matches the shared-listener rows; the real level is
  where the stage-conditioned sibling gate belongs.

## 7. Falsification (candidate tests)

Each row id is meant to become an oracle or hermetic test. Candidate scenarios:

| ID | Candidate test |
| --- | --- |
| R1 | two identical share links → one protocol row, one link after dedup |
| R2-auth | AnyTLS or hysteria2 inbound with two accounts; first uses a revoked secret → first `credential_rejected`, second succeeds |
| R2-vless | VLESS inbound; first uses a wrong UUID → `(Protocol, Framing)` with no evidence; a valid second config on the same shape succeeds; the first earns no `credential_rejected` |
| R2-dial / R3-dial | one endpoint, port closed → the new gate does not probe the sibling |
| R3-transport | one listener serving XHTTP only; configs WS and XHTTP on the same `host:port` → first Transport failure, second succeeds |
| R3-protocol | wrong-shape config against the same `host:port` (e.g. Trojan bytes to a VLESS listener) → `(Protocol, Framing)`; the served-shape config must still be probed and succeeds |
| R3-protocol-auth | listener serves shape A; config A with a revoked secret → `credential_rejected`; the shape-B sibling must not be probed |
| A1-mixed | one Xray/sing-box `mixed` inbound on a TCP port; SOCKS and HTTP configs → both alive (`2/2`) |
| A1-l4 | VLESS on TCP and Hysteria2 on UDP, same numeric port → both alive (`2/2`) |
| A1-front | two HTTP-family shapes behind a path-routing front on one `host:port` → both alive (`2/2`) |
| R5–R9 | two listeners, one blocked by the harness → second succeeds; the diagnosis stays inference-only |

## 8. Findings and recommendations

### 8.1 Listener demux (was A1) — finding

A single L4 socket does not always mean a single proxy shape. Three documented
exceptions exist: Xray/sing-box/mihomo `mixed` (SOCKS + HTTP on one TCP port,
also implemented by `crates/leas-native/src/inbound/mixed.rs`), a TCP and a
QUIC/UDP service sharing one numeric port (VLESS vs Hysteria2/TUIC), and a front
proxy/CDN routing by path, SNI or ALPN to different backends. A fourth is
config-dependent: an Xray VLESS/REALITY fallback whose `dest` is another proxy
inbound.

**Recommendation.** Classify the pair in this order, and stop at the first hit:

1. One side is TCP and the other is `ConnectShape::Quic` → `2/2`. A
   `DeviceTunnel` link is excluded from the pair relation (L3, whole chain).
2. Either shape is `mixed`, or the pair is SOCKS + HTTP → `2/2`.
3. The operator marks the host as CDN/fronted → `2/2`; test the second.
4. A fallback chain to another proxy inbound is known → `2/2`; test the second.
5. Known bare origin, same socket, no demux → `1/2` (bounded A1).
6. Anything unknown — front status, port set, or resolution → test the second;
   do not default to the `1/2` skip.

A non-empty `endpoints.ports` makes "same socket" unknown unless both dials pin
the same port, so it falls to step 6. Do not add L4 to `endpoints.id`: that
re-keys every endpoint. Derive it from `ConnectShape` and keep it in the pair
relation only.

### 8.2 Host identity — recommendation

Use a three-state relation, not a boolean:

- `same endpoint`: equal `endpoint_id` (name + port). Storage and retention.
- `same socket`: same endpoint, equal dialed port, same L4, and the
  `endpoint_ip` sets intersect.
- `unknown`: no resolved set, no intersection, or a non-empty `endpoints.ports`
  that prevents pinning one port.

A name is not a server: round-robin and CDN edges can put two dials on different
addresses. For a sound pair test, resolve both endpoints, pin one address per
side, and dial both configs against the pinned addresses; refresh when
`resolved_at` is older than the resolution TTL. If resolution fails, treat the
relation as `unknown` and test the second config (the safe default).

R9: disjoint address sets → `2/2`; intersecting sets → use the shared-socket rows
(R1–R4); unknown → test the second.

### 8.3 Target-stage coverage — recommendation

Optional, never automatic. A Target-stage first result already proves the first
config alive; the second config is an independent liveness question that the
normal batch plan answers on its own. Do not add a pair-specific probe. In a
pair UI, expose it only when the pair is `2/2`, and label it "test second
(optional)". Retention stays `KEEP` either way.

### 8.4 Inference labels — recommendation

Two tiers, so the UI never states an inference as a measurement:

- **Profiles cell:** measured facts only. Reuse the existing purge labels
  (`mitm`, `cert`, `expired`, `notls`, `cfg`, `http`, `origin`, `cred`) and the
  stage/cause words (`dial`, `transport`, `protocol`, `target`; `timeout`,
  `refused`, `no-route`, `nxdomain`, `alert`, `status`, `framing`, `config`,
  `io`).
- **Details pane:** pair inference, marked with `?` — `port?`, `host?`,
  `shape?`, `same-listener?`. Wording: "port-level failure (inferred)",
  "host-level failure (inferred)", "other shape served". Never `dpi`, `tspu` or
  `blocked` as a fact; at most "possible network blocking (inferred)" with the
  pair evidence that produced it.

Never say "expired shape"; say "shape not served on this listener". `?` is the
only marker needed to separate inference from the persisted verdicts.

### 8.5 R9 — settled

The R9 decision lives in §4.2 (different host, same port/shape/creds). It is
recorded there and not duplicated here.

## Sources

- sing-box `mixed` inbound: <https://sing-box.sagernet.org/configuration/inbound/mixed/>
  and `thirdparty/sing-box/docs/configuration/inbound/mixed.md`.
- Xray `mixed` → SOCKS server with HTTP fallback:
  `thirdparty/Xray-core/infra/conf/xray.go` and
  `thirdparty/Xray-core/proxy/socks/server.go`.
- mihomo mixed listener: `thirdparty/mihomo/listener/listener.go`.
- Xray VLESS/REALITY fallback: `thirdparty/Xray-core/proxy/vless/inbound/inbound.go`.
- QUIC over UDP: <https://v2.hysteria.network/docs/developers/Protocol/>.
- Path/SNI origin routing: <https://developers.cloudflare.com/rules/origin-rules/>.
