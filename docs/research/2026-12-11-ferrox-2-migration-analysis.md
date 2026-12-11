# ferrox-2: what the repo contains, and what leas can learn or borrow

Full read of [`thirdparty/ferrox-2`](../../thirdparty/ferrox-2) (shallow clone,
`github.com/ferroxdev/ferrox-2`, `main@3133ebb`, 2026-12-10) against the previous
pin [`thirdparty/ferrox`](../../thirdparty/ferrox) (`main@0ec73b1`, 2026-11-23)
and against current leas code. Supersedes the migration-only draft of this file;
the earlier [`2026-11-23-ferrox-comparison.md`](2026-11-23-ferrox-comparison.md)
still holds for the pre-migration tree.

Not authoritative. Every claim names the file it was read from. Nothing was
built, benchmarked, or run against a live server here.

## TL;DR verdict

| Question | Answer |
|---|---|
| What is ferrox-2 now? | The same from-scratch Rust proxy core as ferrox, **plus** an Android spawn crate and a separate desktop/Android VPN-client workspace. 628 k lines of Rust in `crates/`, ~36 k more in `vpn-client/`, 66 method pages, 29 CI workflows |
| Is it the live upstream? | Yes. Old `ferroxdev/ferrox` was disabled by GitHub Staff for a ToS violation; `ferrox-2` was recreated 2026-11-25 with history imported (+352 commits over the old pin, merge-base = old pin) |
| What is new since the old pin? | ShadowTLS, Snell, NaiveProxy (dispatched), redirect/tproxy inbounds, finalmask noise/xicmp/udphop/realm, commander API + stats + policy, TUN MTU/keepalive, Foxy relay, xray scenario gate completed to 74/74, `vpn-client/` product |
| Best borrow for leas? | (1) ShadowTLS client lane — leas module is a 3-line placeholder, ferrox-2 is complete and gated; (2) their verification discipline (method-page counts gate, scenario-gate completeness) applied to leas-oracles/hotpath; (3) Naive client lane, after resolving their ledger contradiction |
| Do not borrow | Hand-written ciphers/SIMD (`unsafe` ×1 042), the 102 k-line `proxy.rs` monolith, server roles, Psiphon/Foxy/ZeroTrust niches, GPL reading material |

## 1. Provenance and pin status

| Fact | Evidence |
|---|---|
| Old remote dead | `git ls-remote https://github.com/ferroxdev/ferrox.git` → "Access to this repository has been disabled by GitHub staff" (403); live page says disabled due to a terms-of-service violation |
| New repo | GitHub API: `ferroxdev/ferrox-2`, "Ferrox (migrated from ferroxdev/ferrox)", created 2026-11-25, `main`, 55 open issues |
| HEAD | `3133ebb` — `perf(shadowtls): extract the record framer so the lane codec can share it (#405)`, 2026-12-10 |
| Lineage | GitHub compare `0ec73b1...3133ebb`: `ahead`, merge-base = old pin, +352 commits, behind 0. Preserved-history continuation, not a rewrite |
| leas pinning | `thirdparty.toml`: `ferrox` = `gone`/`frozen` (only checked-out copy of `0ec73b1`; object survives in ferrox-2 history), `ferrox-2` = `reference` @3133ebb. `refresh.py` GONE + SUPERSEDED record this |

## 2. What the repo contains

### 2.1 Workspace layout

| Crate | Rust LOC | Role (from its `Cargo.toml`/modules) |
|---|---|---|
| `ferrox-core` | 107 468 | Wire/crypto core: record layer, TLS backends (rustls + shaped + REALITY + kTLS), hand-written ChaCha20/Poly1305/AES-GCM, finalmask, KCP, mKCP masks, Hysteria, WireGuard device, DNS, Foxy/MASQUE primitives, hex/b64 tables |
| `ferrox-app` | 453 331 | The engine binary (`ferrox-app`): config (xray JSON + protobuf `xray_pb.rs` 13 k), dispatch (`proxy.rs` **102 043 lines**), every protocol/carrier/inbound/outbound, router, DNS app, TUN, commander API, observatory, geodata |
| `ferrox-cli` | 10 794 | CLI front (`run -c`, `check`, share-link tooling; new `links.rs` + tests) |
| `ferrox-bench` | 18 765 | Counting-allocator benchmark binary feeding the matrix |
| `ferrox-prompt` | 14 121 | Roadmap-coherence checker (`ferrox-prompt check`: no dup ids, no gate-less slices, no cycles) |
| `ferrox-spawn` | 792 | **New.** Android `cdylib`: vfork+execve shim launching the engine with its TUN fd CLOEXEC-cleared, `jni`+`libc` Android-only |

Workspace package: edition **2024**, `rust-version = "1.100"` (old: 2021/1.95),
license `MIT OR Apache-2.0`, `Cargo.lock` 341 → 350 packages. Workspace deps
essentially unchanged — growth is code, not new dependencies.

Largest `ferrox-app` modules after `proxy.rs`: `psiphon.rs` 20 352 (+SSH 9 447,
QUIC 4 561, meek 3 523, DNS 3 240, WebRTC 2 873, light/broker — a whole Psiphon
client), `xray_pb.rs` 13 118, `foxy.rs` 12 981 + `foxy_account.rs` 5 681,
`router.rs` 11 353, `quic.rs` 10 796, `xhttp_h2.rs` 10 147, `xdrive.rs` 10 014,
`warp.rs` 8 534, `masque.rs` 8 495 + `masque_h2.rs` 4 325, `tun.rs` 8 377,
`config.rs` 7 850, `wg_stack.rs` 7 416 + `wg.rs` 4 994, `grpc.rs` 7 161,
`hysteria.rs` 6 775 + `hysteria_v1.rs` 3 330 + `hysteria_realm.rs` 3 119,
`snell.rs` 6 534, `vmess.rs` 6 514, `shadowsocks.rs` 5 007, `naive.rs` 4 943,
`shadowsocks2022.rs` 4 894, `commander.rs` 4 522, `dnsapp.rs` 4 380, `tuic.rs` 4 110,
`anytls.rs` 3 853, `shadowtls.rs` 3 329, `zerotrust.rs` 3 038.

### 2.2 The client product: `vpn-client/`

A **second workspace** (own `Cargo.toml`/`Cargo.lock`, edition 2024, MSRV 1.100)
that the old tree did not have at all:

| Part | Contents |
|---|---|
| `crates/ferrox-client` (~part of 21 556 Rust lines) | Shared client logic: `model`, `config`, `engine`, `service`, `import`, `share`, `qr`, `latency`, `storage`, `front`, `bus`, `i18n`, `system` |
| `crates/ferrox-gui-slint` | Desktop GUI (Slint; `ui/app.slint` + main) |
| `crates/ferrox-gui-native` | Native desktop GUI (`linux_gtk.rs`, `macos.rs` ~5 k) |
| `android/` (41 Kotlin files, ~14 626 lines) | Full Android app: `FerroxVpnService`, boot receiver, QS tile, widget; screens `Home/Profiles/Subscriptions/Lanes/Routing/Dns/Traffic/Logs/Settings`; gradle + proguard |
| CI | New `client.yml` + `mobile.yml` workflows (only new workflows) |

So ferrox-2 is now a **product competitor** to leas on desktop+Android, not only
an engine reference: profile store, subscription worker, share-link/QR import,
latency probing, traffic/log screens all exist in `ferrox-client` + Kotlin UI.

### 2.3 Docs, gates, CI

- `docs/function/` — **66 method pages**, each with gated count tables
  (ops/syscalls/copies/time), a `graph TD` data path, and a "what was removed"
  section. `scripts/method-counts.txt` (1 465 rows) + `check-method-docs.sh`
  fail if page and manifest disagree in either direction.
- `docs/method-superset.md` — 134-row ledger (implemented/planned/partial/
  refused/not-scheduled), gated by `check-method-superset.sh` against both the
  code's `Support::Implemented` strings and every catalogued upstream tree.
- `docs/xray-drop-in-gaps.md` (new) — honest-gap page: scenario gate now names
  all **74** pinned xray-core scenario tests; remaining named gap is the
  protobuf bridge being narrower than JSON.
- `docs/benchmarks/` — matrix + `zeronet-losses.md` (see §6).
- `scripts/check.sh` — dozens of gates (method docs/superset, CLI args/lane,
  comparator rows, matrix legs, fixture safety, psiphon parity, dependency
  policy, ops counts vs `expected-ops.txt`, workflow pins, merge markers…),
  most with `--selftest`.
- `.github/workflows/` — **29 workflows**: `ci`, `conformance`, `parity`,
  `benchmark-matrix` (+OS variant), `bench`, `compare`, `interop-baseline`,
  `xray-baseline`, `pins`, `deps`, `safety`, `ops`, `tools`, `profile`,
  `tun-bench`, `quic-probe`, `speedtest`, `release`, `client`, `mobile`,
  `foxy-live`, `foxy-relay`, `psiphon-live`, `psiphon-windows`, `veepn-relay`,
  `warp-parity`, `warp-probe`, `update-firefox-version`.
- `upstream/pins.toml` — 20 reading sources (see §7).

## 3. Protocol and transport coverage

Ledger (`docs/method-superset.md`): **76 implemented / 31 planned / 7 partial /
5 not-scheduled** (old pin: 63/41/7/5). Flips planned → implemented this cycle:

| Row | What landed | Client-relevant? |
|---|---|---|
| `shadowtls` | v1–v3 both roles, `wildcard_sni`, `strict_mode`, handshake + listener detour. Outbound is a **transport hop** (ignores destination, TCP only, no UDP) — `docs/function/shadowtls.md`, `shadowtls.rs` 3 329 lines | **Yes — top borrow candidate** (§9.1) |
| `snell` | v4–v6, `obfs_mode`, userkey, UDP-over-TCP, session reuse (`snell.rs` 6 534; module doc: inbound v5/v6, outbound v4/v6 + ecosystem collapse spellings) | Yes, if feeds carry Snell (§9.1) |
| `front-redirect` | `redirect` + `tproxy` (Linux TCP+UDP transparent) inbounds | No (leas has no transparent-inbound product) |
| `obfs-finalmask` | Was planned. Now across the family: `noise` (KCP+MASQUE, Lua item lists), `xicmp` both roles on KCP, `udphop` client-only on KCP/MASQUE, `realm` on Hysteria, `filter` mask, `xdns` rides KCP (`finalmask.rs` 3 802 + `kcp/{hop,icmp,noise,xdns}`) | Partly: `udphop` port-hop-shaped rows are the feed-visible shape |
| `engine-api` | Every commander service incl. live `AddRule`/`RemoveRule`, gRPC + HTTP mgmt (`commander.rs` 4 522, `docs/function/engine-api.md`) | Shape only (§9.4) |
| `engine-stats` | Counters, online map (source IPs, last-seen), per-user/per-inbound byte meters | Shape only |
| `engine-policy` | Per-level timeouts/buffers + stats gates | No (in-process core) |
| `obfs-fragment-tlssni` | Foxy lane arms first-byte + SNI-aware cuts, `record`/`packet`/`combined` | Marginal (TLS-fragment family) |
| `engine-mtu` | TUN MTU clamp 576..=9000, automatic 1500 (`tun_spec`) | No (no TUN product in leas) |
| `engine-keepalive` | Foxy h2 PING 15 s / retire 25 s; Android network-change handling | Marginal (lane-retire pattern) |

New rows born implemented: `tls-tool` (`tls cert/hash/ping/ech`, `tls_tool.rs`
1 879), `foxy-relay` (account-plane relayer failover on 406/4xx),
`hex` (`ferrox-core/src/hex.rs`: one pair+value table for every hex reader,
gated by exhaustive octet/pair test).

**Unresolved contradiction:** `naive` is still `planned` in the ledger, yet
`naive.rs` (4 943 lines) is fully dispatched in `proxy.rs` (inbound
`serve_inbound`, outbound `Outbound::Naive`, UoT lane) with a method page whose
UoT frames gate at **0 allocations** (`docs/function/naive.md`). Page+dispatch
agree; ledger lags. Treat Naive as "implemented, ledger-stale" until an oracle
row proves/disproves it — do not cite the ledger row first.

Still planned with no/little code: SSH outbound (Psiphon-carried SSH wire
exists), simple-obfs, SIP003 plugin harness, `engine-dialer` racing, QUIC
congestion knob, per-app split-tunnel, surface-ffi/fuzz. `front-tun-smoltcp`
stays `partial` (userspace ratios < 0.90).

Everything already implemented at the old pin (VLESS/Vision/ML-KEM, VMess,
Trojan, SS/SS2022, AnyTLS, TUIC v5, Hysteria 1+2, WireGuard/WARP, MASQUE,
xhttp, mux family, REALITY, ECH, kTLS…) remains implemented; see the
2026-11-23 comparison for the full both-directions table.

## 4. Engine and server surface (what leas does not need, mostly)

This is a **core + server**, and most of its surface is out of leas scope:
both-role protocols, inbounds (SOCKS/HTTP/mixed/dokodemo/TUN/redirect/tproxy/
healthcheck), loopback re-injection, reverse (bridge/portal), selector/urltest
groups, observatory probes, balancer strategies, Lua router scripts
(`router_script/lua.rs`), geodata cron reload, FakeDNS, sniffing
(HTTP/TLS/QUIC/FakeDNS/Bittorrent), `dialerProxy` chaining with cycle checks,
protobuf config bridge (`xray_pb.rs`), budgets object (11 named wait bounds,
refused when unit-less/zero). Worth noting only as reference shapes:

- **Commander API + stats** (`engine-api.md`): per-inbound/per-user byte meters
  an API can read/reset, online map. leas's statistics/sniffer panes could
  mirror the *shape* (counters keyed by inbound/user) if ever exposed.
- **Budgets**: every wait bound is a named, unit-checked config key armed
  before first inbound; unknown names refused. leas hardcodes its constants
  (deliberate); the census/`watch-test` dump shape is the transferable bit.
- **Xray drop-in completeness drive**: gate names all 74 scenario tests, gap
  page names what remains (protobuf bridge). Method, not code — see §9.2.

## 5. TLS and crypto posture

Unchanged in kind from the old pin, grown in degree:

- Own record layer + hand-written ChaCha20/Poly1305/AES-GCM with
  portable/SSE2/NEON/AVX2/AVX512 backends (unsafe SIMD, differential-tested).
  `unsafe ` occurrences in `crates/`: 832 → **1 042**.
- Two TLS lanes (stock rustls `tls/rustls_backend.rs` 6 965 + shaped hello),
  REALITY server+client (`tls/reality.rs` 4 350), ECH both roles, kTLS
  (`tls/ktls.rs` 1 000), OCSP stapling, uTLS 50 names → 31 presets replayed by
  oracle script, TLS 1.2 via BoringSSL lane.
- New-ish: VLESS encryption (`vless_encryption.rs` 3 289, ML-KEM-768 +
  ML-DSA-65 oracle scripts `scripts/mldsa65-oracle*`, `pq_keys.rs`),
  `vlessenc.rs` app module, `warp_tls.rs`, PSK-derived Snell v6 profile.
- HEAD commit itself is a ShadowTLS perf refactor (record framer extracted so
  the lane codec shares it) — last-200 subjects: 83 fix / 48 perf / 25 feat /
  13 security / 11 audit. This window is hardening, not feature racing.

leas position is the opposite trade by design: ring/RustCrypto,
`#![forbid(unsafe_code)]` in tls/native/oracles crates, zeroize contracts.
Ferrox-2 gives no reason to revisit that (§9.5).

## 6. Verification and performance discipline

The strongest transferable asset is not code, it is the **evidence machinery**:

| Mechanism | Ferrox-2 form | leas today |
|---|---|---|
| Per-method count pages | 66 pages; ops/syscalls/copies/time each naming its checker; `method-counts.txt` 1 465 rows, `UNBLESSED` 189 (new surfaces start unblessed) | `docs/reference/protocols.md` prose tables (drift-prone; Nov audit flagged stale capability docs) |
| Superset ledger gate | Every implemented string + every upstream dir must have a row (`check-method-superset.sh`) | `capability.rs` roster is code-side only; docs can drift from it silently |
| Scenario completeness | Gate enumerates all 74 pinned xray scenario tests; gaps page names the rest (protobuf bridge) | `leas-oracles` rows are per-protocol handpicked; no "roster vs upstream roster" completeness check |
| Op counting | `count-ops.sh` vs `expected-ops.txt` (instruction counts per method) | `leas-hotpath`: 5 exact allocation rows only; no syscall/instruction counts |
| Benchmark matrix | 249-configuration matrix (239 at old pin; Snell/AnyTLS/TUIC/QUIC rows added) vs xray/sing-box/mihomo/aether, CI artifacts; `zeronet-losses.md` preserves 12 losing cells (TUIC raw 1.27–1.53×, VLESS Mux.Cool 1.10–1.45×) after zeronet pin vanished | `just bench` micro only; memtrace for app allocations; no cross-engine per-protocol table |
| Selftesting gates | Most `check-*.py/sh` carry `--selftest`; `watch-test.sh` names stalled tests | nextest + quality-gate; no gate-selftest convention |

Honest caveat from their own tree: counts grew `UNBLESSED` 142 → 189 and the
naive ledger row contradicts dispatch — the machinery is strong but not
self-consistent everywhere.

## 7. Upstream reading pins (`upstream/pins.toml`)

20 sources now: xray-core, sing-box, amneziawg-go/-client, xray-rust,
xray-rust-hysteria, xray-core-rust, pattng, mqvpn, aether, psiphon-tunnel-core,
psiphon-windows, slipstream, quiche, clash-rs, **corduit** (new — also a leas
thirdparty reference), lxbox, arman-vpn-client, foxyvpn, bpb-vpn (GPLv3,
explicitly read-only, never copied). Dropped since old pin: `zeronet` (rev
force-pushed away upstream) and `leaf` (replaced by clash-rs/corduit as routing
references). Note the overlap with leas's own `thirdparty/` (sing-box, xray,
quiche, corduit, mihomo-lineage) — pin-reading material, not code sources.

## 8. Head-to-head vs current leas

Updated since the 2026-11-23 comparison (leas moved too):

| Area | leas now | ferrox-2 |
|---|---|---|
| TUIC v5 | **Implemented** (`protocol/tuic/` 2 384 lines; capability refuses bad uuid/no-TLS/congestion names) | Implemented both roles |
| WireGuard | **Implemented** (L3 device tunnel, smoltcp, ADR 0019) | Implemented both roles + WARP nesting |
| ShadowTLS | Placeholder: `protocol/shadowtls/mod.rs` is 3 lines (`ProtocolKind::ShadowTls` exists, dial refuses) | Implemented v1–v3, TCP hop |
| Naive | Placeholder: `protocol/naive/mod.rs` 3 lines | Dispatched both roles + UoT (ledger says planned — §3) |
| Snell | No `ProtocolKind::Snell`; only `ClashSnell` parse in `leas-proto/src/clash` | Implemented v4–v6 |
| Hysteria v1 | Placeholder module (3 lines); `ProtocolKind::Hysteria` exists | Implemented standalone + as carrier |
| SSH/Tor/Tailscale/SSR/simple-obfs/SIP003-outbound | Placeholder modules (2–3 lines each) | SSH planned (Psiphon wire only), simple-obfs/SIP003 planned — **both empty** |
| HTTP proxy upstream | Placeholder (`protocol/http/` 2 lines), inbound only | Implemented both roles |
| QUIC transport (`vless-quic`…) | Parsed, refused at dial (`TransportConfig::Quic` no arm) | Implemented, 0-RTT, migration |
| Finalmask | No finalmask family (gecko/salamander only) | Implemented incl. noise/xicmp/udphop/realm |
| Transparent inbound | None (SOCKS/HTTP/mixed only) | redirect/tproxy/TUN/dokodemo |
| Product | TUI client, turso DB, subscriptions, Telegram import, per-link probe/purge, routing defaults, DNSCrypt pool | Core+server, plus new `vpn-client` GUI/Android (no DB/subscription engine of leas depth) |
| Verification | Hermetic tests + real-core oracles; 5 hotpath allocation gates; memtrace | 66 method pages, 1 465 count rows, 74/74 scenario gate, 249-configuration matrix (CI) |

## 9. What to learn and borrow, ranked

Licence note: ferrox-2 is `MIT OR Apache-2.0`, same as leas — borrowing code is
legally clean. Architecturally, though, leas and ferrox-app are opposite shapes
(async in-process client vs sync/threaded engine with a 102 k-line `proxy.rs`);
almost everything borrowable is **protocol wire logic, evidence machinery, or
product shapes**, not modules.

### 9.1 Protocol client lanes (highest value, in order)

1. **ShadowTLS client (v1–v3, TCP only).** leas has the kind + a 3-line stub.
   Ferrox-2's page is a complete spec: v2 HMAC-SHA1(password) snapshot with
   previous-snapshot acceptance, v3 session-ID encoding (28 random + 4-byte
   HMAC, last 4 session-ID bytes zeroed), `HMAC||XOR` records seeded by
   `password||serverRandom`, strict-mode TLS 1.3 refusal, wildcard-SNI modes.
   Wire it in leas as a **transport hop** (like theirs: ignores destination,
   TCP only, `udp_lane_supported=false`), not a target connector — that shape
   decision is the main thing to copy. Gate with a sing-box oracle row in
   leas-oracles before shipping. Effort: medium; crypto is HMAC-SHA1/XOR over
   existing ring primitives, no new deps.
2. **NaiveProxy client (h2 first, h3 second).** Same stub situation. Their
   design reuses one `NaiveStream` for both roles/transports on top of existing
   H2/H3 framing, pools up to `insecure_concurrency` connections, UoT frames
   gated at 0 allocs. First resolve their ledger-vs-dispatch contradiction with
   a sing-box oracle probe (does the outbound actually CONNECT?), then mirror
   the client side only. Effort: medium-high (padding headers, UoT).
3. **Snell client (v4/v6 outbound).** Needs a new `ProtocolKind::Snell` in
   leas-proto first (today only `ClashSnell` parsing exists). Wire is
   Argon2id-salted AES-128-GCM records (v4/v5) / PSK-shaped v6 — leas has no
   Argon2id today, that is the real cost. **Gate on feed evidence**: count Snell
   share-links in a real sample before building a 6.5 k-line reference port.
   Their module doc's version-collapse table (sing-box vs mihomo spellings) is
   the spec to implement against, whichever version is chosen.
4. **Finalmask `udphop` (client-only port-hop on KCP/MASQUE).** Only
   feed-plausible member of the family; `noise`/`xicmp`/`realm` are
   server/obfs exotics. Cheap to add if a sampled row appears; skip otherwise.
5. **Hysteria v1 client.** Both sides empty-ish (ferrox has it, leas stub).
   Low feed prevalence expected; revisit only with sample evidence. QUIC
   transport (`vless-quic`) similarly reference-only until sampled.

### 9.2 Verification machinery (best long-term borrow)

1. **Completeness-gate pattern for leas-oracles.** Ferrox-2's scenario gate
   enumerates the upstream test roster and fails on unnamed tests; gaps get a
   named page. Apply the same to leas-oracles: enumerate pinned xray/sing-box
   scenario/protocol rosters, list covered vs deliberately-skipped with
   reasons. This directly attacks the known weakness (handpicked oracle rows).
2. **Superset ledger for the capability roster.** A generated check that every
   `ProtocolKind` + transport + security value in code has a documented,
   classified row (implemented / refused-by-name / placeholder), and docs
   (`docs/reference/protocols.md`, capability comments) cannot drift silently.
   The Nov audit found exactly this drift class in leas docs.
3. **Expand `leas-hotpath` toward per-method counts.** Ferrox-2 gates
   syscalls and instructions per method; leas gates allocations on 5 paths.
   Cheapest step: syscall/write-count rows for VLESS/Trojan/SS/AnyTLS relay
   (counting stream, no new allocator), then one instruction-counted row as a
   probe. Keeps leas's ring-based crypto; borrows only the discipline.
4. **Method-page template for new protocol work.** When ShadowTLS/Naive land,
   one page each in the ferrox shape (counts + data-path diagram + "what was
   removed vs references") is cheap and makes future audits trivial.

### 9.3 Performance patterns worth stealing (small, targeted)

- **Single hex table** (`ferrox-core/src/hex.rs`): one encode/decode table for
  every reader, exhaustive test. leas has several hex paths (gecko, realm-like
  ids, pins); one shared table + octet-exhaustive test is a weekend cleanup.
- **Record-framer extraction** (HEAD commit): name the framing once, share it
  between lane codec and relay. Mirror when ShadowTLS lands in leas (avoid
  framer duplication between handshake and relay paths).
- **Zero-copy framer discipline**: ShadowTLS v2/v3 readers strip headers and
  read payload into caller's buffer; Naive UoT frames land in reused buffers
  at 0 allocs. leas already does this on TLS/Vision paths; apply the same
  "gated 0" claims to the new lanes from day one (hotpath rows).
- **Loss watchlist** (`zeronet-losses.md`): TUIC raw and VLESS Mux.Cool are
  where a competitor beat ferrox by 1.3–1.5×. leas TUIC/mux are new here too —
  use those two cells as the first perf probes, not generic benchmarks.

### 9.4 Product/UX shapes (reference only)

- **vpn-client screens**: Traffic/Lanes/Logs alongside Profiles/Subscriptions
  is a sane client IA; compare with leas panes (statistics/sniffer/tasks).
  QR import + latency-at-import in `ferrox-client` are the two flows leas
  lacks equivalents for (leas has clipboard/share-link import, no QR scan).
- **Commander stats shape**: counters + online map + per-user/inbound meters
  is a clean model if leas ever exposes stats beyond the TUI.
- **Keepalive/retire pattern**: Foxy h2 PING-at-15s/retire-at-25s with clock
  read only on timeout. leas relay idle cap serves a similar role; no action.
- **Subscription/relayer failover** (Foxy): niche (one vendor's account plane);
  watch only.

### 9.5 Explicitly do not borrow

- Hand-written AES-GCM/ChaCha/Poly1305 + unsafe SIMD backends (1 042 `unsafe`
  sites). leas's ring/RustCrypto + `forbid(unsafe_code)` trade stands; ferrox-2
  itself gates this with differential tests leas does not need.
- `proxy.rs` monolith architecture (102 k lines, sync threads per carrier leg).
  leas's tokio/in-process shape is better for a desktop client.
- Server roles, TUN/transparent inbounds, reverse, selector/urltest *engine*
  surface — out of product scope.
- Psiphon (20 k+ lines), Foxy account plane, ZeroTrust/WARP enrolment,
  VeePN/browser-dialer carriers — vendor niches with their own upstreams.
- Their toolchain pin (edition 2024 / rust 1.100) and GPL reading pin
  (bpb-vpn, read-only by their own rule).
- Their ledger as truth: naive row contradicts dispatch (§3); `UNBLESSED`
  counts are admissions, not measurements.

## 10. Suggested order of work for leas

1. **ShadowTLS client lane** behind a sing-box oracle row; hop-shaped, TCP-only,
   hotpath-gated from the start. (Highest value/effort.)
2. **Oracle completeness audit** in the ferrox-2 style: roster-vs-coverage table
   + named-gaps page for leas-oracles. (Cheap, prevents silent drift.)
3. **Capability/superset ledger check** tying `ProtocolKind`/transport/security
   rosters to `docs/reference/protocols.md`. (Cheap, kills the Nov drift class.)
4. **Feed-evidence counts** for Snell / Hysteria1 / QUIC-transport / finalmask
   rows in a real subscription sample; only then decide 9.1.3–5.
5. **Naive oracle probe** (ferrox-2 outbound vs sing-box) to resolve their
   contradiction on evidence, then client lane if real.
6. **Hotpath syscall rows** for relay paths; TUIC/Mux.Cool as first perf cells
   (zeronet-losses watchlist).

## 11. Evidence index and limits

Read in ferrox-2: `README.md` (method tables, layout), `docs/method-superset.md`
(full diff vs old pin), `docs/function/shadowtls.md`, `naive.md`,
`engine-api.md`, `engine-mtu.md`, `engine-keepalive.md`, `front-redirect.md`,
`hex.md` heads + counts, `docs/xray-drop-in-gaps.md`,
`docs/benchmarks/zeronet-losses.md`, `upstream/pins.toml`,
`scripts/check.sh` + `scripts/method-counts.txt` (row counts),
`crates/ferrox-app/src/{snell,shadowtls,naive,proxy}.rs` heads/dispatch,
`crates/ferrox-spawn/Cargo.toml`, `vpn-client/Cargo.toml` + crate/screen trees,
`.github/workflows/` list. Old pin tree for all diffs/counts. GitHub compare +
repo APIs for provenance. leas side: `capability.rs` (TUIC reason, roster),
`protocol/*/mod.rs` stub sizes, `leas-proto` kinds + ClashSnell, `leas-hotpath`,
`leas-oracles/tests/`.

Limits:

- Nothing built or run on either side. Ferrox-2 MSRV 1.100 may not build on
  this host; all its check/bench/conformance numbers are CI claims.
- Local clone is `--depth 1`; ancestry/+352 from GitHub compare API (§1).
- Protocol depth judged from dispatch arms, method pages, and module docs —
  not from live interop. Naive's true state (§3) and every "implemented" claim
  here inherit that limit.
- leas placeholder judgments are by module size + capability dispatch, current
  as of this read.
