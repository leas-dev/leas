# Corduit + Courierust — deep research, approach-only

**Question.** Two `blueokanna` Rust projects were added as read-only references:
`thirdparty/Corduit` @ `53260a4af3d6` (v0.4.3) and `thirdparty/Courierust`
@ `e0eea1ee948c` (v1.1.3). What do they actually implement (vs their READMEs),
where do they beat or trail `leas`, and what is worth learning?

**Verdict. Both are real, large, coherent codebases of unusually high quality
for hand-written networking stacks — and neither may contribute code to leas.**
Corduit is a synchronous, single-crate, Clash/sing-box-shaped proxy engine
built on Courierust's stack; Courierust is a zero-dependency, synchronous
HTTP/1.1+2+3/WebSocket/gRPC/TLS stack. The borrowable value is *discipline*,
not code: order-preserving indexed routing, per-rule `no_resolve`, content-
sniffed rule-set formats with named refusals and hard budgets, one h1 framing
authority shared by every parser path, TLS truncation law, batched flow-control
credit (BCR), RFC 9218 priority scheduling (WUCS), and JA3/JA4/h2-fingerprint
canonicalisation contracts. The non-borrowable surface is equally clear:
either home-rolled crypto/TLS engine (Corduit reuses Courierust's; both are
table-AES on non-x86_64, unaudited X25519/AEAD/ECDSA, no revocation) — leas's
`ring`-based, audited-primitive posture stays. See §1 for the licence gate
that forces this split; §6 ranks the approaches against concrete leas files;
§7 lists what not to take.

**Method.** Shallow clones (`--depth 1`, 5.9 MiB / 9.1 MiB on disk) pinned in
`thirdparty.toml` via `python3 refresh.py --sync`. Every README/wiki claim
below was checked against source (`file:line` citations); counts are `grep`/
`wc` on the clones at the pinned SHAs. **Nothing was built or run** —
`thirdparty/` is read-only reference by policy, both crates are synchronous
(no tokio) against leas's async core, and Corduit needs rustc 1.95 /
edition 2024. Test counts quoted from upstream READMEs are therefore
*unverified claims*, marked as such; what was verified is the presence and
shape of the tests.

| | Corduit @ `53260a4` (2026-12-06) | Courierust @ `e0eea1e` (2026-11-12) |
| --- | --- | --- |
| What | sync unified proxy engine (Clash-shaped) | sync zero-dep HTTP/WS/gRPC/TLS stack |
| Version / MSRV / edition | 0.4.3 / 1.95 / 2024 (`Cargo.toml:3-6`) | 1.1.3 / 1.78 / 2021 (`Cargo.toml:3-6`) |
| `src/` size | 191 files, 102 725 lines | 120 files, 72 438 lines |
| `#[test]` (grep, src+tests) | 1 124 (README claims 1 097 all-features / 1 008 default — unverified) | 834 (README test list is stale; actual coverage larger, §3.5) |
| Deps | ~160 crates (lockfile); `courierust 1.1.3` from crates.io, *not* a path dep (`Cargo.toml:96`) | **zero** (`[dependencies]` empty, `Cargo.toml:41-42`; 154 B lockfile is correct, not an anomaly) |
| Async runtime | none — 0 `async fn`/`.await` (verified) | none — blocking threads + `poll` reactor |
| Licence | **PolyForm Strict 1.0.0** (`LICENSE:1`) | **PolyForm Perimeter 1.0.1** (`LICENSE:1`) |
| leas licence | MIT (`Cargo.toml:33`, workspace) | MIT |

## 1. Licence gate — approaches only, never code

This is the binding constraint on everything below, so it comes first.

- **Corduit — PolyForm Strict.** The copyright licence covers everything
  "*other than* distributing the software or making changes or new works
  based on the software" (`LICENSE:8-12`). Copying, paraphrasing closely, or
  porting Corduit code into MIT-licensed leas is outside the grant entirely.
- **Courierust — PolyForm Perimeter.** Distribution and changes/new-works
  licences exist, but the **Noncompete** clause reserves any purpose that
  provides "any product that competes with the software", and the
  **Competition** definition explicitly includes a substitute "even if it is
  ported to a different platform or programming language, and even if
  provided free of charge" (`LICENSE:44-56`). A proxy client whose transport
  layer were ported from Courierust is the textbook competing substitute.
- Corduit additionally carries a README legal notice (use governed by local
  law; TUIC/Hysteria/Hysteria2 opt-in features) and both add an "unlawful
  use" term. Read-only reference use — reading, measuring, reasoning — is
  unaffected; the repos are pinned in `thirdparty/` on exactly those terms.

**Consequence:** §6 is a list of *designs to reimplement independently in
leas's idiom*, with the upstream anchor file named for intent only. No code
from either tree may be pasted, transliterated, or restructured into leas.
Where a design idea is generic (RFC 9218 DRR, "batch window updates until
half the window"), the RFC itself is the source to implement from.

## 2. Corduit — a sync Clash-shaped engine on Courierust

### 2.1 Shape and execution model

One crate, one-way dependencies: `crypto`/`protocol` (no_std-capable wire
codecs) ← `common` ← `engine` (`config`, `routing`, `ruleset`, `geo`,
`inbound`, `outbound`, policy groups) ← `dns` (adapter over the external
RecurseX resolver), `netstack` (TUN), `rpc`/`ffi`/`android_jni` facades
(`src/lib.rs:75-160`, `src/engine/mod.rs:70-108`). The claimed boundary
holds: `protocol`/`crypto` import nothing from `engine`; `engine` never
reaches into `netstack` internals.

Concurrency is explicit and inspectable — the README's strongest claim is
true. Short tasks (accepts, handshakes, provider refreshes) go to a
Courierust work-stealing pool (`src/common/exec.rs:42-47`); each relay is
one spawned thread plus the caller thread (`src/common/stream.rs:721-845`);
each listener has an accept thread woken by self-connect on its own port
(`src/common/listener.rs:28-40`, 100 ms wake timeout); every blocking wait
is deadline-bounded or released by a cancellation token with `on_cancel`
hooks (`src/common/cancel.rs`). There is no executor to adopt, which is the
point: the engine drives from `main`, a C caller, or an Android service
identically. For leas (tokio throughout) the model itself does not transfer,
but two details do (§6): release-hook cancellation instead of poll intervals
on the few blocking paths leas still has, and the relay's shared-handle
fast path plus per-OS benign-shutdown-error table.

The `no_std` claim needs the scout's qualification: truly `no_std` are the
`crypto` primitives, `common::url`, `protocol::address`, `nat::stun`, and
the `tls13-core`/`reality-core` codecs. Everything that moves traffic
(`engine`, `dns`, `netstack`, `rpc`, `api`) is `#[cfg(feature="std")]`
(`src/lib.rs:88-105`) — a `no_std` build is a protocol library, not a proxy.
Feature edges are also sloppy: `default = ["std","tls","wireguard"]` while
`std` already implies `tls`, `tls = []` is a pure cfg marker (Courierust's
TLS is non-optional), and `wireguard = ["std"]` means WireGuard is never
`no_std` despite living in `protocol` (`Cargo.toml:14-66`).

### 2.2 Protocol coverage — deep where it exists, absent where leas lives

Per-protocol modules are substantial (`src/engine/outbound/`: vmess 3 571
lines, shadowsocks/SSR/Snell/Naive/Hysteria2/TUIC each tens of KB), and the
QUIC stack underneath TUIC/Hysteria is in-tree (RFC 9000/9001/9002, datagram
support RFC 9221). Three overclaims against the README table:

1. **"including multiplexing where the protocol defines it" (`README:112`)
   is false for VLESS/VMess/Trojan.** The only mux user is the SIP003 plugin
   path (`src/engine/outbound/sip003.rs:20-24`). Leas's pooled sbox mux
   (`leas-native/src/mux_pool.rs`) has no counterpart here.
2. **VLESS has no transport layer at all** — raw TLS only; `grep xhttp` over
   the whole tree is 0 hits. No WS/gRPC/xhttp transports for VLESS, and
   `flow=vision` writes the addon string without the Vision record layer
   (`src/engine/outbound/vless.rs`). This is the single largest coverage gap
   vs leas (xhttp h1/h2/h3, Vision padding, mux are core leas-native
   surface), and it means Corduit cannot serve as a parity oracle for the
   transports leas is most often wrong about.
3. **VMess rejects h2/grpc transports by name** (`vmess.rs:322-327`).

Also confirmed (honest refusals, matching the README): Shadowsocks-2022 is
refused with a named error (`shadowsocks.rs:840-846`); Snell's adaptive
padding is explicitly not implemented (`snell.rs:68`); TUIC/Hysteria have no
0-RTT and NewReno-only congestion (`src/protocol/quic/mod.rs:31-36`).
WireGuard key generation panics on RNG failure
(`src/protocol/wireguard/handshake.rs:70`, `.expect(...)`).

### 2.3 Rule engine — the best part, and the main borrow

`src/engine/routing.rs` (2 344 lines) implements first-match-wins over an
ordered table (`domain`, `domain-suffix`, `domain-keyword`, `domain-regex`,
`geosite`, `geoip`, `ip-cidr`, `src-ip-cidr`, `src-port`, `dst-port`,
`in-*`, `process-*`, `network`, `rule-set`, `proxy-mode`, `and/or/not`,
`match`) with three properties leas does not currently have:

- **Order-preserving index.** `RuleTable{rules, exact, suffix, residual}`:
  `candidates()` unions exact hits + every suffix tail + the residual list,
  then sorts positions (`routing.rs:216-287`). An indexed suffix rule can
  therefore never jump ahead of an earlier regex/process rule — the index
  accelerates without reordering. Regression test:
  `indexed_candidates_preserve_order_case_and_label_boundaries`
  (`routing.rs:2304`). Leas's `leas-route` compiles matchers but has no
  positional candidate index; first-match order is exactly the invariant a
  cache must not break.
- **`no_resolve` on the rule, resolution decided before matching.**
  `MatchContext::dst_candidates` plus `wants_dst_ip_without_provider`
  (`routing.rs:205,300-318,371-390`) mean a table whose IP rules are all
  `no-resolve` never pays a DNS lookup, and a rule that needs an IP resolves
  only when reached. `grep no_resolve crates/` in leas: **0 hits** — leas
  either resolves eagerly or not at all per request. This is the
  highest-value single idea in Corduit for leas's routing/DNS path, where
  DNS queue starvation was a measured production incident class
  (2026-11-19/20 audits).
- **Fail-closed, content-sniffed, budgeted.** Formats are classified from
  bytes, never filename (`.srs` v1–5 zlib, `.mrs` container v1 zstd, text/
  YAML/JSON, geo dat) with named load-time errors (`ruleset/mod.rs:96-123`);
  budgets are hard (64 MiB decoded, 2 M entries, 4 K regexes,
  `ruleset/mod.rs:38-70`); unknown outbound protocols are refused with
  "refusing unsafe direct fallback" (`api.rs:1809`); global mode without a
  proxy rejects rather than leaking direct (`routing.rs:566-571`). The
  `.mrs` zstd decoder is in-tree pure Rust (1 280 lines, refuses
  dictionaries, output-bounded as it grows, `ruleset/zstd.rs`) — relevant
  because leas tracks zstd RUSTSEC exposure via `leas-hakari` and has no
  `.mrs` support at all. (Approach only: the decoder itself is Strict-licensed.)

One undocumented behaviour to *not* copy: with `mode=rule` and an empty rule
list, Corduit silently applies a mainland-China direct bypass
(`routing.rs:583-600`). Implicit geography-based direct routing is exactly
the kind of silent widening leas's routing law forbids (named disabled row,
never a widened rule).

Config validation is typed (`ConfigValidator`, 778 lines: ports,
bind/IPv6 conflicts, DNS-listen grammar, upstream grammar, cross-references)
but the `deny_unknown_fields` claim does not hold: zero uses in `src` (one
test assertion), and `Inbound`/`Outbound` are `#[serde(flatten)] options:
BTreeMap<String,Value>` (`config/wire.rs:14-33`), so a typo'd option key is
silently dropped unless the constructor requires it. "An unimplemented key
is an error" is true only for required keys.

### 2.4 DNS, netstack, crypto

- **DNS** is RecurseX (external crate) with Corduit as profile→config
  adapter plus a bogon/anti-poisoning gate and a trusted-server snapshot
  taken before TUN capture (`src/dns/`). Cache tiers hot/warm/cold/nx with
  capacities and TTL clamping (`engine_resolver.rs:363,788-791`). Fake-IP
  lives in the netstack's DNS responder, not the resolver, as an explicit
  bounded pool with CIDR validation (rejects IPv6/oversized prefixes) and
  exhaustion errors (`solidtcp/dns.rs`). Leas has no fake-IP at all
  (`grep fake_ip crates/` = 0); if TUN support is ever built, this shape —
  pool owned by the responder, exhaustion as an error, never wrap-around
  reuse — is the right starting contract.
- **Netstack** is a hand-written TCP state machine (`solidtcp/tcp.rs`,
  1 243 lines) with smoltcp used only as a wire codec — while `Cargo.toml`
  still enables smoltcp's unused `socket-tcp`/`socket-udp` features. The
  stack negotiates **no window scaling, no SACK, no congestion control**,
  capping the receive window at 65 535 B (`tcp.rs:19-25`): fine for a
  fallback stack, a throughput ceiling on any high-BDP path. The TUN read
  loop polls at 100 ms and silently drops packets when the channel is full
  (`netstack/tun.rs:644-692`). Leas's smoltcp-based WireGuard device
  (`leas-native/src/protocol/wireguard/stack/`) is the more complete stack;
  nothing to take here except the confirmation that smoltcp-as-codec +
  own-state-machine is a worse trade than smoltcp-as-stack.
- **Crypto** is entirely in-tree (MD5/SHA1/SHA2/SHA3/BLAKE2/BLAKE3, HMAC,
  Poly1305, ChaCha/Salsa, AES+modes, AES-GCM/ChaCha20-Poly1305, HKDF,
  Argon2id, X25519) with real known-answer tests (NIST GCM, RFC 7748/8439,
  FIPS-197, BLAKE3 official vectors). Two honest disclosures matter: the
  software AES is table-driven — cache-timing exposed, admitted at
  `crypto/mod.rs:16-20` — and `ct_eq` is length-safe with a regression test
  for the 256-byte-multiple fold bug (`crypto/util.rs:74-100,150-160`).
  Quality is not the issue; audit status is. Unaudited homebrew AEAD/X25519
  is the largest trust risk in the repo and the reason §7 rejects the whole
  layer for leas regardless of test quality.

### 2.5 Risks (Corduit)

| # | Risk | Evidence |
| --- | --- | --- |
| C1 | Homebrew crypto, no external audit; table AES timing surface | `src/crypto/mod.rs:16-20` |
| C2 | Hand TCP: no cwnd/SACK/window-scaling; 64 KiB recv window | `solidtcp/tcp.rs:19-25` |
| C3 | TUN poll-drop at 100 ms; QUIC driver polls 10 ms/conn (~100 wakeups/s idle) | `netstack/tun.rs:644-692`, `protocol/quic/transport.rs:52` |
| C4 | Blocking DNS inside the route call (3 s, scoped threads on cache miss) | `routing.rs:665-712` |
| C5 | `connect_advanced_tls` mutates a shared socket's read timeout post-handshake | `src/engine/tls.rs:48,180` |
| C6 | Undocumented CN direct-bypass on empty rules | `routing.rs:583-600` |
| C7 | Panic paths in library code (WG `.expect`, `Task::join` re-panic, const-eval schema panics) | `wireguard/handshake.rs:70`, `common/exec.rs:98`, `config/wire.rs:79,109` |
| C8 | `unwrap`/`expect` in 120+ files (mostly tests; production hits exist) | grep over `src/` |
| C9 | Monoliths: `api.rs` 4 367 L, `routing.rs` 2 344 L, resolver plan 74 KB | listing |
| C10 | Dep weight (~160 crates: regex, dashmap, parking_lot, sysinfo, zip, windows 0.101, jni) | `Cargo.lock` |
| C11 | Windows runtime auto-downloads `wintun.dll` — mitigated: pinned SHA-256, exe-dir-only search | `wintun_embed.rs:17-40` |
| C12 | README overclaims: mux, VLESS transports, test counts, "no third-party proxy core" (Courierust *is* the core) | `README:5,112,295` vs code |

## 3. Courierust — zero-dep sync HTTP/TLS stack (Corduit's foundation)

### 3.1 The zero-dependency claim is true, and narrower than it sounds

`[dependencies]` is empty (`Cargo.toml:41-42`); the 154 B `Cargo.lock` is
the single self-package, exactly as expected for zero deps. Dependencies
exist only in `benches/` (hyper/quinn/tungstenite/tonic for comparison) and
`fuzz/` (libfuzzer-sys). `build.rs` (1 110 lines) is a protobuf compiler:
it parses `proto/*.proto` and emits typed structs, wire codecs, gRPC stubs,
and `FileDescriptorProto` constants for reflection — no syn/prost, no table
generation. The protocol core (`http`, `h1`, `hpack`, `h2`, `ws`, `deflate`,
`quic`, `h3`, `fingerprint`, `crypto`, `bytes`, `io`, `error`) compiles
`no_std + alloc`; the `std` feature layers threads, TCP, and the TLS stack.

Module sizes (`src/`, lines): TLS 19 588 (31 files) dominates, then H3
9 581, server 7 858, client 7 163, WS 5 250, H2 5 003, gRPC 3 116, DEFLATE
2 053, HPACK 1 894, QUIC 1 800, fingerprint 568, crypto (MD5/SHA1/SHA256/
base64 only) 917. `h3/runtime.rs` alone is 7 395 lines — the maintainability
cost of the monolith style, visible in both repos.

### 3.2 TLS 1.2/1.3 — disciplined scope, unaudited primitives

The suite/group surface is deliberately narrow: TLS 1.3 offers the three
AEAD suites (`key_schedule.rs:41-56`, ChaCha first) with **X25519 only**,
one keyshare, and *any* HelloRetryRequest is fatal (`handshake.rs:51-52`,
`mod.rs:1191-1211`); TLS 1.2 is AEAD-ECDHE only (`C02F/C030/CCA8`,
`C02B/C02C/CCA9`, secp256r1) — no CBC, RC4, or static RSA ever offered
(`tls12.rs:61,110-120`). No P-256 TLS 1.3 keyshare, no PQ hybrid (the code
comment argues a fabricated hybrid would trip risk engines,
`fingerprint/profile.rs:70-78`), no 0-RTT, no TLS 1.2 resumption.

Certificate verification (`x509.rs:498-660`) is more complete than most
hand-rolled verifiers: chain cap 10, validity window, unknown-critical-ext
rejection, issuer chaining, per-cert signature checks (RSA PKCS#1 v1.5 + PSS,
ECDSA P-256/384, Ed25519), CA `basicConstraints`/`keyCertSign`, `pathLen`,
leaf `keyUsage`, name constraints, RFC 6125 hostname matching (single
left-most wildcard, IP literals only vs iPAddress SANs, no-SAN fails),
EKU `serverAuth` enforcement. Missing: CRL, OCSP, CT (only the `crl_sign`
bit is parsed). That gap matters for a client that dials arbitrary feed
servers — and leas's webpki-based verification already covers it.

The borrowable parts are *laws*, not code:

- **Truncation law.** Only a decrypted `close_notify` (description 0) is a
  clean EOF; transport EOF is always `UnexpectedEof`, even between records
  or with a close-delimited body; a fatal record error latches the stream
  `Failed` and disables further I/O; a read timeout preserves the partial
  record so the next read resumes (`tls/mod.rs:682-706,836-905`; every
  truncation position tested in `record_tests.rs:97-131`). This is exactly
  the silent-truncation class leas's record layer must be probed for
  (§6, item 5) — the *test shape* (truncate at every offset, assert error)
  transfers even though the code cannot.
- **Bounds.** 16 MiB handshake-buffer cap (the TLS maximum message),
  record plaintext 16 384 / ciphertext +256, 10 s handshake timeout on
  client and server (`mod.rs:81`, `record.rs:23-26`).
- **Constant-time discipline.** Byte-or compares for AEAD tags, Finished,
  PSK binders, RSA padding; branchless GHASH; masked-swap Montgomery ladder
  (`x25519.rs:336-379`). Caveat: no `black_box`/optimizer barrier in the
  compare, so compiler reordering is only argued, not prevented.

Why leas must not adopt it anyway: every primitive is first-party —
AES-GCM, ChaCha20-Poly1305, X25519, ECDSA P-256/384/521, RSA, Ed25519,
DRBG (`courierust_tls/crypto/`, ~5 700 lines of the TLS tree). Software AES
is an S-box table lookup on non-x86_64 (documented timing channel,
`aes.rs:8-18`); AES-NI exists only on x86_64, no ARMv8 crypto path; GHASH
hardware only via PCLMUL. Against leas's `ring` + `x25519-dalek` +
`subtle` posture (audited, `zeroize` features pinned, `#![forbid(unsafe)]`
in `leas-tls`), this is a strict downgrade in assurance for zero capability
leas lacks. Its legitimate use is as a *second implementation for interop
testing* — the role `scripts/tls_interop.sh` already plays against OpenSSL,
curl, nginx, and rustls+hyper.

### 3.3 HTTP/2, HTTP/3, WebSocket, gRPC

**H1 — one framing authority.** The blocking and event-driven parsers share
the same chunk-size/framing code (`h1/mod.rs:214-460`, called from
`server/event.rs:474-554`): TE+CL together is a hard error (CWE-444
rationale in-code), `chunked` must be single and final, duplicate CLs must
be equal digits-only ≤20 chars, unknown TE rejected, request line exactly
three tokens (`h1/mod.rs:36-61,250-300`). Caps: 64 KiB line, 1 024 headers,
1 MiB header block. "Two code paths that disagree on a request's meaning are
exactly how smuggling happens" is the design statement, and the code
honours it. Leas has three HTTP-ish client surfaces (inbound HTTP proxy,
transport HTTP, xhttp h1) — the *single-authority* property is the
transferable discipline (§6, item 1).

**H2 — WUCS + BCR.** Two algorithmic contributions worth naming precisely
(blogs `01`/`02` in-repo): **WUCS** implements RFC 9218 urgency scheduling
as 8 DRR buckets with byte quanta (default 32 KiB), incremental streams
round-robin within a bucket, non-incremental FIFO by stream ID, O(8)
selection per frame, and a 64-frame per-flush fairness cap before requeue
(`priority.rs:1-15,143-245`, `connection.rs:1003-1010`) — starvation-free
by construction, heap-free. **BCR** batches flow-control credit: stream
`WINDOW_UPDATE` is withheld until the deficit reaches half the initial
window, connection credit batches at 32 KiB (`connection.rs:868-905`).
Leas's h2 transport (via the `h2` crate) replenishes at crate-chosen
points; BCR's thresholds are a measurable control-frame reduction that can
be validated against leas's actual window policy before adopting. HPACK:
compile-time two-level Huffman tables, checked-integer parsing, RFC
C.2–C.6 vectors byte-for-byte, bomb caps (integer overflow, header-list,
dynamic-table size, Huffman EOS/padding).

**H3/QUIC** is the weakest part: packet protection and Retry integrity are
correctly implemented (`quic/protection.rs:255-313`), congestion is
Reno-style (initial cwnd 12 000, floor 2 400, `h3/runtime.rs:111-118,
5036-5050`) — a decade behind quinn's BBR/CUBIC — the QPACK runtime
advertises a zero dynamic table and rejects blocked streams, and the
3× anti-amplification limit applies only on the Retry path (with a
documented `COURIERUST_H3_RETRY=0` spoofable switch). A per-packet
`env::var_os("COURIERUST_H3_DEBUG")` lookup sits in the hot path
(`runtime.rs:4895`). Nothing here competes with leas's quinn/h3-quinn arm;
the HPACK↔QPACK codec-sharing argument (prefix-integer + Huffman, 99-entry
static table) is the only transferable note, and only if H3 ever grows
beyond xhttp.

**WebSocket** is genuinely complete: mask-direction enforcement both ways
(`session.rs:475-484`), minimal-length encodings, gated RSV, control-frame
rules, caps with RFC-mandated close codes (1009 oversize / 1007 bad UTF-8 /
1002 protocol), 16-byte-lane masking, RFC 7692 permessage-deflate with
bounded inflation. Leas uses `tokio-tungstenite` (no deflate); if WS
transport ever needs permessage-deflate or stricter role discipline, this
is the reference for *what to test*, not code to lift.

**gRPC** shares the one DEFLATE core with WS (gzip per gRPC A6, deadlines
enforced server-side, health service, `dns:///` round-robin). Note the
drift: the README says no reflection service; the code implements it from
build-time descriptors (`grpc/reflection.rs:1-53`). Protobuf is consciously
left to the caller except for the build.rs-generated stubs.

### 3.4 Fingerprints — canonicalisation contracts

`TlsProfile` parameterises a ClientHello (versions, ciphers, extensions,
sigalgs, groups, point formats, ALPN) with RFC 8701 GREASE handling; JA3
and JA4 are produced with published vectors matching (`cd08e314…`,
`t13d1516h2_8daaf6152771_e5627efa2ab1`). The transferable content is the
*canonicalisation rules*: JA4 filters GREASE, sorts ciphers, sorts
extensions minus SNI/ALPN, appends sigalgs **in order**, derives the ALPN
part from first/last alphanumerics (`ja4.rs:20-75`). The Chrome h2 profile
(SETTINGS order/values, initial `WINDOW_UPDATE` 12 517 377, pseudo-headers
first then alphabetical) is emission *data* — leas already carries the same
numeric triple in `leas-tls/src/http2_profile.rs`; what Courierust adds is
the ordering discipline and a second independent JA4 implementation to
cross-check leas's output against. Its Chrome TLS profile is frozen at
~M140 with classical groups only — stale against leas's ML-KEM work, so the
profile itself is a cross-check target, not an adoption candidate.

### 3.5 Execution: a pool that does not steal, a poller done right

The headline concurrency claim does not survive reading
`src/courierust_pool/mod.rs`: the doc promises private LIFO queues + global
FIFO + stealing, but `spawn` (`:211-220`, push at `:218`) pushes **only** to
the global FIFO — no API ever pushes to a worker's `local` queue (the worker
drains local → global → steal at `:64-82`, yet local is always empty), so
every local queue is permanently empty and `steal()` (`:103-125`) pops nothing.
All work serialises on one mutex; "work-stealing" benchmarks describe a
nominal property. (Corduit inherits this pool for its short tasks — its
thread-per-relay design limits the damage.) Shutdown also silently drops
queued jobs: workers return at `:52-54` leaving the global queue undrained,
and `spawn` early-returns at `:215-217`. This is the clearest "verify, don't
trust" finding in either repo, and it is why §3's benchmark artefacts
(`Github_Action_Benchmark.md`, 1 232 lines of CI rows with honest evidence
rules — nearest-rank percentiles, n<1000 P99 flagged exploratory, loopback
≠ cross-machine) are treated as provenance, not verification.

The event scheduler is the better half: accept thread + event loop +
workers, with a **self-pipe** (loopback socket pair, 1-byte nudge) so an
mpsc arrival interrupts a blocking `poll` immediately instead of paying a
poll timeout per keep-alive round trip (the original ~5 ms P99 spike,
blog `03`). The poller (`net/poller.rs`) reports ERR/HUP/NVAL as "ready"
to force a rebuild-from-truth recovery pass, unregisters fds before close
(WinSock `select` semantics), and handles the WSAPoll failed-connect gap
explicitly. Residual hazard: the fd is stored as a bare integer separate
from the owning socket, so close+reuse before unregister can alias
`[INFERENCE — code path identified, not reproduced]`. For leas/tokio all of
this is redundant today; it becomes relevant only if a blocking userspace
stack ever replaces a tokio path.

### 3.6 Testing evidence

Real, and larger than the README admits: `h2_hardening.rs` has 40 tests
(README says 39 — drift), `ws.rs` 37, `integration.rs` 88, plus unlisted
files (`retry.rs`, `socks5.rs`, `reverse_proxy.rs`, `ws_conformance.rs`,
`cookies.rs`). Seven fuzz targets exactly as claimed, Autobahn WS suite
scripted with a refusal to self-summarise, TLS interop scripted against
five independent stacks. The methodology is better than the marketing —
which is precisely why the pool bug (§3.5) is worth reporting: even honest
benchmarks cannot prove a scheduling property the code does not have.

### 3.7 Risks (Courierust)

| # | Risk | Evidence |
| --- | --- | --- |
| U1 | Hand-rolled crypto TCB; table AES timing on non-x86_64; no revocation | `tls/crypto/aes.rs:8-18`, `x509.rs` (no CRL/OCSP/CT) |
| U2 | Work-stealing pool never steals (global-FIFO-only spawn) | `courierust_pool/mod.rs:211-220,103-125` |
| U3 | Poller bare-fd aliasing window before rebuild pass | `net/poller.rs:215-235` |
| U4 | H3: Reno-only congestion, QPACK dynamic table disabled, anti-amplification Retry-only/opt-out | `h3/runtime.rs:111-118,4895` |
| U5 | Per-record `Vec<u8>` allocation; no zero-copy read path | `tls/mod.rs:687-700` |
| U6 | `[profile.release]` lto/codegen-units in a library crate — ignored as a dependency, misleading | `Cargo.toml:43-45` |
| U7 | README drift: h2 test count, gRPC reflection, test-file list | `README:414` vs `grpc/reflection.rs` |
| U8 | Monoliths: `h3/runtime.rs` 7 395 L, `tls/mod.rs` 2 743 L, `h2/connection.rs` 2 989 L | listing |
| U9 | Env-knob hot path (`COURIERUST_H3_DEBUG` per packet) | `h3/runtime.rs:4895` |

## 4. Head-to-head against leas

| Area | Corduit | Courierust | leas (current) | Gap / verdict |
| --- | --- | --- | --- | --- |
| Runtime | sync threads + pool | sync threads + poller | tokio async | different models; ideas transfer, code cannot (licence + model) |
| Routing | indexed, order-preserving, `no_resolve`, SRS/MRS/mmdb | — | compiled matchers, no index, no `no_resolve`, no `.mrs` | **leas behind — §6 items 1–4** |
| Fake-IP | bounded pool in netstack responder | — | none | leas behind, only matters if TUN lands |
| VLESS transports | raw TLS only, no mux, vision string only | — | WS/gRPC/xhttp, Vision, pooled mux | **leas ahead** |
| TLS engine | in-tree (via Courierust) | in-tree TLS 1.2/1.3 | `leas-tls` on `ring`, fingerprint engine, REALITY, ML-KEM | leas ahead in assurance; Courierust ahead in truncation-law test shape |
| QUIC/H3 | in-tree v1, NewReno, no 0-RTT | in-tree, Reno, QPACK-lite | quinn + h3-quinn (xhttp h3 arm) | leas ahead |
| Userspace stack | hand TCP, no cwnd/SACK/scaling | — | smoltcp device (WireGuard) | leas ahead |
| DNS | RecurseX adapter, tiered cache, bogon gate | — | hickory-based `leas-dns`, queue-starvation guards | complementary; `no_resolve` idea is Corduit's |
| Fingerprint | via Courierust | JA3/JA4 + Chrome h2, M140-frozen profile | catalog + builder + ML-KEM profiles | leas ahead in profiles; Courierust ahead in canonicalisation clarity |
| Crypto | all in-tree, KATs, table AES | all in-tree | ring/audited crates, `zeroize` pinned | **do not adopt either** |
| Config validation | typed validator, unknown keys silently dropped | — | ingest gates refuse undialable shapes by name (ADR 0018) | leas's refusal law is stricter; adopt Corduit's *named-refusal* style only |
| Tests | ~1 124 grep hits, proptest ×6, CI 3-OS + bare-metal + Android/iOS | 834 hits, 7 fuzz targets, Autobahn, interop scripts | nextest workspace + oracle e2e (pinned cores) | both serious; leas's real-core oracles remain the stronger evidence class |

## 5. What the two repos prove, jointly

1. **A complete proxy data plane can be written sync, `no_std`-core, with
   zero or near-zero deps — at the cost of owning every layer's bugs.**
   Courierust's pool bug, Corduit's hand-TCP ceilings, and both repos'
   table-AES are the same lesson from three sides: the seams don't vanish,
   they move into code you now solely maintain.
2. **Refusal discipline scales.** Both repos' best property is naming what
   they cannot do (SS2022, h2/grpc VMess, dictionary zstd, blocked QPACK)
   at load/config time instead of degrading silently. That is the same law
   as leas's ADR 0018 ingest gates, arrived at independently — mutual
   confirmation that the law is right, including Corduit's one violation
   (unknown option keys dropped, §2.3) marking exactly where their law
   lapses.
3. **Benchmark honesty is separable from benchmark conclusions.** Courierust's
   evidence rules (nearest-rank, exploratory flags, loopback≠cross-machine)
   are exemplary; its pool still doesn't steal. Evidence methodology
   transfers; scheduler claims never do without reading the spawn path.
4. **The licence is the architecture.** PolyForm Strict/Perimeter made both
   projects *reference-only* for any MIT/GPL/proprietary downstream that
   competes or redistributes — which is most of the ecosystem they would
   otherwise feed. Leas's MIT posture plus `leas-tls`'s forbid-unsafe law
   is the opposite bet, and this research is evidence it is the more
   maintainable one.

## 6. Borrowable approaches (reimplement independently; ranked)

Licence reminder: every item is a *design* to be re-derived in leas's terms
from the cited RFC/property, not code to port (§1).

| # | Approach | Upstream anchor | Leas target | Why / expected effect |
| --- | --- | --- | --- | --- |
| 1 | Order-preserving rule index: exact + suffix maps + residual positions, union then sort; index never reorders the table | Corduit `routing.rs:216-287`, test `:2304` | `crates/leas-route/` | first-match-wins is leas's correctness invariant; index makes geo/rule-set matching sub-linear without breaking it. Discriminating test: indexed vs linear over a randomised table |
| 2 | `no_resolve` on the rule + "will the next IP rule need an address?" predicate → resolve lazily, never speculatively | Corduit `routing.rs:205,300-318` | `crates/leas-route/`, `leas-dns` call sites | leas has zero `no_resolve` today; DNS waste/starvation is a proven incident class (2026-11-19/20). Cheapest large win in this list |
| 3 | Content-sniffed rule-set classification + per-decoder hard budgets + named refusals | Corduit `ruleset/mod.rs:38-70,96-123` | `crates/leas-geoip/` geodata paths | `.mrs` support and refusal-naming; an undecodable set must be an error naming the entry, never an empty list. Budget values to re-derive, not copy |
| 4 | Bounded pure-Rust zstd inflate (output cap enforced during decode, dictionaries refused) as the `.mrs` path | Corduit `ruleset/zstd.rs` | `crates/leas-geoip/` (new) | avoids a C-heritage dep leas-hakari already flags; implement from RFC 8878 test garages, not the upstream decoder |
| 5 | TLS truncation law + test shape: `close_notify`-only clean EOF, EOF-always-error, resume-after-timeout; fuzz by truncating at every offset | Courierust `tls/mod.rs:682-706,836-905`, `record_tests.rs:97-131` | `crates/leas-tls/` record/stream + hotpath/lab | closes silent-truncation class; the per-offset truncation test is directly portable as a lab |
| 6 | Single h1 framing authority shared by blocking + incremental parsers; TE+CL hard error, digits-only CL, 3-token request line (CWE-444) | Courierust `h1/mod.rs:36-61,214-300`, `server/event.rs:474-554` | `leas-native` inbound HTTP / transport HTTP / xhttp h1 | kills smuggling-class disagreement by construction; audit leas's three HTTP surfaces for a second framing opinion |
| 7 | BCR thresholds: stream credit at ≥½ initial window, connection credit at 32 KiB | Courierust `h2/connection.rs:868-905` | `leas-native` h2 transport window policy | fewer WINDOW_UPDATEs; validate against leas's 4 MiB initial window with the h2 oracle rows before adopting numbers |
| 8 | WUCS shape: 8 urgency buckets + DRR quantum + incremental/non-incremental classes (implement from RFC 9218 §10 anti-starvation) | Courierust `h2/priority.rs` (design ref only) | `leas-native/src/transport/mux.rs` if/when mux scheduling needs fairness | O(8) selection, no heap; only if a measured starvation case exists — speculative today |
| 9 | JA4 canonicalisation contract + Chrome h2 emission ordering as cross-check fixtures | Courierust `fingerprint/ja4.rs:20-75`, `h2.rs:20-105` | `crates/leas-tls/` fingerprint builder tests | second independent JA4 to diff against; ordering is data leas can assert without adopting their profile |
| 10 | Fail-closed group laws: never-probed ≠ dead, two consecutive failures to retire, hysteresis on url-test, bounded probe concurrency | Corduit `engine/outbound/group.rs:70-80` | `crates/leas/src/ops/ping*`, scheduler | leas's sibling-gate/confirm-twice probe law already rhymes; hysteresis margin is the missing piece worth measuring |
| 11 | Bounded fake-IP pool owned by a future TUN responder (exhaustion = error, CIDR validation at config time) | Corduit `solidtcp/dns.rs` | future `leas-dns`/TUN work | design note only; leas has no TUN surface to attach it to yet |

Explicitly **not** ranked: release-hook cancellation and the relay
benign-error table (§2.1) — real but small; fold into any future
blocking-path work rather than scheduling it.

## 7. Do not borrow

- **Any crypto or TLS-engine code** (both repos): unaudited, table-AES on
  non-x86_64, no revocation, X25519-only TLS 1.3. Leas's `ring` stack and
  `docs/reference/crypto-dependencies.md` law stand.
- **Courierust's pool** (doesn't steal, §3.5), **H3 runtime** (Reno, env
  knobs, QPACK-lite) and **Corduit's hand TCP stack** (no cwnd/SACK/scaling):
  each is behind the incumbent leas already ships (tokio, quinn, smoltcp).
- **Corduit's implicit CN bypass** (`routing.rs:583-600`) and its
  unknown-key-dropping config flattening: both violate laws leas already
  holds; listed so a future reader doesn't re-import them as features.
- **Thread-per-relay with 512 KiB stacks and 10–100 ms poll loops**: leas's tokio
  relay with pooled buffers is strictly better on wakeups and memory;
  Corduit's numbers are the cost of the sync model, not a target.
- **The monolith file shape** (`api.rs` 4 367 L, `runtime.rs` 7 395 L):
  both repos pay for it in review surface; leas's crate split is the better
  default.

## 8. Verification limits

- Clones are shallow depth-1 at the pinned SHAs; upstream history, release
  tags, and issue trackers were not consulted. Test *counts* from upstream
  READMEs (1 097 / 1 008) are unverified; grep counts here (1 124 / 834
  `#[test]` occurrences in src+tests) count occurrences, not executed tests.
- Nothing was compiled or executed (thirdparty read-only policy; sync vs
  async model mismatch; Corduit MSRV 1.95). Behavioural claims rest on
  code reading with `file:line` citations; the two `[INFERENCE]` items
  (poller fd aliasing, optimizer reordering of compares) are identified
  code paths, not reproductions.
- Leas-side gap claims (`no_resolve`, `fake_ip` = 0 hits) are grep-verified
  at HEAD on 2026-12-11.
- Licence analysis (§1) is a reading of the two `LICENSE` files, not legal
  advice; any future code-adjacent use needs a licence review first.

## 9. Pins

| folder | remote | ref | sha (12) | shallow |
| --- | --- | --- | --- | --- |
| `Corduit` | `github.com/blueokanna/Corduit` | `main@53260a4af3d6` | `53260a4af3d6` | yes |
| `Courierust` | `github.com/blueokanna/Courierust` | `main@e0eea1ee948c` | `e0eea1ee948c` | yes |

Regenerate with `python3 refresh.py --sync` (curation in `CURATION` in
`refresh.py`); drift-check with `python3 refresh.py`.
