# `heapless` opportunities — audited, none taken

**Question.** A recent allocation-reduction write-up points at the `heapless`
crate (fixed-capacity, inline-storage collections: `Vec<T, N>`, `String<N>`,
`Deque<T, N>`, `HistoryBuf<T, N>`, `IndexMap`/`IndexSet`, `BinaryHeap<T, N>`,
`LinearMap`, lock-free SPSC/MPMC queues, pools). Where in leas would swapping
a heap collection for a `heapless` one measurably cut allocations?

**Verdict. Nowhere that clears the bar — do not add the dependency.**
`heapless 0.9.4` is already in the graph transitively (`smoltcp 0.14` →
`leas-native`, WireGuard stack), so `leas-native` could name it for free.
No site survives contact with the numbers below: every plausible candidate
either already allocates zero times via an incumbent with better overflow
semantics (`SmallVec`, `CompactString`, hand-rolled arrays/bitmask,
`FmtBuf`, pooled buffers, reserved-capacity `Vec`), has no proven hard
bound, or would inflate its containing struct/future by kilobytes to save
allocations that do not occur. The one allocation leader heapless-shaped
thinking points at — `parse_share_url`'s 13.5 M owned-string allocations
per import window (`docs/research/2026-12-01-allocation-frequency-audit.md`)
— is unbounded input and needs a borrow-through-parser refactor, not a
fixed-capacity string.

**Method.** Crate surface from docs.rs (`heapless 0.9.4`); type sizes
measured with a scratch binary against this machine's 64-bit target;
every `SmallVec`/`CompactString`/fixed-array/`VecDeque` site in
`crates/` audited for (a) a proven bound, (b) overflow behaviour, (c)
measured allocation count on the path. Allocation counts are the
`mem-trace` audit's and the `leas-hotpath` gate's — no new profiling run
was needed, because the verdict turns on bounds and sizes, not on
unmeasured churn.

## 1. What heapless costs here

Heapless's stated purpose is environments with no allocator (embedded,
hard real-time): capacity is a type parameter, storage is inline,
`push` is truly O(1) and fallible (`Err` on overflow) instead of
amortised. Leas is the opposite environment — std everywhere, mimalloc
process-wide, and its allocation problem is *churn counts* on specific
paths (measured in the Dec 1 audit), never OOM. That mismatch prices
heapless's three costs at full value and its one benefit at near zero:

| type | `size_of` (measured) | incumbent | `size_of` |
|---|---:|---|---:|
| `heapless::Vec<u8, 17>` | 32 B | `SmallVec<[u8; 17]>` (`IpKey`) | 32 B |
| `heapless::String<32>` | 40 B | `String` / `CompactString` | 24 B |
| `heapless::String<253>` | 264 B | `CompactString` (spills > 24 B) | 24 B |
| `heapless::Vec<u8, 96>` | 104 B | `Vec<u8>` (reserved) | 24 B |
| `heapless::Vec<u8, 16480>` | 16 488 B | `Zeroizing<Vec<u8>>` | 24 B |
| `heapless::Deque<[u8; 100], 10000>` | 1 000 024 B | `VecDeque<LogLine>` | 24 B |

1. **Capacity is paid always.** A spillable type (`SmallVec`,
   `CompactString`) pays inline bytes only up to its small buffer and
   heap only past it. Heapless pays `N × size_of(T)` in every instance —
   in every struct field, every future, every clone — whether the
   instance holds one element or `N`.
2. **Overflow must be handled.** Every `push` gains an error path. Where
   overflow means "drop the excess" the excess is usually data the
   protocol cannot lose (packet queues, Vision frame pieces, mux
   batches); where it means "fail the parse" it turns feed junk that
   today parses into a rejection. Both need a product decision heapless
   does not make.
3. **No MSRV.** Heapless 0.9 states it has no minimum supported Rust
   version and may use newest-stable features in patch releases. Leas
   floats on stable process-wide (`stable-drift.yml` gate), and several
   leas crates are published — a no-MSRV transitive bump landing in a
   published crate's semver-minor is a real, if small, liability the
   zero-alloc gain must beat. (Precedent: the 2026-09-18 hardening sweep
   deliberately removed `heapless 0.7`/`atomic-polyfill` by disabling
   postcard's `heapless-cas` feature because no heapless type was used —
  `docs/reference/crypto-dependencies.md`. 0.9.4 in today's tree arrives
  via smoltcp (`[dependencies.heapless] version = "0.9"`, non-optional;
  smoltcp's `defmt` feature merely adds `heapless/defmt` logging),
  for the WireGuard stack.)

The project has also already rejected the milder version of this trade
once, on measurement: `ConnMeta` keeps `Vec<IpAddr>` because the
`SmallVec` form measured +120 B per future against one resolve-time
allocation (`docs/architecture/history/roadmap.md`). Heapless is that
trade with the spill removed — strictly worse on the same axis.

## 2. Site-by-site audit

"Bound" means a bound provable from the code/spec, not observed on
today's feeds.

| site | bound proven? | incumbent & its steady-state allocations | heapless effect | verdict |
|---|---|---|---|---|
| `DisplayRowData` cells (`crates/leas/src/ui/profiles.rs:150`) — 16 `String` fields + `panel_ips` | No — host, test-problem labels, panel text are unbounded; only port/flag glyphs are short | Resident reuse since 2026-12-02: rebuild writes into the cached `Rc<Vec<DisplayRowData>>` with `clear()` + `write!`, capacities kept (`profiles.rs:1531`); steady-state allocs ≈ 0 except cell growth | `String<32>` is 40 B vs 24 B × 16 cells (+256 B/row, copied whole on `resize_with`/clone), and still overflows/mis-truncates on a long host. `CompactString` cells (the spillable version of the same idea) were already evaluated and rejected as D4 in the 2026-12-02 spec — it would not remove the formatting temporaries | **Reject** |
| `FmtBuf<N>` (`crates/leas/src/ui/mod.rs:50`) | By construction ≤ N, truncating | Hand-rolled `[u8; N]` stack buffer — already the heapless-equivalent, with truncate-at-char-boundary semantics | `heapless::String<N>` adds UTF-8 validation per push and fallible writes for identical storage | **Reject** — incumbent is heapless, minus the crate |
| `HeaderFirst::pending` (`crates/leas-native/src/protocol/first_flight.rs:45`) + `HEADER_RESERVE = 96` (`protocol/vless/header.rs:82`) | Header ≤ 96 B proven; pending = header + first payload, spliced up to `FIRST_PAYLOAD_MAX` = 16 KiB | `Zeroizing<Vec<u8>>` reserved to 96 B: one allocation per connect, then reused/zeroized. `leas-hotpath` gates the header row at exactly that one alloc, peel/seal/open at zero | `Vec<u8, 16480>` = 16 488 B inline in every tunneled stream future, zero-initialised per connect to save the one gated allocation | **Reject** |
| `encode_request` (`protocol/vless/header.rs:70`) | ≤ ~56 B (32 + 18-byte addon budget, IPv6) | `Vec::with_capacity(32 + addons)` — 1 alloc, hotpath-gated; the TCP path's real consumer is `HeaderFirst` above, which builds into its reserved buffer instead | `Vec<u8, 96>` return-by-value: 104 B copied per call to save 1 alloc on a path already bypassed where it matters | **Reject** |
| `IpKey = SmallVec<[u8; 17]>` (`crates/leas-db/src/endpoint_ip.rs:51`) | **Yes** — family byte + ≤ 16 octets, by construction | Inline always; the spill branch is unreachable, so bulk writers already pay **0 allocations** | `heapless::Vec<u8, 17>` measures the identical 32 B. The only site where heapless is exactly neutral — and neutrality is not a reason to add an edge to `leas-db` | **Reject (neutral)**. If the 32 B ever mattered, `[u8; 17]` + len beats both |
| `encode_addr` (`crates/leas-native/src/addr.rs:82`) | Yes ≤ 259 B (domain byte-length checked) | `Vec::with_capacity(8)` | Would save 1 alloc/call — but the function has **no production callers** (tests only; production uses `write_addr` into the header buffer) | **Reject** — dead surface, not a heapless candidate |
| `SnifferSnapshot.hosts: SmallVec<[HostStat; 16]>` (`telemetry.rs:223`, cap `HOST_TABLE_CAP` = 1000) | 16 is the inline size, not a bound — > 16 hosts is the common case | Spills to heap; snapshot is boxed in `CoreEvent` precisely to keep the variant small | `Vec<_, 1000>` ≈ 56 KB inline in every event | **Reject (catastrophic)** |
| `SmallVec<[_; 16]>` live-leg fold (`telemetry.rs:590`), `country_flags <4>` (`leas-proto/src/proto_spec/mod.rs:535`), identity entries `<8>` (`proto_spec/identity.rs:206`), permissive-JSON container stack `<8>` (`leas-config/src/permissive_json.rs:33`) | No — host count, remark flags, config fields, and JSON nesting depth are all feed/`remarks`-controlled | Spill = correct behaviour on adversarial input | Overflow = dropped hosts/flags, wrong identity, parse failure on deep-but-valid JSON | **Reject** |
| Vision `pieces: SmallVec<[&[u8]; 4]>`, `reshape()` (`protocol/vless/vision.rs:318, 944`) | No — min piece is 21 B, so a 16 KiB chunk legitimately yields ~780 pieces | Spill | Truncating at 4 corrupts the byte stream (`pad_chunk` would drop frame remainders) | **Reject (correctness)** |
| Relay `BufferPool` (`inbound/outbound.rs:250`) | Buffer sizes fixed (16 KiB / 64 KiB) | Pooled heap buffers, `POOL_CAP` 64/side ≈ 2 MiB bound, returned on `Drop`; steady-state relay allocates nothing | `Vec<u8, 65536>` per `RelayBuf` future in inflight tunnels — absurd | **Reject** — pooling already achieves the zero-alloc steady state |
| Mux `writer_loop` batch (`transport/mux.rs:842`) | Batch cap 16 KiB is a *soft* drain target; a single frame can exceed it and must go whole | `BytesMut`, cleared and reused; one syscall per burst | Fixed cap must either refuse oversized frames or split them against the framing | **Reject** |
| `SnifferState.samples: [RateSample; 60]` (`crates/leas/src/types.rs:232`) | Yes, 60 | Hand-rolled ring (`head`/`filled`) with O(1) `rates()` and `samples_iter()` | `HistoryBuf<RateSample, 60>` — same 960 B, zero allocs either way, worse accessors for the existing call sites | **Reject** — incumbent is optimal |
| Stability `Ring` (`crates/leas-linkstate/src/facts.rs:440`) | Yes, window 16 | `mask: u64` + `len: u8` (9 B); `successes()` is one `count_ones` | `HistoryBuf<bool, 16>` ≥ 17 B, allocation-free but strictly larger and slower on the hot query | **Reject** — bitmask strictly dominates |
| Gecko reassembler (`crates/leas-native/src/crypto/gecko.rs:184, 219`) | Yes — ≤ 8 chunks × ≤ 2048 B, ≤ 8 in flight | `[Vec<u8>; MAX_CHUNKS]` inside `[Entry; MAX_IN_FLIGHT]`: slots allocate once when warmed, then reuse | `Vec<u8, 2048>` × 8 × 8 ≈ 128 KiB inline in the socket struct | **Reject** |
| `VecDeque` queues: `log_cache` (`state.rs:226`), grpc/ws `queued: VecDeque<Bytes>`, WireGuard `staged`/`outbox`, anytls `write_queue`, KCP session queues | No hard bound — peer- and feed-driven | Grows; `log_cache` is a wholesale heed load, transport queues drain per poll | `Deque<N>` drops the tail on overflow: lost log lines, packets, or frames, silently | **Reject**. If a product cap is ever imposed on one of these, an explicit cap + drop policy on `VecDeque` states it better than a type parameter |
| QUIC TLS-config cache: `BoundedCache<_, 32>` (`transport/quic.rs:369`) | Yes, 32 (self-imposed) | `VecDeque` + `Arc<ClientConfig>` values; allocation happens once per distinct `(insecure, pin, ALPN)` | `IndexMap<_, 32>` inline in a `LazyLock` static is feasible — and saves nothing measurable: cache hits allocate 0 today, misses are dial-frequency | **Reject (marginal)** |
| `parse_share_url` / import models (`leas-config`, `leas-db`) — 13.5 M allocs/240 s import window, the largest app-owned count in the Dec 1 audit | No — URLs, remarks, hosts unbounded | Owned `ParsedProfile`/proto strings by design (they become DB rows) | `String<N>` cannot express unbounded input at any N; the ranked fix is borrowing the URL text through the parser and allocating once at the config boundary | **Reject heapless; keep the ranked refactor** |
| Geo matcher sets (`Vec<CompactString>`, millions of entries) | No | `CompactString` inline ≤ 24 B covers 88 % of a typical geosite | Inline fixed cap is meaningless at this cardinality | **Reject** |
| TLS/crypto fixed keys & shares (`[u8; 32]` etc. across `leas-tls`) | Yes | Plain arrays — the heapless-equivalent with no length field | `Vec<u8, 32>` adds a len + fallible API over an array | **Reject** |

## 3. The decision rule this audit leaves behind

A heapless proposal should have to pass all five, with the path's
allocation count measured (`just hotpath` for gated paths, `memtrace`
symbols otherwise):

1. **Bound proven from the spec/code**, not observed on current feeds.
2. **Overflow behaviour defined and safe** — dropping/truncating/excess
   refusal is acceptable product behaviour, stated.
3. **Size affordable**: `N × size_of(T)` is small against the containing
   struct/future, and the value is not cloned per row/event/frame.
4. **Nonzero measured allocations today** on that exact path.
5. **Inexpressible with incumbents** — a plain array + len, a bitmask,
   `FmtBuf`, `SmallVec`/`CompactString` spill, or a pooled/reserved
   `Vec` does not already get zero.

No audited site passes all five. `IpKey` passes 1–3 and 5's spirit but
fails 4 (zero allocations today). `encode_addr` passes 1–3 but fails 4
(no production callers). Everything else fails 1, 2, or 3 outright.

Where heapless *would* fit, if the project ever goes there: a genuinely
`no_std`/sans-I/O crate boundary (the WireGuard core and gecko codec are
sans-I/O today but std-free by hand), or a static table with a spec'd
cap whose overflow is a defined refusal — in `leas-native` only, where
the dependency edge is already paid by smoltcp. Neither exists today.

## 4. Reproduction

```sh
cargo tree -i heapless@0.9.4
# heapless 0.9.4 └── smoltcp 0.14.0 └── leas-native └── leas   (only path)

just hotpath   # header = 1 alloc, peel/seal/open/anytls-udp = 0 — the
               # paths heapless advocates usually cite are already gated

# type sizes in §1: scratch binary depending on heapless 0.9.4 +
# smallvec + compact_str, printing size_of for the table's types
# (String/CompactString 24 B; SmallVec<[u8;17]> == heapless Vec<u8,17>
# == 32 B; heapless String<32> = 40 B; Vec<u8,16480> = 16 488 B)
```

Counts cited: `docs/research/2026-12-01-allocation-frequency-audit.md`
(import window + connected session), `docs/research/2026-11-13-allocation-profile.md`
(boot/render path), `crates/leas-hotpath/src/main.rs` (gate rows).
No code was changed; no profiling run was made — the verdict rests on
bounds, sizes, and already-measured counts.
