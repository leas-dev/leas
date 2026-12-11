# Allocation-frequency audit — where the client allocates most, and what was reduced

**Question.** Which call sites allocate most often in a running leas client, and
which of them can be reduced without changing behaviour?

**Method.** `mem-trace` (`--features mem-trace`, System allocator, so counts are
allocator-independent) with `LEAS_MEM_TRACE_ROWS=symbol`; the `total #` column
of a tick is the cumulative allocation count since process start, so the last
tick of a run is that run's count. Release inlining collapses many frames into
their caller's symbol, so a row like `import_export::parse_share_url` includes
the inlined callees; `<untraced>` is what has no workspace frame (turso, std).
Three workloads on a copy of the real 172 448-link DB: idle with pinned groups
(70 s), a connected session (330 s), and a full feed import (240 s, same base DB
and the same 10 groups in both arms).

Artifacts: `target/mem-trace/{idle-full,traffic,imp-before,imp-after}`.

## 1. Steady state — a connected session is the frequent allocator

330 s connected, 1 401 062 allocations (≈ 4.2 k/s):

| symbol | allocs | total B |
|---|---:|---:|
| `<untraced>` (engine) | 335 132 | 83 773 012 |
| `ui::profiles::build_display_rows` | **711 761** | 147 225 915 |
| `ops::profiles::load_profiles_rows` | 57 127 | 17 613 620 |
| `ui::run` | 23 709 | 6 666 746 |
| `run_app` | 8 209 | 1 647 195 |
| `format_ts` | 4 467 | 174 948 |

The display-row cache is keyed on the async dirty bits, so any stats update
forces a full rebuild; with ~10–15 `String` cells per visible row that is
~2.2 k allocations/s while a session is active — the leader between imports.
`build_display_rows` retains only 1 670 live rows (325 KB): this is churn, not
footprint.

Idle, pinned groups (70 s, 443 953 allocations): `<untraced>` 298 328,
`ui::run` 26 224, `load_profiles_rows` 57 127 (one page load), `run_app` 8 209,
`build_display_rows` 19 064.

## 2. Import — the volume leader over a long session

A 240 s update-all on one base DB, two arms (before/after the fixes below),
identical durations:

| symbol | before | after | Δ |
|---|---:|---:|---:|
| **total** | **76 968 029** | **68 875 435** | **−8 092 594 (−10.5 %)** |
| `<untraced>` (engine) | 42 273 430 | 42 296 324 | +23 k (noise) |
| `import_export::parse_share_url` | 13 491 766 | 13 497 089 | +5 k (same) |
| `endpoint_rank::as_text` | 5 174 881 | **0** | −5.17 M |
| `state::protocol_from_parsed` | 3 305 971 | 2 883 047 | −423 k |
| `endpoint_rank::weight_from_discriminators` | 2 338 002 | **0** | −2.34 M |
| `state::endpoint_from_essentials` | 1 759 534 | 1 759 836 | same |
| `import_export::validate_host` | 1 729 932 | 1 730 385 | same |
| `stream_import::parse_batch` | 867 811 | 868 950 | same |
| `subscription::subscription_url_split_into` | 858 522 | 858 907 | same |
| `stream_import::flush_import` / `run_streaming_import` | 821 732 | 851 690 | same |
| `driver::value::to_turso` | 797 173 | 764 636 | same |
| `ops::profiles::load_profiles_rows` | 677 772 | 683 046 | same |
| `import_export::percent_decode` | 452 048 | 452 454 | same |
| `endpoint_rank::refresh` | (merged into `as_text`) | 378 787 | — |
| `database::typed_text` | 395 021 | 218 596 | −176 k |

The two fixes remove 7.51 M allocations by construction (the symbols vanish);
the rest of the delta is the inlined kind parsers now folded differently into
`protocol_from_parsed`. Engine work is unchanged to within 0.05 %, so the
comparison is not confounded by feed or DB drift.

## 3. Fixes landed

### 3.1 `endpoint_rank::refresh` borrowed its text cells — `as_text`

`crates/leas-db/src/endpoint_rank.rs`: `as_text(&Value) -> Option<String>`
cloned the cell on every call. The refresh statement joins five discriminator
columns per link row (`error_kind`, `transport_type`, `security_type`, SNI, fp)
and the results are only parsed into `RankLink` (a `Copy` struct) — the clones
were pure waste, and `refresh` runs after **every write-behind flush**, not just
imports. `as_text` now returns `Option<&str>`; the endpoint loader owns its two
strings at the one place that must retain them.

Measured: `as_text` 5 174 881 → 0 allocations per 240 s import window.

### 3.2 Allocation-free transport/security label parsers

`crates/leas-proto/src/proto_spec/kinds.rs`: `TransportType::from_db_label`,
`TransportType::from_str` and `SecurityType::from_str` matched on
`to_ascii_lowercase()`, which allocates even when the input is already lowercase
(the normal case for rows this client wrote). They now compare with
`eq_ignore_ascii_case`, accepting exactly the same spellings, case-insensitively.

Measured: `weight_from_discriminators` 2 338 002 → 0 and
`protocol_from_parsed` 3 305 971 → 2 883 047 per import window (the inlined
`FromStr` calls were previously attributed to the caller).

## 4. What remains, ranked

| site | count / window | why it is still there | candidate |
|---|---:|---|---|
| `parse_share_url` | 13.5 M / 240 s | every share URL becomes owned `ParsedProfile`/proto strings (~78 allocs/URL) | borrow the URL text through the parser, allocate once at the config boundary — a multi-crate refactor, not a one-liner |
| `<untraced>` engine | 42.3 M / 240 s | turso statement values + records for the bulk writes and reads | fewer statements/larger chunks; not reachable from application code |
| `build_display_rows` | 711 761 / 330 s connected | ~10–15 `String` cells rebuilt per visible row on each dirty tick | `CompactString` cells (≤24 B inline, already a `leas` dependency) or in-place `String` reuse on rebuild |
| `endpoint_from_essentials` / `protocol_from_parsed` | 1.76 M / 2.88 M | owned endpoint and protocol models at the DB boundary | structural; needs an owned model by definition |
| `validate_host`, `parse_batch`, `subscription_url_split_into`, `to_turso`, `percent_decode` | 0.45–1.73 M each | parsing/validation of each URL; own the result by design | lower value than the two landed fixes |

## 5. Reproduction

```sh
# base DB copy (never point tursodb at the live files)
mkdir -p /tmp/imp-b/.config && cp -a <db-copy> /tmp/imp-b/.config/leas
# pin the ports, then force a due refresh
~/.turso/tursodb /tmp/imp-b/.config/leas/data.db \
  "update groups set last_refreshed=0;"
cargo build --release -p leas --features mem-trace --target-dir target-mt
env -u MIMALLOC_ALLOW_THP HOME=/tmp/imp-b \
  LEAS_MEM_TRACE_DIR=$PWD/target/mem-trace/imp-after \
  LEAS_MEM_TRACE_INTERVAL_SECS=10 LEAS_MEM_TRACE_FOLD=live \
  LEAS_MEM_TRACE_ROWS=symbol DELAY=240 KEYS="DOWN:3,g:2,u:200" \
  python3 mem-audit/pty_run.py $PWD/target-mt/release/leas
# compare the 240 s ticks: totals line + the symbol table sorted by total #
```

Gates: `cargo nextest run -p leas-db endpoint_rank` (48/48),
`cargo nextest run -p leas-proto kinds` (11/11), workspace clippy, `cargo fmt
--check`.
