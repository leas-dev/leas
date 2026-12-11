# 2026-12-09 — Client log + DB audit

Evidence read from the installed client on this host: the persisted LMDB log store
(`~/.config/leas/logs.lmdb`) dumped with
`cargo run -p leas-core --example dump_logs -- <store> /tmp/leas-export/logs-all.txt`,
and a live copy of `~/.config/leas/data.db` (+ WAL). Log span **2026-12-06 11:16 →
2026-12-09 11:22 UTC** (local +05, so 16:16 → 16:22), 161 988 entries. DB snapshot:
199.7 MB, `PRAGMA quick_check` = `ok`, 83 103 endpoints / 108 872 protocols /
172 680 `profile_stats` rows.

`dump_logs` prints UTC; every timestamp below is UTC. The app version logged is
`0.1.0` with `real_ping_concurrency=100`, `real_ping_retries=2`,
`real_ping_timeout=5s`, `dns_failure_defer_secs=15`, mux on (`muxcool`).

## Headline

1. **A selected upstream was dead for 19 hours and every proxied connection was
   routed through it.** 68 456 of 68 567 inbound legs in the window
   (2026-12-06 11:16 → 2026-12-07 06:59) died as `vless response header truncated
   (EOF)`, 24–31 ms after 1.9 KB was written and **0 bytes received**. The 70
   successful legs in that window all target RU/BY hosts, i.e. the direct route;
   no tunnel leg succeeded. The client has no failover and its logs never name the
   selected profile, so the outage cannot be attributed from the logs alone.
2. **Whole-feed Real Test numbers are dominated by dead public-feed links**, not by
   client faults: the largest batch planned 148 383 links, completed 32 probes, and
   retired 84 516 links as unreachable.
3. **DB write contention is the confirmed performance weakness.** Among statements
   slow enough to log (≥1 s exec / ≥250 ms checkout), pool checkout waited a
   median 1.5 s (max 7.6 s); exec ran 1.7 s median on 12-08 (max 12.6 s) and
   3.0 s median on 12-09 (max 158 s), and the worst read took **144 s**. 308
   statements failed at the busy ceiling and 27 write-behind flushes were
   re-staged; `staged-left=0` at the end, so no loss was observed, only delay.
4. Subscription fetches fail for `t.me` (272), `gitlab.com` (99) and
   `raw.githubusercontent.com` (47) — TLS-EOF / timeout / SOCKS-host-unreachable.
   Environmental; the import keeps stored rows. Not a client defect.
5. Every `403/409/500/530/421` stored error is a server/CDN answer. The two known
   error-classification defects from
   [`2026-11-20-real-test-response-analysis.md`](2026-11-20-real-test-response-analysis.md)
   are gone in this snapshot (0 `TLS error: I/O error: transport error` rows;
   `0x48` sits in `protocol/framing`), so the fixes landed.

## 1. The 19-hour proxied-traffic outage (confirmed, cause not attributable)

| Metric (window) | Count |
| --- | ---: |
| `accepted Tcp` legs | 68 567 |
| `closed … vless response header truncated (EOF)` | 68 456 (99.84 %) |
| `closed` with no error | 70 |

- The failure is uniform: `up≈1917 down=0`, 24–31 ms, every foreign destination
  (`zws2.web.telegram.org` 60 215, `music.youtube.com` 2 326, `github.com` 1 209,
  `web.telegram.org` 906, `co-merchandise.opera-api.com` 818, …).
- The 70 clean legs are `gitverse.ru`, `repo.yandex.ru`, `mirror.datacenter.by`,
  `ftp.mgts.by`, `ng-client.cryptopro.ru` — all RU/BY and matched by the shipped
  direct route (`geo.country=ru`, ruleset `default`). So the inbound, routing and
  relay worked while the tunnel leg did not.
- The window ends at a native-core reconnect / profile activation
  (`native server: mixed inbound listening` + `Connected [native]` at 06:59:21;
  there is no `startup: version` line, so the process did not restart). Normal
  closes resume immediately after. The outage therefore tracks the selected
  profile, not the process.
- **[INFERENCE]** the upstream accepted TCP and closed before sending a VLESS reply
  (dead server, quota, or a middlebox reset). Client-side mis-read is unlikely: the
  same error class is correctly typed `protocol/framing` in the DB and the same
  code path succeeds against other destinations after the reconnect.
- **Observability gap (confirmed):** no log line names the protocol/endpoint in
  use. `accepted Tcp`/`closed` carry only the destination. A 60 k-failure event is
  visible but not attributable.

## 2. Feed quality and probe batches

| Batch (UTC) | Links | Wall | ok | failed | Fail mix | Deferred (events) | Retired |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| 12-07 06:56 | 2 174 | 2.0 min | 67 | 1 934 | timeout 584, protocol 573, tls 341, transport 330 | 74 | 401 |
| 12-08 08:40 | 148 383 | 2 h 26 min | **32** | 136 637 | timeout 83 279, dial 34 553, tls 9 906, transport 6 636, protocol 1 974 | 63 755 | 84 516 |
| 12-08 09:00 | 26 283 | 19.8 min | 2 | 23 833 | timeout 11 083, transport 7 145, dial 1 928 | 4 089 | 8 363 |
| 12-09 09:47 | 21 474 | 8.5 min | 10 | 21 362 | dial 17 731, timeout 3 501 | 63 042 | 20 971 |

Stored verdicts agree: `error_stage` = dial 94 211, target 36 390, transport 30 410,
protocol 2 868; `error_cause` = timeout 95 221, io 35 380, status 15 313, alert
12 086. The public feeds carry mostly dead endpoints; the 0.02 % success rate is
the feed, not the client. Mass retirement is recoverable: unreachable links go to
Purgatory (`purgatory.ttl_days=7`), and no `staged-left` loss remains.

## 3. DB write contention (confirmed weakness)

`conn_timing` logs a checkout ≥ 250 ms and an exec ≥ 1 s
(`crates/leas-db/src/driver/conn_timing.rs:26-33`). Only the slow tail is logged,
so these are distributions **of the logged statements**, not of all statements.

| Day | exec lines | exec p50 | exec max | pool-wait lines |
| --- | ---: | ---: | ---: | ---: |
| 12-08 (batch 06:13–08:40) | 2 006 | 1 729 ms | 12 610 ms | 10 172 |
| 12-09 (import + batch) | 575 | 3 029 ms | **158 303 ms** | 155 |
| **span total** | **2 581** | | | **10 327** |

- Pool wait (all logged, both days): p50 1 508 ms, p95 6 127 ms, max 7 585 ms.
- Longest statements: `SELECT DISTINCT ls.endpoint_id FROM link_state ls JOIN
  profile_stats ps …` **143.9 s** (12-09 10:29); `SELECT protocols …` 44.8 s;
  `INSERT OR REPLACE INTO endpoint_rank_scope …` 38.1 s (import); `SELECT group_id,
  COUNT(*) FROM endpoint_groups GROUP BY group_id` 21.1 s.
- 2 273 `slow query` lines, **308** `query failed` (all `database is locked` /
  `snapshot is stale`), **27** `write-behind flush failed`, 11 resolution chunks
  failed (9 stale snapshot, 2 locked; 10 surface as event retries), 1
  `FOREIGN KEY` patch dropped (by design), 1 `clear name markers` failure.
- All flush failures fall in 12-09 09:41–11:22 and were re-staged; the final batch
  summary is `staged-left=0`. The resolution-chunk failures are the only build that
  reports "earlier chunks may have committed" — resolution stamps, not link
  verdicts.
- The >5 s outliers are the **known unresolved** item, not a new cause:
  `conn_timing`'s own module doc records the 2026-11-24 audit's 806 s/812 s
  statements against the 5 s busy ceiling, where "a long write transaction, a
  process-wide stall, and wall-clock inflation were all still open". The numbers
  here are fresh evidence that it persists; the writer-saturation reading below is
  **[INFERENCE]**, not an established cause.

Reading: the single serialized writer is saturated by whole-feed batches (≈136 k
results plus import/rank/purge work). Correctness holds (retry + re-stage), but a
144 s read and multi-second medians make the UI and probe pipeline wait. This is
the same class as F4 in the 2026-11-20 report; result loss is fixed, latency is not.

## 4. DNS resolution pressure (capacity, handled)

- 330 pool resolvers: 146 `ok`, **124 `slower than the 500-ms pool budget`**
  (`POOL_TIMEOUT` in `crates/leas-dns/src/lib.rs:45`), 54 `timed out`, 2 bad names,
  2 `no connections available`. Only 44 % of the shipped DNSCrypt/DoH list can
  answer within the pool budget from this network.
- Enrichment warnings: 3 316 hosts waited past the 5 s queue budget on 12-08 10:29
  and 2 082 on 12-09 10:30 (`DNS_QUEUE_WAIT` 5 s, `DNS_REPORT_BUDGET` 13 s,
  `MIN_DNS_DEFER_SECS` 15 s — `crates/leas/src/ops/enrich.rs:53-75`,
  `crates/leas/src/ops/scheduler.rs:149`).
- The 148 k batch counted `deferred=63 755` dispatch events, but only 39 halves were
  ever booked unprobed ("stayed DNS-deferred past 15 s"). Starved lookups release
  waiters with no `mark_dns_failure` and no `resolved_at` stamp, as designed.
- Enrichment failure classes: 543 `DNS error: Server Failure`, 506 `request timed
  out`, 383 `403 Forbidden` from a DoH endpoint, 58 `429 Too Many Requests`.

This is congestion from a blocked/slow resolver set, not a correctness defect. It
does mean a feed-wide test spends most of its wall time queued behind DNS when the
resolver pool is this degraded.

## 5. Subscription fetches (environmental)

418 `error`-level lines in the whole log, all from subscription import:
272 `t.me` (VlessConfig/PrivateVPNs), 99 `gitlab.com`, 47
`raw.githubusercontent.com`. Causes: `tls handshake eof` (123), `operation timed
out` (5), `SOCKS error: host unreachable` (13, the source is set to use the local
SOCKS proxy while the tunnel was dead), `connection error / timed out` (4), peer
close without `close_notify` (1). The pipeline behaves as documented: one line per
six-hourly failure, stored rows kept, import marked `INCOMPLETE`. Not a defect;
the sources are simply unreachable from this network without a working tunnel.

## 6. Server/CDN status rejections (not client defects without an oracle A/B)

| Stored error | Rows | Reading |
| --- | ---: | --- |
| `ws: HTTP error: 409 Conflict` | 4 436 | server/CDN refusal; `host`/path pair is feed-provided |
| `ws: HTTP error: 403 Forbidden` | 3 231 | same |
| `ws: HTTP error: 500` | 2 038 | same |
| `ws: HTTP error: 530` | 1 568 | Cloudflare origin-down |
| `xhttp download GET: expected 200, got 421` | 501 | pre-11-24 rows; current code sends an absolute URI for h2 (`crates/leas-native/src/transport/xhttp.rs:313-321`), so re-test before calling it live |
| `ws: HTTP error: 404` | 1 132 | wrong path on the server |
| `invalid or unsupported config: ws request … invalid uri character` | 786 | **already purged** `config_invalid`; the config's transport `host` carries CJK/spam bytes and the ingest gate refuses those bytes (`crates/leas-proto/src/proto_spec/mod.rs:120-155`). The row text is the pre-purge probe error, not a current dial |

`updated_at`/`last_seen_at` are re-stamped by import (`LinkGroups::SEEN`), so a
recent timestamp does **not** prove the probe ran after a fix. The 421 class in
particular predates the h2-authority fix; no oracle A/B was run here.

## 7. Classes confirmed fixed since 2026-11-20

- WS early-data type loss: **0** rows match `TLS error: I/O error: transport
  error`; the wrapper now keeps the concrete error (`io::Error::other`,
  `crates/leas-native/src/transport/ws.rs:158-224`).
- VLESS "not a VLESS response header": 669 rows are `protocol/framing`, 13
  pair-less (fast path), so the split F2 described is closed for the real path.
- DNS starvation is 3 316 hosts (was 46 006) with the semaphore sized from
  `real_ping_concurrency` (100).
- 58 rows are `not testable by the native engine: shadowsocks method …` and 12 more
  capability rows — the expected `[n-a]` class, not error text.

## 8. Recommendations (ranked)

| # | Priority | Change | Evidence |
| --- | --- | --- | --- |
| 1 | P1 | Log the selected protocol/endpoint (id + transport + server host) on the first `accepted Tcp` of a session, or a session-start line. Without it a 60 k-failure outage cannot be attributed | §1: 68 456 identical closes, no profile in any line |
| 2 | P1 | Surface a selected-link health verdict: after N consecutive `protocol/framing` tunnel-header failures, warn once and offer/perform failover to the best Real-Test link | §1: 19 h of zero proxied traffic, no user-visible verdict |
| 3 | P1 | Reduce writer saturation during whole-feed tests: keep batches paged/bounded, and keep the long sweeps (`link_state JOIN profile_stats`, `endpoint_rank_scope` rebuild, `endpoint_groups` count) off the batch's write window or chunk them | §3: 144 s read, p50 1.5 s checkout, 308 busy failures |
| 4 | P2 | Re-rank the resolver pool by measured latency, or consider a larger `POOL_TIMEOUT` for the enrich path; 44 % usable is the floor of the current DNS throughput | §4: 124/330 too slow, 3 316 starved |
| 5 | P2 | Remove or proxy the unreachable subscription sources; `t.me` and `raw.githubusercontent.com` fail every cycle here | §5: 418 consecutive fetch failures |
| 6 | P3 | Add `probed_at` distinct from the import-restamped `last_seen_at` (or stop stamping on import) so reports can separate "seen" from "tested" | carried over from F3; §6 timestamps |

## 9. Limits

- The log store is lossy: DEBUG/TRACE and structured fields are dropped; per-link
  probe lines are intentionally not logged. Counts are lower bounds.
- `last_seen_at` and `updated_at` are moved by import, not proof of a probe.
- The app logged two `startup: version` lines (12-08 06:13 and 12-09 09:36) and 31
  `Connected [native]` events; the log itself starts mid-session on 12-06. The
  12-08 session predates the 12-09 commits (`d2f93667`, `cc381a46`), so its
  numbers describe the older binary.
- The DB copy was taken live (WAL included) at 11:25 UTC; the last minutes of logs
  and writes are not covered. `quick_check` = ok.
- No pinned-core oracle A/B was run for the 403/409/500/530/421 classes; they are
  reported as stored evidence, not as client bugs.

## Reproduction

```text
cargo run -p leas-core --example dump_logs -- ~/.config/leas/logs.lmdb /tmp/leas-export/logs-all.txt
cp ~/.config/leas/data.db* /tmp/leas-export/        # live app holds the file
python3 - <<'EOF'                                    # read-only on the copy
import sqlite3
c=sqlite3.connect('file:/tmp/leas-export/data.db?mode=ro',uri=True)
print(list(c.execute("select coalesce(error_stage,'-'),coalesce(error_cause,'-'),count(*) from profile_stats group by 1,2 order by 3 desc")))
EOF
grep -c "vless response header truncated" /tmp/leas-export/logs-all.txt
```
