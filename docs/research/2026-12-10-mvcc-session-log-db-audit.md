# 2026-12-10 — Long-session log + DB audit (the MVCC claim)

Evidence: the installed client's LMDB log store
(`~/.config/leas/logs.lmdb`, 44 222 entries, 2026-12-07 07:13 → 2026-12-10
07:14 UTC) and a copy of `~/.config/leas/data.db` + `-wal` + `-shm` taken at
12:15 UTC, after the process disconnected at 12:14 UTC. `dump_logs` prints UTC;
the host is local +05, so the captured session runs 2026-12-09 14:36 → 2026-12-10
12:14 local.

DB copy: 209 387 520 bytes (`data.db`), 2 191 872 (`-wal`), 32 768 (`-shm`);
`PRAGMA quick_check` = `ok`. 172 512 `profile_stats`, 83 063 endpoints,
108 891 protocols, 83 063 `endpoint_rank` rows.

## Headline

1. **The session was not MVCC.** The file is WAL: `PRAGMA journal_mode` =
   `wal`, and the SQLite header's read-version byte (offset 19) is `0x02`.
   `should_use_mvcc` refuses to convert an existing WAL file and logs
   `existing WAL database stays in WAL mode`; that line appears nowhere in the
   captured logs. The only MVCC switch is `LEAS_TURSO_CONCURRENT_WRITES`, and
   it can only select MVCC for a **fresh** file. There is no MVCC run to audit.
2. **The run predates the 2026-12-09 write-contention fixes.** Startup is
   2026-12-09 09:36:53 UTC; commit `dcf00e3c` (deferred rank refresh, write
   gate, import `DO NOTHING`, reband `EXISTS`, checkpoint split) is 19:07:48
   UTC, ~9 h 31 min later. The process ran until 07:14:26 UTC on 12-10; the
   last `startup:` line is 12-09 09:36:53, there is no later one, and the only
   12-10 `core::process` lines are the shutdown.
   Therefore every lock/slow-query number below is a **pre-fix baseline**, not
   evidence about the new write path.
3. **The 12-10 error rows are import restamps, not probe results.**
   1 018 `profile_stats` rows were written with a 12-10 `updated_at`; 850 carry
   `error=1`. The split is 305 `updated_at = last_seen_at` and 545 within 60 s,
   with zero older than 60 s; no Real Test batch and no `job_scheduler` task ran
   on 12-10. The binary's import conflict action was still `DO UPDATE SET
   last_seen_at, updated_at` (the pre-fix `LINK_SOURCE_CONFLICT_SQL`), so the
   05:18:45 subscription import re-stamped old rows and old error text.
   `updated_at` cannot date an error in this run.
4. **The selected upstream was still dead.** On 12-10, 793 inbound legs closed,
   744 with an error, 743 as `vless response header truncated (EOF)`; the
   subscription fetches that route through the live tunnel fail the same way.
   This is the same failure class the 2026-12-09 audit found over 19 hours, and
   the client still has no failover or profile id in those log lines.
5. **The 12-09 probe funnel is dominated by dead public-feed links.** The
   14:03 batch planned 110 933 links, completed 5 probes, failed 100 844, and
   retired 55 656 as unreachable. Across the nine 12-09 batches: 133 305 links,
   21 `auth=ok`, 122 785 failed.
6. **One confirmed protocol-semantics defect: Hysteria2 `pinSHA256`.** Six live
   rows fail `TLS error: pinSHA256 must decode to 32 bytes`. The reference
   (Hysteria `app/cmd/client.go`) normalizes the pin as **hex of the certificate
   DER SHA-256** and compares it to the end-entity certificate; this client
   parses it as **base64 SPKI** and the QUIC dial decodes it as such. A feed's
   valid hex pin is therefore undialable, and the capability gate does not
   refuse it.
7. **One still-open error-classification defect: Linux DNS failures.** 17 615
   recent rows say `failed to lookup address information`; zero have
   `error_cause='nxdomain'`. `getaddrinfo` on this host returns
   `ErrorKind::Uncategorized` with `raw_os_error=None`; `classify_io_failure`
   only falls back to text when the kind is `None`, so these book as
   `dial/io` **soft** and can consume real-probe slots.
8. **The repeated HTTP statuses are server answers, not client handshake
   bugs.** Pinned Xray 26.11.9 (checksum-verified) reproduces the same
   `421 Misdirected Request` on an xhttp row and `409 Conflict` on a VMess WS
   row extracted from this DB. The 403/409/410 rows are CDN/proxy policy; the
   purge policy treats them as `transport_rejected`.
9. **DB contention is still severe in this old binary.** 4 523 logged statements
   took >1 s, max **178 977 ms** (the reband `SELECT DISTINCT link_state ⋈
   profile_stats`); 1 731 statements failed with `database is locked`, 2 414
   lock/serialization warnings, 31 write-behind flush failures. All occur on
   12-08/09; none on 12-10. The fix has no live evidence yet.

## 1. Capture, mode and timeline

| Item | Value |
| --- | --- |
| DB journal mode | `wal` (header byte 19 = `0x02`) |
| `PRAGMA quick_check` | `ok` |
| MVCC opt-in line in logs | none |
| `startup:` line | `version=0.1.0 page=200 tcp-timeout=5s real-timeout=5s real-retries=2 real-concurrency=100 dedup-endpoints=true error-ttl=None` |
| Startup | 2026-12-09 09:36:53 UTC |
| Last log | 2026-12-10 07:14:26 UTC (`Disconnected`) |
| Fix commit | `dcf00e3c` 2026-12-09 19:07:48 UTC |
| `target/debug/leas` mtime | 2026-12-09 19:02:56 UTC (build after startup; process not restarted) |
| Release binary mtime | 2026-12-09 11:51 UTC |

`should_use_mvcc` (`crates/leas-db/src/database.rs:252-263`) returns WAL for a
file whose journal byte is 2 and warns only when MVCC was requested. The log
contains no such warning, so the environment did not reach this process (or the
request was never made). The code cannot convert the existing file in place;
an MVCC trial needs a fresh path.

There is also documentation/code drift on the switch name. The specs and ADR
still say `XRAY_TUI_TURSO_CONCURRENT_WRITES=1`
(`docs/aegis/specs/2026-09-24-turso-mvcc-rollout-design.md`,
`docs/aegis/plans/2026-09-24-turso-mvcc-production-rollout.md`,
`docs/aegis/adr/0012-owned-turso-driver-and-migrations.md`,
`docs/aegis/INDEX.md`), while `Database::open` reads only
`LEAS_TURSO_CONCURRENT_WRITES` (`database.rs:233`) and
`docs/reference/database.md` uses the new name. An operator following the older
docs cannot select MVCC even on a fresh file. Update the docs (or accept the
legacy name as an alias) in the same change as the fresh-file instruction.

## 2. What the "new" 12-10 rows are

- 12-10 has 1 018 `profile_stats` writes: 850 `error=1`, 168 not-error.
- 839 error rows carry a typed `(stage, cause)` pair; 11 are NULL-pair legacy
  text.
- The timestamps confirm the import arm. The pre-fix conflict write sets
  `last_seen_at = excluded.last_seen_at` and `updated_at = excluded.updated_at`;
  `last_seen_at` is the parse-time clock and `updated_at` is the transaction
  clock, so an import restamp shows a 1–60 s gap, not equality. On 12-10 the
  850 errors split 305 `updated_at = last_seen_at` and 545 in the 1–60 s bucket;
  **zero** are older than 60 s. Probe patches carry a row's older `last_seen_at`
  (a failure never approves), so the 1–60 s arm is the import, not a probe.
- There is **no** `batch summary:`, no `job_scheduler` task, and no
  `tui::ops::ping` line on 12-10; the 545 rows in the 1–60 s bucket were
  written by the 05:18:45 subscription import (`868 links stored`), not a
  Real Test batch.
- The pre-fix import conflict SQL was
  `ON CONFLICT(protocol_id, endpoint_id) DO UPDATE SET last_seen_at =
  excluded.last_seen_at, updated_at = excluded.updated_at`
  (`git show dcf00e3c^:crates/leas-db/src/database.rs:963-964`). A successful
  subscription refresh therefore re-stamps every existing row, including its
  old error text and old pair.

Consequence: a SQL filter `updated_at >= <today>` returns subscription traffic,
not probe authorship, on 12-10. The probe-authored rows for this session are
the typed rows written during the 12-09 batches. `updated_at > last_seen_at` is
not by itself a probe test for imports, because the flush is seconds after the
parse; the discriminator is a gap larger than the flush window plus a matching
batch/scheduler line.

## 3. The 12-09 probe run

| Batch (UTC) | Links | ok | failed | retired-unreachable | deferred | flushes | staged-left |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 09:47:56 | 21 474 | 10 | 21 362 | 20 971 | 63 042 | 202 | 1 |
| 14:03:15 | 110 933 | 5 | 100 844 | 55 656 | 18 438 | 1 297 | 1 |

The 14:03 batch alone: plan 7 574 484 ms, wall 7 613 069 ms (~2 h 07 min),
failure mix `timeout=70 520 dial=13 958 tls=9 246 reality=81 transport=5 581
protocol=1 450 io=8`; groups dropped 10 084, released 11 157.

DB view of the recent window (typed rows and legacy restamps together):

| Stage | Rows | `auth=3` n/a | `auth=4` unknown | `auth=1` ok | `auth` NULL |
| --- | ---: | ---: | ---: | ---: | ---: |
| dial | 84 115 | 84 115 | 0 | 0 | 0 |
| target | 30 696 | 877 | 29 818 | 1 | 0 |
| transport | 28 580 | 1 186 | 27 330 | 64 | 0 |
| protocol | 1 609 | 91 | 1 420 | 0 | 98 |
| (stage NULL) | 5 442 | 700 | 4 737 | 0 | 5 |
| **total** | **150 442** | **86 969** | **63 305** | **65** | **103** |

`latency_auth`: 1 = 81, 2 = **0**, 3 = 86 970, 4 = 63 305, NULL = 410
(the stage table above covers the 150 442 error rows; the extra `auth=1`/NULL
rows are non-error rows).

`auth=3` is “no protocol phase ran” (transport-stage failure); `auth=4` is
“protocol phase ran, ack not observed”. The split is expected, not a skew, but
it means the flat error count hides whether the tunnel ever came up.

## 4. Suspicious statistics

| Observation | Count | Reading |
| --- | ---: | --- |
| `latency_auth=2` anywhere in the window | 0 | The Failed state is never persisted. There are 3 `credential_rejected` purges in the whole DB; the one recent row now carries a fast `dial/timeout` marker and `auth=3`. Either credential evidence does not set the ack, or a later fast result overwrites it. Do not use `auth=2` as a count of credential rejects. |
| error rows with `auth=1` (Ok) | 65 | Target-stage failure after the server accepted the config — the `[dest]` case. The UI must not render these as plain success. |
| error rows with `speed_bps > 0` | 140 | Stale speed metric beside a newer failure; speed is an independent fact, not proof the tunnel is alive now. |
| error rows with `latency_real_delay` | 203 | Stale real measurement; same rule. |
| error rows with `latency_fast_delay` | ~65 000 | Transport span survived a later failure; intended. |
| error rows with a stability sample | 145 684 / 150 442 | 97 % have `stab_len > 0`, average 11.07 / 16. Only confirmed failures sample; 145 k zero samples drive the feed-wide band down. 17 of 324 non-error rows sampled. |
| `endpoint_rank.rank_alive = 0` | 82 983 / 83 063 | Only 20 endpoints alive. Bands are 1: 69 782, 2: 13 261, 0: 20. This is feed mortality after the sweep, not necessarily a rank bug; it also means a band-based UI can look populated while almost nothing is alive. |
| `link_state` domain 0 state 4 | 110 830 | The tunnel-domain state dominates; domain 1 state 4 with `purged=1` is 24 431. Treat these as derived cache, not source of truth. |
| Error rows with NULL stage/cause | 5 442 | 5 431 on 12-09, 11 on 12-10. Includes old pre-schema text re-stamped and soft failures. A NULL pair on a recent `updated_at` is not proof the current writer dropped the pair. |
| Rows updated 12-10 with `error=1` | 850 | Zero batches. Import re-stamp; do not read as a 12-10 probe result. |
| `error-ttl=None` at startup | — | No TTL. A transient marker persists until the next real result; old text is easy to mistake for a live failure. |
| `deferred=` in the batch summary | 63 042 / 18 438 | Per-dispatch event counter, not unprobed links. The honest unprobed counter is the 39 `booked unprobed` warn lines. |
| `staged-left=1` after a batch | 5 batches | A batch ends with one window not yet flushed; write-behind re-stages on failure. No final loss was observed, but the invariant is “eventually flushed”, not “flushed at BatchEnded”. |
| DNS resolver pool | 184 / 328 enabled resolvers in error; 146 ok with avg 298 ms, max 499 ms | 124 “slower than the 500-ms pool budget”, 54 timed out, 4 `bad server name "host:443"`. The budget is nearly consumed by the median healthy resolver. |
| Slow statements | 4 523 >1 s, max 178 977 ms | Pre-fix contention, see §6. |

## 5. Per-protocol correctness

Recent rows by wire shape (`error` / `auth=1`):

| proto | transport | security | rows | error | ok |
| --- | --- | --- | ---: | ---: | ---: |
| vless | ws | tls | 40 850 | 40 791 | 1 |
| vless | tcp | reality | 36 696 | 36 559 | 14 |
| vless | ws | none | 20 567 | 20 566 | 1 |
| vless | tcp | none | 12 401 | 12 392 | 0 |
| vless | grpc | reality | 6 711 | 6 689 | 0 |
| vless | grpc | tls | 4 988 | 4 980 | 0 |
| vless | x_http | tls | 4 804 | 4 765 | 2 |
| vless | tcp | tls | 3 870 | 3 847 | 61 |
| vless | grpc | none | 3 370 | 3 370 | 0 |
| vless | x_http | reality | 3 058 | 3 048 | 1 |
| vless | x_http | none | 2 665 | 2 665 | 0 |
| vless | http_upgrade | none | 2 376 | 2 376 | 0 |
| vmess | ws | none | 1 877 | 1 876 | 0 |
| shadowsocks | tcp | none | 1 663 | 1 655 | 0 |
| vmess | ws | tls | 1 265 | 1 264 | 0 |
| trojan | ws | tls | 1 252 | 1 252 | 0 |
| trojan | tcp | tls | 1 251 | 1 250 | 0 |
| shadowsocks2022 | tcp | none | 177 | 176 | 1 |
| hysteria2 | quic | tls | 157 | 154 | 0 |

The `ok` column is `latency_auth=1`, not batch success: 65 of the 81 `auth=1`
rows also carry an error (`target` stage). The two numbers answer different
questions.

### 5.1 VLESS WS/TLS and the status classes

40 791 failures. Stage split: 12 239 dial, 11 151 transport, 15 616 target,
95 protocol. Text families:

| Text | Count |
| --- | ---: |
| `transport error: ws: HTTP error: 409 Conflict` | 2 677 |
| `transport error: ws: HTTP error: 500 Internal Server Error` | 1 979 |
| `transport error: ws: HTTP error: 403 Forbidden` | 1 882 |
| `transport error: ws: HTTP error: 530 <unknown status code>` | 1 147 |
| `transport error: ws: HTTP error: 404 Not Found` | 906 |
| `transport error: ws: HTTP error: 503 Service Unavailable` | 742 |
| `transport error: ws: HTTP error: 412 Precondition Failed` | 353 |
| `transport error: ws: HTTP error: 410 Gone` | 244 |
| `TLS error: handshake error: alert: 2 40` | 4 633 (all transports 6 961) |
| `ws: WebSocket protocol error: httparse error: invalid HTTP version` | 511 |

The statuses are answers from the CDN/origin to the exact request. The two
A/B checks below reproduce them with the pinned core. The `alert 2 40`
(`handshake_failure`) rows are the server refusing the ClientHello (SNI/config
mismatch or blocking), not a local framing error.

### 5.2 xhttp: 421 survives the absolute-URI fix

xhttp has 4 765 recent failures; 551 rows in the window carry a 421 (the
`vless x_http` class is 437). The stored row's config was extracted and dialed
with **Xray 26.11.9** (the pinned version, SHA-256 verified):

```
xhttpSettings: host s*****.cdn.ngenix.net, path /api/v2/metrics/collect/, mode packet-up
target address: 195.208.x.x:443
Xray log: transport/internet/splithttp: unexpected status 421
```

The same 421 on the same row means the CDN, not the leas h2 request builder,
is rejecting the authority. This confirms the 2026-11-24 absolute-URI fix is
necessary but not sufficient; the remaining rows are stale feed/CDN state.

### 5.3 VMess WS 409 and HTTPUpgrade 409

A VMess WS row (`104.16.x.x:80`, host `ssrsub.<redacted>`, path
`/api/v3/download.getFile`) was dialed with pinned Xray 26.11.9:

```
transport/internet/websocket: failed to dial to
(ws://104.16.x.x/api/v3/download.getFile): 409 Conflict
```

The client's `409 Conflict` is the server's answer. An HTTPUpgrade sample
(`aza…<redacted>`, port 2095) was tested with the installed Xray 26.3.27:
it also fails (unrecognized reply); pinned 26.11.9 refuses VLESS-without-TLS at
config load, which is a policy difference, not a handshake result.

### 5.4 REALITY fallback and VLESS framing

- `REALITY: received real certificate` — 1 959 rows across transports. The
  decoded sample config has a valid `pbk`, `sid`, `sni`, `fp` and
  `xtls-rprx-vision`; the failure means the peer answered with a real
  certificate instead of the REALITY handshake. That is what Xray reports for
  the same condition (`REALITY: received real certificate (potential MITM or
  redirection)`). A TCP scan of 120 endpoint addresses from this class found
  **0 open** at 443 today; the class cannot be replayed.
- `vless response version 0x48: not a VLESS response header` — 725 rows. `0x48`
  is ASCII `H`: the endpoint spoke HTTP, not VLESS. Classified
  `protocol/framing`; Xray's VLESS decoder fails the same way. Feed junk.
- `TLS error: handshake error: alert: 2 40` — 6 961 rows. Server-side
  handshake refusal; no client-side framing evidence.

### 5.5 Hysteria2 pin: confirmed implementation mismatch

Six rows in the run fail before/at the TLS layer:

```
TLS error: pinSHA256 must decode to 32 bytes
```

The stored configs carry 64-character **hex** pins (for example
`bf7b…3281`). The
reference implementation (`thirdparty/hysteria/app/cmd/client.go:1265`) does:

```go
func normalizeCertHash(hash string) string {
    r := strings.ToLower(hash)
    r = strings.ReplaceAll(r, ":", "")
    r = strings.ReplaceAll(r, "-", "")
    return r
}
```

and in `fillTLSConfig` hashes the **end-entity certificate DER** with SHA-256
and compares the lowercase hex (`cert := rawCerts[0]; hash := sha256.Sum256(cert)`).
The pin is a certificate hash, not an SPKI pin.

This client instead stores `pinSHA256` as `SpkiPin` (base64, canonical) and
`decode_pin_sha256` (`crates/leas-native/src/security/fingerprint.rs:193`)
base64-decodes it and then expects 32 bytes. The QUIC dial honours that pin
(`crates/leas-native/src/transport/quic.rs:223`), while the capability
comment claims Hysteria2 ignores `pin_sha256` (`capability.rs:509`). So:

- a valid Hysteria hex pin is rejected by our decoder;
- the value is compared against SPKI, not the certificate DER;
- the ingestion/capability gate does not refuse it.

This is a live, consumer-visible protocol bug, not feed mortality. It also
means the exporter and identity hash the pin in the wrong dialect.

### 5.6 Validation gaps (configs accepted, then fail at dial)

- `invalid or unsupported config: reality config missing pbk` — 18 rows
  (4 restamped legacy, 14 typed in this run). A REALITY row without `pbk` can
  never dial; ingestion/`is_undialable_shape` should refuse it instead of
  probing it.
- `ws request: HTTP format error: invalid uri character` — 30 rows, 25 with
  NULL pair (pre-2026-11-24 text restamped). A current-builder probe on the
  stored emoji/space path succeeds (`ws_request` percent-encodes it after
  912cd3de), so most of these are historical; the remaining 5 need a separate
  sample before being called live.
- The same `updated_at` trap applies to `httpupgrade request build: invalid uri
  character` (5) and `not testable` capability texts.

### 5.7 Where the failures actually are

- **55.9 % of failures never reached a protocol phase** (`dial` stage, 84 115).
  Dead hosts, blocked ports, DNS.
- **20.4 % reached a tunnel then failed at the target** (30 696 target-stage;
  29 818 with `auth=4`, 1 with `auth=1`). The proxy/config was accepted, but
  the probe target (`cp.cloudflare.com`/fallback) was not reachable from the
  exit. Retiring these on target evidence alone is a product risk: a working
  proxy behind a blocked destination is indistinguishable from a dead proxy.
- **19.0 % reached the transport/TLS/protocol and were refused** (28 580
  transport, including 64 `auth=1`; 1 609 protocol, including 98 NULL-auth).
  Statuses, alerts, REALITY fallback, framing.
- **3.6 % carry no stage/cause at all** (5 442), mostly pre-schema text
  re-stamped or soft failures; 4 737 still have `auth=4`.
- These five arms sum to the 150 442 error rows. Only 81 rows have `auth=1`
  overall. The feed is overwhelmingly dead, and the current
  two-observation/target-fallback logic does not rescue it.
- The dedicated WebSocket cohort replay — 210 configs across 14 error shapes
  on the pinned Xray 26.11.9 and sing-box 1.15.0-alpha.13 — is
  [`2026-12-10-websocket-oracle-ab.md`](2026-12-10-websocket-oracle-ab.md).
  It reproduces 503 20/20, 409 18/20, 403 16/20, 421 13/20, the TLS alert
  14/20, and `dial_timeout` 10/10; `target_timeout` does not reproduce (4/20
  now succeed), and `badhttp` is server EOF/non-HTTP. No WS-specific client
  defect was found.

## 6. DB contention and DNS (pre-fix baseline)

| Metric | Value |
| --- | ---: |
| `slow query` >1 s | 4 523 |
| max slow query | 178 977 ms |
| top query | reband `SELECT DISTINCT ls.endpoint_id …` — 21 occurrences, max 178 977 ms |
| second | protocol page load (`SELECT tbl_0_0."id" … FROM "protocols"`) — 41, max 88 418 ms |
| third | endpoint sweep `SELECT e.id … NOT EXISTS …` — 12, max 80 968 ms |
| query failures | 1 731 |
| `database is locked` / serialization failures | 2 414 / 2 622 log lines |
| write-behind flush failures | 31 |
| write-behind dropped patch | 1 (`FOREIGN KEY constraint failed`, parent gone) |
| batches ending `staged-left=1` | 5 |
| DNS resolvers enabled/error | 328 / 184 |
| DNS error classes | 124 slow >500 ms budget, 54 timed out, 4 bad host spelling |
| DNS lookups failing | 17 615 (`failed to lookup address information`) |
| `error_cause='nxdomain'` | **0** |

All slow/lock/flush events are on 12-08 or 12-09; none on 12-10. The 19-hour
process start, the 14:03 batch, and the shutdown bracket the old binary. There
is no post-fix measurement in this snapshot.

## 7. Oracle method and limits

- Pinned Xray **26.11.9** was downloaded from the release URL in `pins.rs`,
  SHA-256 `b651f7…95f82` verified, and used for the xhttp-421 and VMess-409
  A/Bs. The installed cores are Xray 26.3.27 and sing-box 1.14.3, both older
  than the pins; the installed Xray was used only for the HTTPUpgrade sample
  because 26.11.9 refuses VLESS-without-TLS at config load.
- Sample configs were decoded from the DB copy; credentials are not reproduced
  in this report. The probe target was `cp.cloudflare.com`.
- The REALITY/0x48 endpoint scans found 0 open of 120 sampled addresses; those
  classes could not be replayed today. Their DB text is consistent with the
  references, but that is **[INFERENCE]**, not an A/B.
- The log store is lossy (DEBUG/structured fields dropped), per-link probe
  results are not logged, and no line names the selected profile/endpoint.
  Attribution of the 743 EOF legs remains `[INFERENCE]`.
- One host, one process, one public feed; no MVCC file and no post-fix build.

## 8. Recommendations, ranked

1. **Run the MVCC trial on a fresh file, and fix the switch name.** Use
   `LEAS_TURSO_CONCURRENT_WRITES=1` on a fresh `data.db`, verify
   `PRAGMA journal_mode` = `mvcc` and header byte 19 = `0xFF`, then run the
   same batch shape. An existing WAL file is a no-op with a warning; the file
   cannot convert in place. Update the specs/ADR/INDEX that still say
   `XRAY_TUI_TURSO_CONCURRENT_WRITES` (or accept it as a deprecated alias), or
   an operator following the docs cannot select MVCC even on a fresh file.
   Exporting/importing the current DB is the only way to carry the feed.
2. **Restart from the fixed build before measuring.** The captured process
   started 9.5 h before `dcf00e3c`; no slow-query or lock number in this report
   exercises the write gate, deferred drain, `DO NOTHING` import, or idle
   checkpoint. Re-check `startup:` and the binary mtime/commit.
3. **Fix Linux DNS classification.** In `classify_io_failure`, treat
   `ErrorKind::Uncategorized` with `raw_code=None` through the text fallback
   (or map `EAI_NONAME`/`EAI_AGAIN` explicitly). Add a test using the host's
   real `getaddrinfo` failure shape (`kind=Uncategorized, raw=None`). Today
   17 615 lookup failures are `dial/io` soft and can spend a real probe.
4. **Fix Hysteria2 `pinSHA256` semantics.** Parse the reference dialect: hex
   (optionally with `:`/`-`), hash the end-entity certificate DER SHA-256, and
   compare that. If SPKI pinning is desired as an extension, accept both and
   label them; do not reinterpret hex as base64 SPKI. Gate an invalid pin at
   ingestion and update the capability comment.
5. **Gate undialable configs at ingestion.** REALITY without `pbk` and any
   invalid pin should become `config_invalid`/untestable before a dial, not a
   TLS alert after a QUIC/TCP attempt.
6. **Separate target failure from proxy failure.** 29 818 rows reached a tunnel
   and failed only at the destination. Do not retire those on target evidence
   alone; add a secondary target or a “proxy accepted, destination blocked”
   verdict so a feed-wide Cloudflare block cannot zero the feed.
7. **Health-check the DNS pool.** 56 % of enabled resolvers are in error and the
   remaining median is 298 ms against a 500 ms budget. Refresh/drop the failed
   set and either raise the budget or prefer the fastest N; the 39 booked
   unprobed lines and 63 k deferred events are the visible edge.
8. **Review the 403/409/410 purge policy.** The oracle reproduces these as
   server/CDN answers, so the client is not wrong, but a WAF challenge is not a
   permanent config verdict. Consider a second probe with the config's own
   headers or a non-purge `transport_rejected` policy for CDN statuses.
9. **Persist the credential-failed state or stop implying it.** The
   `latency_auth=2` write path is unexercised; the only credential-rejected row
   is now a fast timeout with `auth=3`. Add a test for the `Failed` write and
   make the UI counts honest.

## Artifacts

```sh
cargo run -p leas-core --example dump_logs -- \
  ~/.config/leas/logs.lmdb /tmp/leas-audit-20261210/logs-all.txt
cp ~/.config/leas/data.db{,-wal,-shm} /tmp/leas-audit-20261210/
~/.cargo/bin/tursodb /tmp/leas-audit-20261210/data.db "PRAGMA quick_check; PRAGMA journal_mode;"
```

The DB copy is a point-in-time snapshot; the live file changed after 12:15 UTC.
Report date is UTC; local times are +05.
