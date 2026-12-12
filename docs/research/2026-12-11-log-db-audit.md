# 2026-12-11 — Log + DB audit (ENOSPC window, idle current session)

Evidence: the running client's LMDB log store (`~/.config/leas/logs.lmdb`,
36 202 entries, 2026-12-09 09:36:52 → 2026-12-11 17:43:26 UTC, exported with
`dump_logs`) and a snapshot copy of `~/.config/leas/data.db` + `-wal` + `-shm`
taken while the process was live (last persisted `updated_at` 2026-12-11
16:53:38 UTC). `dump_logs` prints UTC; the host is local +05. No UUIDs,
credentials, subscription URLs or sample hosts are quoted; generated analysis
stayed in `/tmp`.

DB copy: `data.db` 200 MiB, `-wal` 1.6 MiB; `PRAGMA quick_check` = `ok`,
`PRAGMA journal_mode` = `wal`, `PRAGMA user_version` = 25, header byte 19 =
`0x02` (WAL). 171 818 `profile_stats`, 108 258 `protocols`, 82 949 `endpoints`.

## Headline

1. **A disk-full (ENOSPC) episode killed every DB write for 33 minutes, and
   the filesystem is still at 100 %.** On 2026-12-11 13:18:21 → 13:50:59 UTC
   (session 3) the log carries 4 123 `turso_core::io::unix` pwrite
   `no storage space` error lines and 1 360 `leas_db` write-behind flush
   failures. **Zero** `profile_stats` rows have `updated_at` inside that
   window — nothing was persisted. Writes resume at 13:51:18 UTC with no
   in-log explanation [INFERENCE: space was freed externally]. At audit time
   the root filesystem is still 457 G with 430 G used and 4.1 G available
   (100 %): the next WAL burst can re-trigger the same loss window.
2. **The current session has probed nothing.** Session 4 starts
   2026-12-11 14:29:53 UTC, ~76 s after the release binary's mtime
   (14:28:37 UTC) — this is the post-build process (`mbx run --release`). To
   the snapshot it has 242 log lines, **0 error-level lines, 0 `batch
   summary:` lines, 0 relay legs**. The only writes are subscription upserts
   (60 `DB upsert succeeded`, incl. a 130 919-link feed three times) and 37
   new never-probed rows (`error` NULL, `latency_auth` NULL, `stab_len=0`);
   **0 error rows carry a session-4 `updated_at`**. The
   post-2026-12-09 import `DO NOTHING` conflict action is therefore live: a
   130 k-link re-import no longer re-stamps old error rows (contrast the
   2026-12-10 audit, §2, where the pre-fix build restamped 850 rows in a day
   with no batch at all).
3. **Almost the entire stored feed is in a persisted error state.**
   171 495 / 171 818 `profile_stats` rows (99.8 %) have `error=1`; 323
   (0.19 %) are `error` NULL — the FALSE arm of the column, not a third
   state: the writer binds `opt_i64(error.then_some(1))`
   (`crates/leas-db/src/database.rs:1198`), so `error=0` can never exist and
   0 such rows is expected, not anomalous. The NULL cohort splits cleanly
   into 178 probe-cleared successes (delays present, `stab_len > 0`, all
   updated in session 3; `latency_auth` 1: 108, 3: 70) and 145 never-probed
   imports (`latency_auth` NULL, `stab_len=0`). Only 151 / 82 949 endpoints
   have `endpoint_rank.rank_alive = 1`. This is accumulated feed mortality
   across the log window, not one batch: 118 500 error rows were written in
   session 3, 29 990 in session 2, 2 854 in session 1, and 20 151 predate
   the exported log window entirely.
4. **Timeouts dominate, then dial failures, then server answers.** Stage
   split of the 171 495 error rows (reconciles exactly): dial 93 595,
   transport 35 448, target 30 639, NULL stage 7 953, protocol 3 860. Cause
   split: timeout 88 125, io 36 109, status 17 785, alert 13 953, NULL 7 953,
   framing 4 781, config 2 789. Top texts: `timeout on probe transport (5s)`
   58 175, `timeout on probe attempt (5s)` 31 450, TLS `alert: 2 40` 8 751,
   WS `409 Conflict` 4 570.
5. **The Linux DNS classification gap from the 2026-12-10 audit is still
   booked in the DB.** 17 858 error rows say `failed to lookup address
   information`; all but one are `error_kind=fast`, `error_stage=dial`,
   `error_cause=io`. Zero rows in the DB carry `error_cause='nxdomain'`.
   Counts recomputed here; the `getaddrinfo` → `Uncategorized`/`raw=None`
   mechanism is as documented in
   `docs/research/2026-12-10-mvcc-session-log-db-audit.md` §7 and was not
   re-traced in this audit.
6. **The Hysteria2 `pinSHA256` defect is no longer live in stored errors.**
   Exactly 1 row now carries `pinSHA256 must decode to 32 bytes` (2 rows
   match `must decode` at all), and the `hysteria2_pin_binary` /
   `hysteria2_pin_repair` `app_meta` markers are present — the December-10
   cohort (6 live rows then) has been repaired or aged out.
7. **The only warning class left in the current session is the idle WAL
   checkpoint.** 23 × `PRAGMA wal_checkpoint(PASSIVE)` slow queries,
   1 062.8–73 224.9 ms (median 4 873.9 ms), each echoed as a `db timing:
   stage=exec` line; the worst is the first, 73.2 s at 14:31:06 UTC, 73 s
   after startup. No `query failed`, no flush failure, no lock line in
   session 4. The checkpoint is the session's entire DB-pain surface because
   nothing else exercised the DB. It is not the export's worst stall class:
   sweep-shaped SELECTs reach 179 s in sessions 2–3 (§6).
8. **Subscription parse rejection is hourly and large.** The biggest feed is
   validated three times in session 4 alone, each time rejecting 5 359 rows
   (host validation 2 346, other 3 013; parse reasons led by invalid
   userinfo / invalid conf / invalid hostport), plus two smaller feeds at
   122 and 158 rejects per pass. These rows are rejected before storage; they
   do not appear in `profile_stats`.

## 1. Capture, timeline, sessions

| Item | Value |
| --- | --- |
| Log store | `~/.config/leas/logs.lmdb`, 36 202 entries, 2026-12-09 09:36:52 → 2026-12-11 17:43:26 UTC |
| Live process | `target/release/leas`, started 19:28 local (14:28 UTC), binary mtime 2026-12-11 19:28:37 +05 |
| DB copy | `quick_check = ok`, `journal_mode = wal`, `user_version = 25`, header byte 19 `0x02` |
| Snapshot `updated_at` max | 2026-12-11 16:53:38 UTC (the 17:43 UTC upsert changed no `profile_stats` row — consistent with `DO NOTHING`) |

Four `startup:` lines segment the export (all `tcp-timeout=5s
real-timeout=5s real-retries=2 real-concurrency=100 dedup-endpoints=true
error-ttl=None`):

| Session | Window (UTC) | Lines | warn | error | Notes |
| --- | --- | ---: | ---: | ---: | --- |
| 1 | 12-09 09:36:53 → 11:52:47 | 3 273 | 2 609 | 13 | 8 batches; 39 `booked unprobed` (all at 11:22:07) |
| 2 | 12-09 11:52:47 → 12-11 04:45:12 | 21 079 | 16 917 | 340 | 1 huge batch (110 933 links); lock noise peak |
| 3 | 12-11 04:45:12 → 14:29:53 | 11 606 | 7 657 | 2 841 | 6 batches; the ENOSPC window 13:18–13:50 |
| 4 (live) | 12-11 14:29:53 → 17:43:26 | 242 | 58 | 0 | subscriptions + checkpoint only |

Whole-export warn/error by module: `leas_db` 17 327, `toasty::query` 5 797,
`turso_core::io::unix` 2 727 (all ENOSPC — 85 % of the export's 3 194
error-level lines are this one burst, §2; the error *level* in this export
is a disk-full counter, not a probe/DB-stat counter), `tui::ops::enrich` 2 280,
`tui::ops::subscriptions` 1 258 warn (+114 error in session 3),
`tui::ops::events` 796, `leas_native::inbound` 199. No panics anywhere.

The public-suffix warn fires at **every** startup (bundled list newer than
the stored `psl_version` marker): sessions 1–3 carry
`2026-10-20_08-40-56_UTC -> 2026-11-14_18-45-38_UTC`, session 4 carry
`-> 2026-12-08_20-45-04_UTC`. The DB snapshot still stores the old marker, so
either no import has re-stamped endpoint identities since, or the marker is
only written on a path this run did not take [INFERENCE]. The app's own text
says stored endpoint identities may be stale.

## 2. The ENOSPC window (session 3, 2026-12-11 13:18–13:50 UTC)

- First line 13:18:21.842 UTC, last 13:50:59.302 UTC; 4 123 pwrite/pwritev
  `no storage space` lines at any level (2 736 of them error-level), 1 360
  of the export's 1 391 `write-behind flush failed` lines (the other 31 are
  session 1/2 lock-era flush failures).
- The window is bracketed by the session's worst reads, which are *not*
  ENOSPC effects: a `SELECT DISTINCT … EXISTS (link_state …)` sweep takes
  178.8 s and lands at 13:18:10 UTC, 11 s before the first ENOSPC line;
  inside the window the orphan-endpoints `NOT EXISTS` sweep takes 147.2 s
  (13:28:55) and 176.0 s (13:40:03). Reads completing while writes fail is
  expected (no write in a SELECT); the shapes predate the window — session 3
  already ran the same sweep at 165.2 s at 10:17 UTC, and session 2's worst
  is 179.0 s. See §6 for the census.
- **Persisted effect: none.** 0 `profile_stats` rows (error or not) have
  `updated_at` in the window. Write-behind re-stages failed windows while the
  process lives, so some of this data may have landed later under a later
  `updated_at`; the snapshot cannot distinguish "re-staged and flushed at
  13:51" from "dropped" [INFERENCE]. What is certain: nothing committed
  during the outage itself, and subscription fetches in the same minutes
  also failed closed (`DB upsert INCOMPLETE` / `Subscription update failed`
  pairs: 87 in session 3, the last at 13:23 UTC).
- Recovery is abrupt and unexplained in-log: at 13:51:18 UTC fetches route
  through the tunnel again, prepared INSERTs succeed (slowly: 1.8–18.1 s),
  and `DB upsert succeeded` resumes at 13:51:48 UTC.
- Session 3 then ends with two `core::process Disconnected` lines at
  14:16:32 UTC; session 4 starts 13 minutes later on the freshly built
  binary. Whether the restart was caused by the ENOSPC episode is not logged.

**Action:** the root filesystem at audit time is 100 % used (4.1 G available
of 457 G). Free space or move the data directory before the next feed-wide
Real Test; a repeat ENOSPC during a batch silently eats the batch's
persisted results. The app has no disk-space guard in evidence.

## 3. Probe batches and authorship

15 `batch summary:` lines in the export; totals 471 ok / 242 060 failed.
Session 3's six batches: 445 ok / 119 275 failed, dominated by two runs
(21 820 links → 122 ok / 21 514 failed at 05:16 UTC; 107 742 links →
154 ok / 97 318 failed at 07:10 UTC, wall 6 567 s). Batch-staged flushes in
session 3 reach 2 963 by the last summary (14:09 UTC, `staged-left=1`).

Authorship by `updated_at` window (error rows):

| Window | Error rows | Matching batch evidence |
| --- | ---: | --- |
| before log window | 20 151 | none (predate export) |
| session 1 | 2 854 | 8 small batches |
| session 2 | 29 990 | one 110 933-link batch (100 844 failed) |
| session 3 | 118 500 | 6 batches (119 275 failed) |
| session 4 | 0 | no batch |

Stage split of the 118 500 session-3 rows: dial 74 125, target 21 827,
transport 19 189, protocol 2 394, NULL 965 (sums to 118 500). Batch-level
failure categories use a different vocabulary (timeout/dial/tls/…) and are
not expected to reconcile 1:1 with persisted `(stage, cause)` pairs.

The `updated_at − last_seen_at` gap over all error rows: `>24 h` 139 718,
1–60 min 22 437, 1–60 s 5 970, 1–24 h 2 944, `0` 398, negative 28. Unlike the
2026-12-10 snapshot (pre-fix binary, import restamps at 0–60 s), the gap here
mostly measures how long ago a row was last *seen/approved* versus when a
probe last failed it — 117 773 of the 118 500 session-3 rows have a `>24 h`
gap because their `last_seen_at` is an older import/approval stamp. **The gap
alone does not prove authorship in either direction; `updated_at` window +
batch lines do.** Session 4 proves the import side directly: three
130 919-link upserts produced zero error-row updates.

Other bookkeeping from the DB:

- `latency_auth`: 3 (no protocol phase) 97 153 error rows, 4 (unknown)
  74 083, 1 (ok) 119, NULL 140, **2 (failed) 0 everywhere** — the Failed auth
  state is still never persisted (same as both prior audits).
- Stale metrics ride beside failures: 76 807 error rows keep a
  `latency_fast_delay`, 1 387 a real delay, 203 a `speed_bps`. Independent
  facts, not liveness.
- `stab_len=0` on only 5 655 error rows; 71 429 sit at the 16-sample cap.
  Confirmed failures sample the ring, so the near-total error population is
  also near-totally sampled — consistent with the feed-wide band collapse
  (`band` 1: 68 116, 2: 14 682, 0: 151 endpoints).
- Purges: `transport_rejected` 14 287, `reality_fallback` 4 464,
  `certificate_mismatch` 2 836, `origin_unreachable` 2 378,
  `config_invalid` 1 667, `not_tls` 213, `certificate_expired` 199,
  `credential_rejected` 3. All but 2 `config_invalid` rows also carry
  `error=1`; a purge marker is not a dial gate.
- DNS pool in DB: 296 ok / 32 error / 2 disabled of 330 resolvers; errors are
  20 `timed out`, 4 slower-than-500 ms-budget, 2 invalid server names, 2
  HTTP 405, 1 TLS alert, 1 unknown issuer. Much healthier than the
  2026-12-10 snapshot's 184/328 error split.

## 4. Error taxonomy (stored text, 171 495 error rows)

| Family | Rows | Reading |
| --- | ---: | --- |
| `timeout on probe transport (limit 5s)` | 58 175 | dial/timeout 57 510 + NULL pair 665 |
| `timeout on probe attempt (limit 5s)` | 31 450 | target/timeout 30 599 + NULL pair 851 |
| TLS handshake `alert: 2 40` | 8 751 | server handshake_failure (SNI/config/blocking) |
| dial: DNS lookup failure | 17 857 | booked dial/io/fast; see Headline 5 |
| dial: connection refused | 12 565 | dead endpoints |
| dial: network unreachable / no route | 4 146 / 1 514 | mostly IPv6 literals on an IPv4-mostly host [INFERENCE] |
| WS HTTP 409 / 403 / 500 / 530 / 404 | 4 570 / 3 378 / 2 915 / 1 739 / 1 527 | server/CDN answers |
| REALITY `received real certificate` | 3 230 | peer is not the expected REALITY server |
| `vless response header truncated (EOF)` | 2 311 | tunnel died during target handshake |
| xhttp download `421` (top xhttp text) | 487 | CDN authority rejection class |
| `vless response version 0x48` | 870 | peer spoke HTTP (`H`), not VLESS |
| WS `invalid uri character` | 786 | stored-config cohort, §5 |

By wire shape the error mass is the public-feed bulk: vless/tcp/REALITY
43 747, vless/ws/TLS 43 565, vless/ws/none 21 870, vless/tcp/none 13 206,
vless/grpc/REALITY 8 216, vless/x_http/TLS 6 178. Error *rate* is ≥99 % in
every proto/transport/security cell — the no-current-error population is
323 rows (0.19 %: 178 probe-cleared + 145 never-probed, Headline 3), far too
small to compare cells against, so per-cell rates say "feed", not "client".

The NULL-stage NULL-cause population (7 953) is not legacy-only: its top
texts are current-vocabulary (`received real certificate` 1 127, cert-name
mismatch ~1 046, WS 403 1 018, probe timeouts 1 516 combined). A NULL pair
today means "writer did not bind a pair for this class", not "old row".

## 5. Items needing a decision, not another log read

- **Disk space.** 100 % rootfs use is the incident; everything else in this
  report is commentary. Free space, then consider an ENOSPC preflight in
  `Database::open` or a batch-start space check. Current top home consumers
  are `~/.cache` (90 G) and `~/.local` (62 G), then `~/oss` (25 G); which
  writer took the last byte at 13:18 UTC is not identifiable from the
  snapshot (§2) — the space that reappeared by 13:51 UTC was freed outside
  the app.
- **`invalid uri character` cohort (786 rows, 778 vless/ws).** Stored configs
  whose WS request URI contains a character the request builder rejects
  (stage protocol/config 500, NULL pair 286, all `error_kind=real`). Whether
  the stored value is feed junk or a client-side escaping gap needs the
  pinned-core replay from the 2026-12-10 WS audit; not re-run here.
- **DNS `dial/io` booking (17 858 rows).** Already documented as a defect in
  two prior audits; still the booking in current data. Fix is the classifier
  text fallback, not more measurement.
- **PSL marker.** Four consecutive startups warn that stored endpoint
  identities may be stale and the marker never advances in the snapshot.
  Either re-import (per the warn text) or persist the marker on startup.
- **`auth=2` never persisted.** Third consecutive audit observing zero;
  credential failure evidence is lost at the ack layer. Known, still open.

## 6. Lock noise and slow statements, correctly discounted

`database is locked` task lines: session 2 2 105, session 3 227, session 1
215 — but write-behind flush failures outside the ENOSPC window total only
31, and session 4 has neither. Per the standing reading (per-attempt
`toasty::query` noise before `retry_on_busy`), these are retries, not losses.

Slow statements are the larger surface and they are *not* new in session 4:
3 935 `slow query` lines export-wide (sessions 1–4: 360 / 2 250 / 1 302 / 23),
38 of them over 60 s (3 / 20 / 14 / 1). 36 of the 38 are four sweep shapes,
all pre-dating the ENOSPC window: `link_state ⋈ profile_stats`
DISTINCT (max 179.0 s, 12 over 60 s), `profile_stats … EXISTS (link_state)`
DISTINCT (max 178.8 s at 13:18:10 UTC on 12-11, 7 over 60 s), orphan-endpoints
`NOT EXISTS` (max 176.0 s, 9 over 60 s), and a `sig`-column lookup SELECT (max
88.4 s, 8 over 60 s); the remaining two are the session-4 checkpoint and one
67.5 s `DELETE link_state … NOT EXISTS`. The next tier is volume, not depth: the clear-name-
markers UPDATE (1 951 lines, max 13.5 s), endpoint_rank upserts (703, max
38.1 s), and `wal_checkpoint(PASSIVE)` (149, max 73.2 s — the only >60 s
checkpoint in the export is session 4's first, at 14:31:06 UTC). These are
the same statement families the 2026-12-09 write-contention triage timed at
115–123 ms on an uncontended lab DB; on the live 200 MiB DB under batch
write load they run three orders of magnitude slower [INFERENCE: contention
vs plan, not separated here — the lab numbers are from the triage doc].
The WAL autocheckpoint-off + idle PASSIVE regime shows up in session 4 only
as slow checkpoints (§Headline 7): the 73.2 s worst case is a checkpoint
fighting a 200 MiB DB + 1.6 MiB WAL on a full disk [INFERENCE on the cause;
the duration is measured].

## Limits

- Snapshot taken against a live process: WAL copy and main file are a racy
  pair (assembled in order; `quick_check` ok, but rows committed between the
  two `cp`s are not in this copy). Headline counts were recomputed from the
  copy and reconcile internally (stage and cause tables each sum to
  171 495).
- `updated_at` in the ENOSPC window proves non-persistence at the time, not
  final loss (write-behind re-staging, §2).
- Log window is only what the LMDB store retained (from 2026-12-09);
  20 151 error rows predate it and have no log-side evidence here.
- No oracle replay was run for this audit; server-answer classifications
  (WS/xhttp statuses, TLS alerts, REALITY fallback) rest on stored text plus
  the 2026-12-10 pinned-core replay of the same classes.
- Session 4 is 3¼ hours of idle subscription traffic; nothing here evidences
  the current binary under a probe batch — the ENOSPC-free, lock-free DB
  surface is real but unloaded.
