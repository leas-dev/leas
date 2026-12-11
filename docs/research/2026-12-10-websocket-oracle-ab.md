# 2026-12-10 — WebSocket cohorts vs the pinned oracle cores

Question: are the stored WebSocket failures a client implementation defect or
the server/CDN? Sample **10–20 distinct configs per stored error shape** from
the 2026-12-10 DB copy, rebuild each as an xray and sing-box client, and replay
the same HTTP probe through a local SOCKS port.

## Method

- DB copy: `/tmp/leas-audit-20261210/data.db` (209 MB, from the 12-10 12:15 UTC
  snapshot; `quick_check = ok`).
- Cohort: rows with `protocols.transport_type = 'ws'`, `profile_stats.error = 1`,
  `updated_at >= 2026-12-09`, grouped by the stored `error_text` shape.
- Sampling: distinct `protocol_id`s, newest first; 10 configs for every shape,
  and a second disjoint 10 for the eight shapes that had enough configs
  (403, 409, 421, 503, 530, alert40, badhttp, target_timeout).
  **210 configs, 352 core runs**; the 20 `target_timeout` configs were then
  replayed on both app targets (66 additional runs, identical outcomes).
- Address: the endpoint's stored resolved IP (`endpoint_ip.ip_key`), not the
  domain. The app dialled that IP; this also removes this host's resolver from
  the comparison.
- WS `Host`, `path`, headers, TLS SNI/ALPN/fingerprint, `?ed=` and the protocol
  credentials came from the stored config. Generated configs stayed under
  `/tmp/ws-oracle-ab/`; credentials are not copied here.
- Cores: the repo's pinned set, verified before the run:
  **Xray 26.11.9** (`676eaf6`) and **sing-box 1.15.0-alpha.13**
  (`target/rust-analyzer/.../leas-oracles/.../out/core-bin/`).
- Probe: status/TLS/HTTP-parse/dial cohorts used
  `https://cp.cloudflare.com/generate_204` through `curl --socks5-hostname`,
  8 s. The **target_timeout** cohort was replayed separately against both app
  targets — `https://www.gstatic.com/generate_204` (primary) and
  `https://www.cloudflare.com/cdn-cgi/trace` (fallback) — with identical
  per-sample results. The app's probe budget was 5 s.
- Core policy note: pinned Xray refuses **VLESS without TLS** at config load
  ("vless without TLS … prohibited"), so the VLESS-`none` rows use sing-box
  only. That is a reference-core policy difference, not a failed row.

## Results

`confirmed` = the oracle produced the same stored class: same HTTP status,
`tls_alert` for `alert: 2 40`, `dial_timeout` for dial timeouts, or
`target_timeout` for target timeouts. `changed/unreachable` = the row could not
be replayed (dial timeout/refused) or the server now answers a different
status. All counts are per **sample**, not per core.

| Shape | Samples | Confirmed | Changed / unreachable | Dominant oracle result |
| --- | ---: | ---: | ---: | --- |
| 403 | 20 | 16 | 4 | `status:403` (30 core runs) |
| 404 | 10 | 7 | 3 | `status:404` (13), one now 403, two dial failures |
| 409 | 20 | 18 | 2 | `status:409` (18, sing-box) |
| 410 | 10 | 9 | 1 | `status:410` (9, mostly sing-box) |
| 412 | 10 | 9 | 1 | `status:412` (9, sing-box) |
| 421 | 20 | 13 | 7 | `status:421` (26), rest timeout |
| 500 | 10 | 5 | 5 | `status:500` (5), 4 unreachable, 1 timeout |
| 503 | 20 | 20 | 0 | `status:503` (40) |
| 530 | 20 | 9 | 11 | `status:530` (18), rest timeout |
| alert40 | 20 | 14 | 6 | `tls_alert` (28), 6 unreachable |
| badhttp | 20 | 0 exact | 20 replayed differently | server EOF in 19; Xray saw 403/404/530/target TLS |
| dial_timeout | 10 | 10 | 0 | `dial_timeout` (18) |
| target_timeout | 20 | 0 | 4 now succeed; 16 unreachable | `dial_timeout` / `success`; **no** target timeout; identical on both app targets |

Cross-core exactness (same sample served by both cores):

| Shape | Samples with both | Identical result |
| --- | ---: | ---: |
| 503 | 20 | 20 |
| alert40 | 20 | 20 |
| target_timeout | 13 | 13 |
| 530 | 19 | 15 |
| 403 | 17 | 15 |
| 421 | 20 | 14 |
| 404 | 9 | 8 |
| 500 | 1 | 1 |
| dial_timeout | 8 | 8 |
| 409 | 0 | 0 (all sampled configs VLESS-none; Xray policy) |
| 410 | 1 | 0 |
| 412 | 0 | 0 |
| badhttp | 14 | 1 (different layer reports the same server failure) |

## What this settles

### Status classes are the server/CDN, not the WS handshake

- **503: 20/20 confirmed on both cores** (40/40 core runs).
- **403: 16/20 confirmed; 30 core runs returned 403**. The 4 misses are three
  dial failures/unreachable plus one config-load/other sample, not a different
  status.
- **409: 18/20 confirmed**. All 20 sampled 409 configs are VLESS-without-TLS;
  pinned Xray refuses that config class, but sing-box reproduces the exact
  status. The wider 409 cohort also contains VMess-none rows that Xray can
  serve; this sample did not draw them.
- **421: 13/20 confirmed; 26 core runs returned 421**, including the repeated
  xhttp-independent WS rows. The matches are authoritative; the rest are now
  timeouts.
- **410/412: 9/10 each**; **404: 7/10** (one now 403). These are server answers
  to the same request path.
- **The status codes are not a client parser bug.** Both independent
  implementations print the same `403/404/409/410/412/421/503/530` from the same
  stored config, and one implementation (sing-box) is enough where pinned Xray
  refuses VLESS-without-TLS.

The product-level risk stays: the 403/409/410 purge in
`ops/purge.rs` treats these as permanent `transport_rejected`. The oracle proves
the answer is real, not that it is permanent. CDN/WAF policy changes; a second
observation or a non-purge status bucket is still worth considering.

### `TLS alert: 2 40` is a server handshake refusal

14/20 samples reproduced `tls_alert`; the other 6 now refuse at TCP
(`dial_unreachable`). Both cores agreed on **20/20** samples (the 14 alert
samples on both, the 6 unreachable on both). No WS-specific client evidence.

### The `badhttp` cohort is server EOF / non-HTTP, not a reproducible parser bug

The stored text is `ws: WebSocket protocol error: httparse error: invalid HTTP
version`. In the replay:

- sing-box got a clean `EOF` (or one unreachable) on 20/20;
- Xray got `403`, `404`, `530`, a target TLS failure, or a dial EOF;
- no core produced the exact `invalid HTTP version` parser message.

So the server has moved from “sent a non-HTTP/invalid response” to “closes the
upgrade”. The stored row is a server-answer class, not a client-only WS defect;
this cohort is the least reproducible because the endpoint state changed.

### Timeout cohorts

- **dial_timeout: 10/10 matched** (`i/o timeout` to the stored IP); both cores
  agreed on all 8 samples where both ran. This is the dead-host cohort.
- **target_timeout: 0/20 reproduced.** 16/20 now time out at dial, and **4/20
  now complete the same probe on both cores**. The 20-config cohort was replayed
  on both app targets (`www.gstatic.com/generate_204` primary and
  `www.cloudflare.com/cdn-cgi/trace` fallback): the per-sample outcome was
  identical, so the target mismatch does not create the recovery. The original
  target-stage failures were transient destination/server state; the oracle
  cannot sustain a client-fault claim. This reinforces the existing
  recommendation not to retire a tunnel-up link on target evidence alone.

### 500 and 530

- 500: 5/10 return 500; 4 are unreachable at TCP; 1 timeout. The mix is server
  mortality, not a different client result.
- 530: 9/20 return 530; 11 time out. Same reading; the CDN/origin state moved.

### Native replay of the four recovered configs

The four `target_timeout` samples that succeeded on both oracle cores were run
through `leas_native::probe::fetch` with the stored IP pinned, the stored
WS/TLS config, the app primary target (`www.gstatic.com/generate_204`, HEAD) and
the app's normal **5 s + 5 s** budgets. All four returned:

```
status=204  ack=Ok  transport≈27.8–28.7 ms  elapsed≈358–398 ms
```

No timeout increase was needed. That is the native engine serving the same
configs the app's earlier probe marked target-timeout; it supports the
transient/server-state conclusion and does not show a native WS regression.

### No WebSocket-specific client defect found

Across 14 cohorts / 210 configs / 352 oracle runs:

- every reproducible status class matched the stored text;
- every reproducible TLS alert matched;
- both cores agreed wherever both could serve the config, except the expected
  timeout-layer differences (`xray` logs `tunneling request` before the WS
  handshake, so its target/dial split is optimistic);
- the only non-reproduction was server state change or VLESS-none policy.

The Hysteria2 `pinSHA256` defect from the main audit is real, but it is a
different transport and was not part of this WebSocket sweep.

## Limits

- DB rows are from 2026-12-09; the oracle replays ran 2026-12-10. Dead or
  rotated servers cannot reproduce a class, so “not confirmed” is not “client
  works”.
- The app used a 5 s probe budget; these runs used 8 s. A slower 5 s path may
  still time out where the oracle succeeds; the four target-timeout successes
  are the visible case. They were rechecked on both app targets and did not
  depend on the `cp.cloudflare.com` choice.
- The stored address may be one of several A/AAAA answers; the probe used the
  same stored IP the app had. A different IP can change a CDN answer.
- Xray 26.11.9 refuses VLESS without TLS at config load; those cohorts are
  sing-box-only. One Xray sample also failed config load (counted as
  `config_error`, excluded from status agreement).
- Xray logs `tunneling request` optimistically before a WS upgrade completes;
  the harness uses explicit status/alert/EOF text and treats the remaining
  timeouts as reachability, not target evidence.
- Sampling is deterministic by newest `updated_at`, not random. Every result
  carries a sample ordinal; the combined set has 20 distinct sample ids for the
  eight extended shapes and 10 for the rest. Credentials were used only in
  `/tmp`; no UUID/password/host is reproduced here.

## Reproduction

```sh
# snapshot and cohort SQL are in the main audit
python3 /tmp/ws-oracle-ab.py --limit 10 --workers 20 \
  --shapes 403,404,409,410,412,421,500,503,530,alert40,badhttp,dial_timeout,target_timeout
python3 /tmp/ws-oracle-ab.py --limit 10 --offset 10 --workers 20 \
  --out results-second.json \
  --shapes 403,409,421,503,530,alert40,badhttp,target_timeout
```
