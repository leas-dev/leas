# Long-session RSS audit — 670+ MiB "idle", and the THP disable that never ran, 2026-12-01

Measured on the user's installation (`~/oss/xray-tui`, `edf2d028`),
Linux 6.8, THP `[madvise]`. Two runs of the client (one native SOCKS session
to `<redacted-endpoint>:40643`, `shadowsocks` `tcp/none`, connection
`leas://629733828895086b/56793f906c70c987`):

- a stale deleted mbx cache image (PID 782240, 2 h, `jiff-0.2.46`);
- a freshly built HEAD binary (PID 969338, `3a8a27bd…`, `jiff 1.0.3`), traced
  through three user tasks.

Database: `data.db` 199.7 MB, 82 838 endpoints, 108 676 `protocols`,
172 450 `profile_stats`; `logs.lmdb` 18 MiB resident. Ten subscription groups
(`tg:PrivateVPNs`, `tg:VlessConfig` every 10 min; six lists hourly). Import
budget unset → defaults 256 MiB/feed, 200 000 links.

Instruments: `/proc` series at 1 Hz (RSS, HWM, AnonHugePages, threads, fds,
CPU, `io`, socket states) plus full `smaps` every 60 s; `leas-memtrace`
(`mem-trace` → `System` allocator + workspace tracer; live bytes, NOT RSS);
`mem-audit/pty_run.py` + the `tui_test` PTY harness for sandboxed runs. No
ptrace (`yama.ptrace_scope=1`, no passwordless sudo).

## 1. The traced run: three tasks on the HEAD build

Fresh process, idle: **163–165 MiB** RSS, THP 62–64 MiB, 23 threads, 24–26
`ESTAB`, fds 42–44.

| t | phase | RSS | THP | threads | fds | ESTAB / SYN-SENT | CPU |
|---|---|---:|---:|---:|---:|---:|---:|
| 0–45 s | idle | 163–165 | 62–64 | 23 | 42–44 | 24–26 / 0 | ~3 tick/s |
| 47–92 s | first batch | 254 → 281 | 140 → 138 | 29 | ≤197 | ≤174 / ≤61 | 190 → 19 |
| 97–107 s | batch tail | **507** | 208 | 23 | 254 | 125 / 30 | 289 |
| 112–232 s | quiet | 320–328 | 94 → 146 | 23 | 119 | ~100 / 0 | ~3 |
| 237 s | small batch | 355 | 176 | 23 | 112 | 93 / 0 | 17 |
| 299 s | next task | 439 → 419 | 196 | 24 | 108 | 89 / 0 | 87 |
| 360 s | next task | **537** | 242 | 23 | 108 | 89 / 0 | 190 |
| 470 s+ | quiet | 456–478 | 184 → 270 | 23 | 62→107 | 83–88 / 0 | ~3 |

`VmHWM` **557 MiB**. Over the ~8 min: `rchar` +3.5 GB, `wchar` +480 MB (the
engine writes results), `syscr` +900 k. Two facts matter:

1. The batch peaks are the DB engine's working set (below), not a leak.
2. **THP grows in the quiet gaps** — 94 → 146 MiB with no traffic, and
   134 → 212 MiB between later phases. On this build the allocator had
   madvised its whole 1 GiB arena huge, so every page it touched in that arena
   faulted in 2 MiB units and could never be returned at a finer granularity.

## 2. The defect: `allow_thp=0` is applied after mimalloc initialises

`alloc::configure()` (first statement of `main`) sets
`mi_option_set(mi_option_allow_thp, 0)` among the retention options. It does
not take effect: the client's 1 GiB `MAP_NORESERVE` mimalloc arena carries
`VmFlags … hg`, i.e. `MADV_HUGEPAGE` was applied to it. mimalloc initialises —
and reserves/adivses that arena — on the process's **first allocation**, which
happens before `main` (Rust runtime); `configure()` runs later, and an option
set after init cannot un-advise the VMA.

A/B on the same HEAD binary, same DB, 95 s, no workload, absolute binary path:

| environment | RSS | AnonHugePages | 1 GiB arena `hg` |
|---|---:|---:|---|
| code path only (`env -u MIMALLOC_ALLOW_THP`) | 96 MiB | 2 MiB | **yes** |
| `MIMALLOC_ALLOW_THP=0` (read at init) | 95 MiB | 0 | **no** |

The idle figures barely differ at 95 s because few arena pages were touched
yet; the flag decides the long-run behaviour (the 2 MiB fault/retention
granularity above).

**Correction to earlier measurements:** an earlier A/B in this session showed
0 THP in both arms. That was invalid — `MIMALLOC_ALLOW_THP=0` had leaked into
the shell with `export` and was inherited by both arms. The table above uses
`env -u` and an absolute binary path, and the `hg` flag is the direct
observation.

## 3. The fix: apply the option before mimalloc initialises

`crates/leas/src/alloc.rs` now installs a Linux `.init_array` constructor in
the mimalloc module; it calls `mi_option_set(mi_option_allow_thp, 0)` before
the runtime allocates, which marks the option initialised so mimalloc's own
init honours it (no huge advice, and its `PR_SET_THP_DISABLE` path runs).
`configure()` keeps setting the full retention set as before.

Verification (all with `env -u MIMALLOC_ALLOW_THP`, no `hg` in `smaps`):

| run | RSS | THP |
|---|---:|---:|
| idle before fix (code path only) | 96 MiB | 2 MiB, arena `hg` |
| idle after fix, 30 s | 94 MiB | 2 MiB |
| idle after fix, 60–170 s | **54–64 MiB** | **2 MiB flat** |
| three `u` refresh cycles after fix | 379 MiB peak | **4 MiB peak** |

Idle RSS halves because pages are now purgeable at 4 KiB instead of 2 MiB.
Batch peaks stay substantial (the engine working set is real); they no longer
carry THP inflation.

Gates: `cargo clippy --workspace --exclude leas-oracles --all-targets
--all-features -- -D warnings` clean; `retention_options_index_are_stable` and
the new `thp_is_disabled_before_mimalloc_init` pass (`cargo nextest run -p
leas`). The new test reads the option back at test start: without the
constructor it sees the default, because no test path calls `configure` first.

## 4. What the batches actually hold

`mem-trace` (System allocator — no mimalloc retention, no THP; attribution
only), one full import cycle over the same 82 k-endpoint DB:

| phase | live heap | peak |
|---|---:|---:|
| idle | 8–23 MiB | 24 MiB |
| one import cycle | 159–205 MiB | 234 MiB |
| `job_boundary("import")` artifact | 34 MiB | 77 MiB |

At the 159 MiB tick, `<untraced>` (tokio/turso internals — `turso_core` is not
in the tracer's roots) was **143 MiB**; workspace code ~16 MiB
(`ops::stream_import` 7.2, `ops::profiles` 5.5, `leas_db::endpoint_rank` 2.4).
42.5 M attributed allocations and 123 k page-cache evictions in two minutes.

So a batch's ~300–400 MiB is dominated by turso's transient working set over a
200 MB file, released at the boundary; the long-session ratchet on top of it
was the THP granularity, not a leak.

## 5. Post-fix live run, boundaries, and an optimization pass

The user restarted on the fixed build and ran the same three tasks. Process
(PID 1057001, 23 threads at rest, one SS session):

| state | RSS | THP | threads | fds | ESTAB / SYN-SENT |
|---|---:|---:|---:|---:|---:|
| idle | 271–284 MiB | 4 MiB | 23 | 52–69 | 31–50 / 0 |
| tasks peak | **543 MiB** (HWM 541) | 4 MiB | 42 | 318 | 103 / 62 |
| settled after | 268–294 MiB | 4 MiB | 23 | 53–69 | 29–50 / 0 |

The allocator was inspected in-process with gdb (ptrace): `mi_option_get(43)`
= 0, retention options `36/41/42` = 0 and `34` = 512 (the ctor and `configure`
both hold). `mi_collect(true)` on the calling thread released **0 bytes**
twice. `mi_collect` is per-theap ("cannot really collect process wide",
`theap.c:189`), so `thread apply all call mi_collect(1)` was run next: it
released **28 MiB**, and a second run minutes later released **2 MiB**. The
residual is per-worker-theap purgeable pages, bounded (each fresh collect
reclaims what accumulated since), not a growing leak.

Live-heap attribution of the same task sequence (`mem-trace`, same DB,
unconnected sandbox): peak **293 MB** live, module peak
`leas::ops::compact` **197 MB** — the DNS retry's `load_all_rows`, which
materialised the whole table into `Vec<EndpointRow>` and kept it alive through
the entire lookup wait. Settled live after the run: 51 MB (`<untraced>` 28,
`ops::enrich` 8.9 over 70k allocations, `ui` 6.5, `native::transport::quic`
3.0, `ops::profiles` 1.1).

Fix (`crates/leas/src/ops/compact.rs`): the scan is now one paging loop,
`walk_all_rows(..., sink)`, and the DNS retry filters inside the sink instead
of collecting the page. `load_all_rows` (the merge planner, which genuinely
needs the whole table) is a thin wrapper. Measured on the retry task:

| | before | after |
|---|---:|---:|
| `ops::compact` live | 197 MB | **0.7 MB** |
| whole-run live peak | 293 MB | **117 MB** |

The remaining 95 MB of that peak is one 5 000-row scan page
(`SCAN_PAGE_SIZE`); lowering it trades queries for peak. The dedupe/Compact
job still needs all rows for `plan_components`; reducing its row projection
(id + addresses only) is the next candidate. `ops::enrich`'s 8.9 MB is the
per-endpoint `endpoint_info` seed (70k entries), persistent for the session.

Boundaries that exist and were shown to work: `job_boundary("ping-batch")`,
`("import")`, `("batch-ended")`, `("exit")`, each calling
`release_freed_heap()` = `mi_collect(true)`; RSS fell 543 → ~270 MiB across
the task run with no explicit action. What the allocator *cannot* do is collect
another thread's theap, so a job boundary only returns the pages of whichever
worker runs it; the measured residue is bounded (~28 MiB) and does not
accumulate.

## 6. Actions

- Rebuild and restart the client on this tree: the THP fix only reaches the
  process it was compiled into. The sandbox idle floor fell 96 → 54–64 MiB
  (the 2 MiB-rounding waste the flag caused). The live client's 163 MiB
  baseline also carries ~60 MiB of session state that THP never accounted for
  (browser legs, DB/log caches), so expect roughly **120–130 MiB** idle, not
  55–65 MiB. Batches still peak ~300–400 MiB.
- The stale deleted mbx image (PID 782240) also lacked the fix; its 859 MiB
  with 645 MiB THP is the same mechanism at 2 h, not a separate defect.
- Move `tg:PrivateVPNs` and `tg:VlessConfig` off the 10-minute cadence, or drop
  them; they are the churn source (539 GB of engine reads in 2 h).
- Optional: set `import.max_feed_bytes` (default 256 MiB).
- The DNS-retry streaming fix is in the tree (`ops/compact.rs`); rebuild to get
  it. Expected: the retry phase's live set drops ~197 MB (sandbox whole-run
  peak 293 → 117 MB).
- Next candidates, in measured order: `SCAN_PAGE_SIZE` 5 000 (one page is a
  95 MB transient), the dedupe job's whole-table `plan_components` row
  projection, and the 8.9 MB `endpoint_info` seed (70k entries).

## 7. Limits

- `mem-trace` implies `std-alloc`; its RSS cannot be compared with production
  mimalloc RSS. Only live/peak bytes and allocation counts are used from it.
  `contract: mem-trace never measures mimalloc retention`.
- The post-fix live-task run was made on the user's session (§5); the
  per-module attribution of those tasks is a sandbox `mem-trace` run, because
  the tracer cannot attach to a running process. Batch peaks vary with feed
  content and are not tight A/B by themselves.
- The batch/task composition in §1 was read from socket/thread/CPU phases, not
  from the job list; the tasks were launched by the user, not instrumented.

## 8. Reproduction

```sh
# 1. THP A/B (the decisive one): same binary, real DB, no workload
mkdir -p /tmp/lab/.config && cp -a ~/.config/leas /tmp/lab/.config/leas
~/.turso/tursodb /tmp/lab/.config/leas/data.db \
  "update groups set last_refreshed = strftime('%s','now')+86400*30;"
B=$PWD/target/release/leas
env -u MIMALLOC_ALLOW_THP HOME=/tmp/lab DELAY=95 python3 mem-audit/pty_run.py $B
# in another shell, while it runs:
grep -i AnonHuge /proc/<pid>/smaps_rollup
awk '/VmFlags/ && / hg/' /proc/<pid>/smaps          # expect a 1 GiB rw-p VMA
MIMALLOC_ALLOW_THP=0 HOME=/tmp/lab DELAY=95 python3 mem-audit/pty_run.py $B
# repeat the two probes: expect no hg, 0 AnonHugePages

# 2. import cycles (current build, AFTER the fix)
HOME=/tmp/lab DELAY=230 KEYS="DOWN:3,g:3,u:70,u:70" \
  env -u MIMALLOC_ALLOW_THP python3 mem-audit/pty_run.py $B
# sample VmRSS and AnonHugePages; pre-fix this showed THP climbing every gap

# 3. allocation attribution of one cycle
rm -rf /tmp/lab && mkdir -p /tmp/lab/.config && \
  cp -a ~/.config/leas /tmp/lab/.config/leas
~/.turso/tursodb /tmp/lab/.config/leas/data.db \
  "update groups set last_refreshed = 0;"
cargo build --release -p leas --features mem-trace --target-dir target-mt
HOME=/tmp/lab LEAS_MEM_TRACE_DIR=$PWD/target/mem-trace/imp \
  LEAS_MEM_TRACE_INTERVAL_SECS=10 LEAS_MEM_TRACE_FOLD=live DELAY=240 \
  python3 mem-audit/pty_run.py target-mt/release/leas
# read tick-*.txt (totals, per-module) and import-*.txt
```

Live-process facts were read from `/proc/<pid>/{status,io,smaps}`,
`ss -tanp`, and `/proc/<pid>/exe`; DB row counts from a file copy
(`data.db` + `-wal` + `-shm`) opened read-only with `~/.turso/tursodb`, because
the live process holds the WAL.
