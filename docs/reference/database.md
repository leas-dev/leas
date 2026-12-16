# Database

This document owns the persistent state: the tables, the schema cursor, the
indexes, the derived state and its maintainers, the connection and journal
settings, the read and write flows, the query map, the procedure for changing
the schema, and the known limits. It does not own the ordering law (see
[ordering-law.md](ordering-law.md)), the per-site inventory of hand-written SQL
(see [database-manual-sql.md](database-manual-sql.md)), or the reasoning behind
a decision (see [../architecture/decisions.md](../architecture/decisions.md)).

## Files

The application persists one SQLite-compatible database file: `data.db` under
the config directory (`dirs::config_dir()/leas/`, for example
`~/.config/leas/data.db`). Two other stores live beside it: the log store
(LMDB, `logs.lmdb/`) and the geo database (`GeoLite2-City.mmdb`). The directory
is created owner-only (`0700`) because `data.db` holds proxy credentials.

`crates/leas-db` owns the database:

| File | Owns |
| --- | --- |
| `models_toasty.rs` | every toasty model, the identity derivation, the embeds |
| `database.rs` | the write and read methods, the open path, `SCHEMA_VERSION` |
| `schema/mod.rs` | the migration cursor and the day-one stability seed |
| `schema/steps.rs` | the ordered migration steps |
| `schema/ddl.rs` | every hand-written DDL statement |
| `profiles_query.rs` | the raw-SQL page engine (count, ordered ids, projection, anchor, aggregate) |
| `endpoint_rank.rs` | the ordering law's materialization and the `endpoint_rank` writes |
| `endpoint_ip.rs` | the packed address key and the address-set writes |
| `write_behind.rs` | the micro-batch write-behind driver |
| `driver/` | the in-tree toasty driver over `turso` (`=0.9.0-pre.5`), replacing `toasty-driver-turso` |
| `export.rs`, `merge.rs`, `retry.rs` | streaming export, endpoint merge, busy retry |

The typed layer is toasty 0.11 with the owned driver above. The driver creates
`__toasty_migrations` (`id`, `name`, `applied_at`) on connect and runs
`push_schema` for the model tables; today `push_schema` is the schema of record
for the tables, and `schema/ddl.rs` owns everything toasty cannot express.

| | |
| --- | --- |
| Modelled tables | 11 |
| Raw tables | 2 (`rank_weight_meta`, `__toasty_migrations`) |
| Schema cursor | `PRAGMA user_version`; current value 25 (`SCHEMA_VERSION` 25, `schema::LATEST` = `SCHEMA_VERSION`) |
| References | schema 25 adds real `REFERENCES endpoints(id) ON DELETE CASCADE` on `profile_stats`, `endpoint_ip` and `endpoint_groups`; `link_state` stays unconstrained (derived, own sweep/trigger) |

## Table inventory

| Table | Kind | Owner |
| --- | --- | --- |
| `endpoints` | model | identity and host |
| `endpoint_ip` | model | resolved address set |
| `protocols` | model | protocol configuration |
| `profile_stats` | model | per (protocol, endpoint) measurements |
| `endpoint_groups` | model | membership link |
| `groups` | model | subscription |
| `routing_rules` | model | routing table |
| `dns_settings` | model | DNS configuration + pool knobs |
| `dns_sources` | model | DNS resolver list sources (URL unique) |
| `dns_resolvers` | model | resolvers, one row per exact stamp |
| `dns_source_resolvers` | model | source → resolver link |
| `route_probes` | model | must-resolve hostnames |
| `app_meta` | model | key/value stamp (`psl_version`, `stability_seeded_v2`, `tg_watermark:<group>:<channel>`) |
| `endpoint_rank` | model + raw columns | derived ordering keys |
| `link_state` | model + raw DDL | derived link lifecycle and purge flag |
| `rank_weight_meta` | raw DDL | one row: the key-input version stamp |
| `__toasty_migrations` | driver | the driver's own migration bookkeeping |

`fake_state`, `retry_probe` and `test_ips` are created inside `#[cfg(test)]`
modules and never exist in a production file.

## Entity map

```mermaid
erDiagram
    endpoints ||--o{ endpoint_ip : "address set (ADR 0005)"
    endpoints ||--o{ profile_stats : "per-protocol state"
    endpoints ||--o{ endpoint_groups : "membership"
    groups ||--o{ endpoint_groups : "membership"
    protocols ||--o{ profile_stats : "config"
    endpoints ||--o| endpoint_rank : "ordering keys (ADR 0003)"
    groups ||--o{ routing_rules : "scoped rules"

    endpoints {
        BIGINT id PK "stable_hash(name, port)"
        TEXT domain "eTLD+1; empty for an IP/exotic host (db-rewamp D2)"
        TEXT sub_domain "labels left of the domain; empty otherwise"
        INTEGER port "primary port"
        TEXT ports "JSON array (multi-port specs)"
        TEXT last_source "hash of the source subscription"
        BIGINT manual_protocol_override "FK protocols.id, NULL = auto"
        BIGINT resolved_at "DNS attempt stamp (TTL gate)"
        BIGINT created_at "epoch seconds"
    }
    endpoint_ip {
        BIGINT endpoint_id PK
        BLOB ip_key PK "packed address, sortable"
        TEXT country "ISO-3166 alpha-2, NULL until looked up"
    }
    protocols {
        BIGINT id PK "uid = sig ^ cred_hash"
        BIGINT sig "non-credential half / grouping key"
        TEXT proto_kind "27 protocol kinds"
        TEXT transport_type "tcp|ws|grpc|http|quic|kcp|http_upgrade|x_http"
        TEXT security_type "none|tls|reality"
        TEXT security_sni "SNI (tls + reality)"
        TEXT security_fp "fingerprint"
        BOOLEAN security_insecure
        BLOB config "versioned rmp ProtocolConfig"
        BIGINT created_at
    }
    profile_stats {
        BIGINT protocol_id PK "FK protocols.id"
        BIGINT endpoint_id PK "FK endpoints.id"
        BIGINT last_used_at
        BIGINT last_seen_at "staleness + retention (import stamp, or a data-carrying success)"
        INTEGER latency_real_delay "ms, the real probe's span (schema 19)"
        INTEGER latency_fast_delay "ms, the transport span (schema 19)"
        TEXT latency_ip "exit IP of a real ping"
        INTEGER latency_auth "1=ok 2=failed 3=n-a 4=unknown, NULL = never observed (schema 19)"
        BIGINT speed_bps
        BOOLEAN error "failure marker flag"
        TEXT error_kind "real|fast|name"
        TEXT error_text
        TEXT purge_reason "reality_fallback|certificate_mismatch|...|credential_rejected, NULL = live (ADR 0006; schema 21 adds the last)"
        TEXT error_stage "dial|transport|protocol|target, NULL = unknown (schema 22)"
        TEXT error_cause "timeout|refused|no_route|nxdomain|alert|status|framing|config|io, NULL = unknown (schema 22)"
        BIGINT stab_mask "stability ring: last 16 outcomes, bit i = i-th OLDEST, 1 = success"
        BIGINT stab_len "live samples in the ring, 0..=16"
        BIGINT traffic_today_up
        BIGINT traffic_today_down
        BIGINT traffic_total_up
        BIGINT traffic_total_down
        BIGINT created_at
        BIGINT updated_at
        INTEGER version "optimistic concurrency"
    }
    endpoint_groups {
        BIGINT endpoint_id PK
        TEXT group_id PK
        BIGINT last_seen_at "per-source confirmation"
        INTEGER sort_order
    }
    groups {
        TEXT id PK "uuid"
        TEXT name
        TEXT url "subscription URL"
        BOOLEAN enabled
        TEXT user_agent
        TEXT convert_target "clash"
        INTEGER sort_order
        BIGINT last_refreshed
        TEXT status "ok|error|never"
        TEXT error_message
        BIGINT refresh_interval "minutes; NULL = default 1440"
    }
    routing_rules {
        TEXT id PK
        TEXT group_id "NULL = global"
        TEXT ruleset "cn|ir|ru; NULL = pre-ruleset row"
        INTEGER type "opaque"
        TEXT domain_matcher
        TEXT domains "JSON array"
        TEXT ips "JSON array"
        TEXT inbound_tags "JSON array"
        TEXT ports "JSON array"
        TEXT source_ports "JSON array"
        TEXT network
        TEXT protocols "JSON array"
        TEXT domain_strategy
        TEXT outbound_tag
        TEXT balancer_tag
        TEXT rule_set_file
        TEXT rule_set_url
        INTEGER sort_order
    }
    dns_settings {
        TEXT id PK
        TEXT name
        TEXT servers "JSON array"
        TEXT hosts "JSON array"
        TEXT query_strategy "use_ip|use_ipv4|use_ipv6"
        BOOLEAN disable_cache
        BOOLEAN disable_fallback
        TEXT client_ip
        BIGINT cache_ttl_secs "NULL = default 300"
    }
    route_probes {
        TEXT id PK "singleton: 'global'"
        TEXT hosts "JSON array"
    }
    endpoint_rank {
        BIGINT endpoint_id PK
        INTEGER band "0 alive, 1 active, 2 purgatory (raw column)"
        BIGINT rank_bin "D11 bins 0..16: the representative link's LAST outcome"
        BIGINT rank_stab "0..7 real-probe success rate of the representative link (4 = neutral)"
        BIGINT rank_proven "1 when some live unpurged link's ring holds a success"
        BLOB rank_weight "static config weight, 8 big-endian bytes, NOT NULL (raw column)"
        TEXT rank_domain "registrable domain (eTLD+1), empty for an IP/exotic host (D2)"
        TEXT rank_sub_domain "labels left of the domain"
        BLOB rank_addr "packed IP-literal key, empty for a DNS host"
        BIGINT rank_newest_seen "newest live link's last_seen_at"
        INTEGER rank_alive "the representative is live: newest ring sample succeeded and no failure marker (raw column)"
    }
```

Deletion order is explicit in the deletion owners (`delete_endpoints`,
`purge_expired`): child rows first, in one transaction. A linkless endpoint is
a legal row: it has no `profile_stats` links, so `compute_rank` returns `None`
for it, `repair_missing` fills only endpoints that have links, and `prune`
drops the key of an endpoint whose links went away.

## Tables

### Identity and addresses

**`endpoints`**: one row per `host:port`. `id` is `stable_hash(name, port)`,
where `name` is the canonical DNS name (`sub_domain.domain`), the IP literal, or
the empty string for an exotic host. The host kind is DERIVED, never stored: a
non-empty `domain` is a DNS name whose addresses live in `endpoint_ip`; an empty
`domain` is an IP-literal or exotic host whose literal (if any) is the single
`endpoint_ip` row. `Endpoint::derive_domain` and `Endpoint::derive_name` are the
derivation; `is_dns()` reads `domain`. `ports` carries a multi-port spec (JSON
array, empty when the single `port` is the whole spec).

**The failure pair (schema 22)**: `error_stage` × `error_cause` live beside
`error_kind`/`error_text` inside the same embed and are nullable TOGETHER (a
table CHECK rejects a half pair). Every real-probe failure writes both; a
success clears them; a row that predates the schema — or one the native engine
refused before dialling — carries NULL, which means "class unknown", never a
guess. The classifier is `ops::ping_native::failure_pair` (engine class +
`transport_failed` + evidence, never prose).

**`endpoint_ip`**: a DNS endpoint's resolved addresses, one row per address
(ADR 0005). `country` is the address's ISO-3166 alpha-2 code (`country.iso_code`
from the mmdb), written once by the geo step and read back by the enrichment
seed, so a launch whose addresses all carry one renders the flags without an
mmdb walk. It is the only persisted geo fact; the whitelist features and the
exit-IP country stay per-launch (decision 13). The PK `(endpoint_id, ip_key)`
dedupes the set. `ip_key` packs the address: a family byte (`4` = IPv4, `6` =
IPv6, the `IpAddr` discriminant) then the big-endian octets, 5 or 17 bytes, so
B-tree byte order is address order with IPv4 first. The text form exists only at
the display edge (`crate::endpoint_ip::ip_of`). `endpoints.resolved_at` is a
different fact: the stamp of the last lookup attempt, which the resolution TTL
reads; a failed lookup stamps it and leaves the address set empty.

### Config

**`protocols`**: one row per distinct protocol configuration. `id` is the
identity uid `sig ^ cred_hash` (`leas-proto`'s per-kind binary writer over
non-default, explicitly-set fields only, `IDENTITY_VERSION` 3); `sig` is kept
because it is the "same way configured servers" grouping key. Host and port are
not part of the identity, so one protocol serves many endpoints. `config` holds
the full typed `ProtocolConfig` as deferred JSON and is the single owner; the
scalar columns beside it (`transport_type`, `security_type`, `security_sni`,
`security_fp`, `security_insecure`) are the display projection the page reads
without touching the JSON. Changing what the identity covers re-keys every row:
a data reset, never a migration (decision 11).

**`profile_stats`**: the per (protocol, endpoint) pair state, holding everything
a test measures, everything traffic counts, and the one durable verdict
(`purge_reason`, ADR 0006). The verdict is not a measurement marker: `error` is
swept by `error_ttl_hours`, `purge_reason` moves only when a real probe earns one
or a data-carrying success clears one, and it is written by its own column group
so no other writer can rewrite it from a stale snapshot.

`credential_rejected` (schema 21) is the one reason derived from the AUTH
column's `Failed`: the peer's own authentication answer rejected the secret
(AnyTLS closed/alerted before any session frame, hysteria2's status was not
`233`). A silent close is never `Failed` — sing-box writes the VLESS response
header lazily, so the same EOF is also a target failure.

The `latency` embed is a struct with two independent delays and no
discriminator (schema 19). Before that it was an enum with a shared
`latency_delay` column and an exclusive `latency` discriminator, so a row could
hold a real delay or a fast delay, never both. The merged probe produces both in
one pass, so provenance is now carried by which delay column is populated; a
real delay outranks a fast delay of any value. `latency_auth` is the auth flag,
a quad-state value stored as a plain integer (a toasty enum embed would emit a
CHECK list, and a column's CHECK cannot be altered afterwards). In practice
`Unknown` (4) dominates: the ack is observed inside the tunnel's first read,
which a failed target handshake never reaches — the 2026-11-20 snapshot of a
full run held 56 685 `Unknown`, 2 382 `n/a`, 86 `Ok` and **0** `Failed` across
59 396 real failures, so it supports a best-effort label, not a verdict.
`error_kind = 'name'` is legacy read-only: the CHECK still admits it and four
readers map it, but no writer produces it (DNS failures land as `fast` with
`server dial failed: …`), and it leaves the CHECK only when the table is
rebuilt for another reason. `stab_mask` and
`stab_len` are the stability ring: the last 16 real outcomes, bit `i` the `i`-th
oldest, `1` a success, with bits `[stab_len, 64)` always zero. `#[version]` makes
typed single-row updates optimistic-concurrency safe; the bulk patch path bumps
it manually. Writers are disjoint by column group (`LinkGroups::RESULT`,
`PURGE`, `TRAFFIC`, `STAB`, `SEEN` — the last owns `last_seen_at`) so a ping
result, the stats poller and the import cannot clobber each other (decision 22).

### Grouping

**`groups`**: a subscription or group: URL, refresh interval, last status,
`convert_target` (`clash`). A group does not own endpoints; membership is the
many-to-many link below, and an endpoint may belong to none (the All view shows
it).

**`endpoint_groups`**: the many-to-many membership link, carrying the per-source
confirmation stamp (`last_seen_at`, refreshed by every import from that source)
and an optional display order.

**Foreign keys (schema 25)**: `profile_stats`, `endpoint_ip` and
`endpoint_groups` carry `REFERENCES endpoints(id) ON DELETE CASCADE`, so an
endpoint delete removes its links, addresses and memberships in one engine
operation. The migration sweeps pre-existing orphans first, then rebuilds each
child; a fresh file gets the same rebuild after `push_schema` (cursor 0 skips
the step list), gated by `PRAGMA foreign_key_list`. `link_state` deliberately
has no constraint: it is a derived cache with its own sweep and delete trigger.
A write-behind flush that hits a foreign-key refusal drops that staged patch —
the parent is gone, so retrying can never succeed.

### Routing, DNS, probing

**`routing_rules`**: the routing table's rows, ordered by `sort_order`; the
list-valued columns are JSON arrays of text except `ports` and `source_ports`,
which are `Vec<u16>`. `group_id` scopes a rule to a subscription's endpoints;
`NULL` means global. `type` is an opaque integer carried for the form only.

**`dns_settings`**: the DNS configuration rows (`servers` and `hosts` are JSON
arrays; `cache_ttl_secs` is the TUI-side resolution cache TTL, `NULL` = 300;
`resolver_pool_size` is how many measured resolvers the live pool keeps,
`NULL` = 10; `resolver_test_domain` is the name the test queries, `NULL` =
`www.google.com`).

**`dns_sources` / `dns_resolvers` / `dns_source_resolvers`** (schema 23): a
source is one `sdns://` list URL — `url` is `NOT NULL UNIQUE`, so the same list
cannot be added twice. A resolver is unique by its exact stamp (the wire
identity: key + address + path); two stamps for one endpoint are two rows and
only the live one answers. The link table carries no measurement: a refresh
inserts missing resolvers with `DO NOTHING` semantics, rewrites the source's
links, and deletes a resolver only when its last link is gone — so re-importing
never erases a latency and never forces a retest. The pool query is
`enabled AND status='ok' AND latency_ms IS NOT NULL ORDER BY latency_ms, stamp
LIMIT resolver_pool_size`, served by `index_dns_resolvers_pool`. The step also
added the two `dns_settings` columns; the indexes live in
`ddl::V23_DNS_INDEXES` because `push_schema` does not emit a composite or
non-key unique index, and `migrate` now runs `ensure_raw_ddl` after a
migration so both provenance paths converge.

**`route_probes`**: a single row (`id = 'global'`) holding the hostnames the
routing engine must resolve.

**`app_meta`**: the typed key/value stamp table. Three keys are live:
`psl_version` (the `psl2` Public Suffix List version, whose change can re-key
endpoints), `stability_seeded_v2` (the day-one stability seed has run), and one
`tg_watermark:<group id>:<channel>` row per Telegram-channel group — the lowest message id
that group has imported, which bounds the next crawl
(`crates/leas/src/ops/telegram.rs`). One-time DATA steps stamp here too:
`invalid_shapes_purged` (now version 4: the ingest-gate sweep, latest arm the VLESS
`encryption` value), `deprecated_flows_purged` (version 1: the retired non-vision VLESS
flows, a verdict of its own so the two lists stay separately reversible) and
`capability_version` (`leas-native::capability::SUPPORT_REVISION`, which clears
the persisted `not testable by the native engine:` verdicts once per revision).
`identity_version` is the re-key marker, documented under the identity steps below;
`vless_encryption_normalized` and `vless_flow_normalized` are the two marker-guarded
config-normalisation re-keys (`schema::rekey`), which run before the two purge steps so a
feed-junk suffix is repaired rather than retired.

### Derived state

**`endpoint_rank`**: the materialized per-endpoint ordering keys (ADR 0003).
Each row is the decision-16 law evaluated for one endpoint over its links; the
page's default order is an index scan of `endpoint_rank_key_v2`. The values are
computed in Rust and never re-derived in SQL. Three columns are RAW, added by
`ALTER TABLE` in `schema/ddl.rs` and absent from the model: `band` (the view
state), `rank_alive` (the representative is live — newest ring sample succeeded
with no failure marker — stored so the reband sweep needs no ring read) and
`rank_weight` (8 big-endian bytes so SQL's
memcmp order is the comparator's order). What each column means, and the law that
produces it, is in [ordering-law.md](ordering-law.md).

**`link_state`**: the derived per-link lifecycle (`state` 0–6, `purged`), PK
`(protocol_id, endpoint_id)`, index `(endpoint_id, state, purged)`. Written by
the same refresh as `endpoint_rank`; an `AFTER DELETE` trigger on
`profile_stats` removes the row. Rebuildable and never exported. The seven
states and the orthogonal purge flag are in
[ordering-law.md](ordering-law.md); `protocols.testability` (0 testable, 1
unsupported, 2 unknown) is the capability input.

**`rank_weight_meta`**: one row (`id = 0`) holding `weight_version` and
`state_version`. `weight_version` is the `KEY_INPUTS_VERSION` of every input to
the stored keys (`WEIGHT_VERSION` 1 folded with `STAB_VERSION` 4); a mismatch
recomputes every rank row once. `state_version` gates the `link_state` rebuild
(an empty table also triggers it).

## Indexes

| Index | Table and columns | Serves |
| --- | --- | --- |
| PK autoindex | `endpoints(id)` | by-id lookup, all hydration |
| PK autoindex | `endpoint_ip(endpoint_id, ip_key)` | one endpoint's address set (prefix seek), PK uniqueness |
| `endpoint_ip_by_key` (raw) | `endpoint_ip(ip_key, endpoint_id)` | address-ordered scans, `min(ip_key)` per endpoint, range lookups by address |
| PK autoindex | `profile_stats(protocol_id, endpoint_id)` | pair lookups, the link upserts' `ON CONFLICT` target |
| `index_profile_stats_by_endpoint_id` | `profile_stats(endpoint_id)` | the page's per-endpoint link reads |
| `index_profile_stats_by_last_seen_at` | `profile_stats(last_seen_at)` | retention cutoff, staleness windows |
| PK autoindex | `endpoint_groups(endpoint_id, group_id)` | membership lookups and an endpoint's groups |
| `index_endpoint_groups_by_group_id` | `endpoint_groups(group_id)` | a group's endpoints (`group_id` is the second PK column, so the autoindex cannot serve it) |
| PK autoindex | `endpoint_rank(endpoint_id)` | rank-row writes and lookups |
| `endpoint_rank_key_v2` (raw) | `endpoint_rank(band, rank_bin, rank_stab, rank_weight DESC, rank_domain, rank_sub_domain, rank_addr, endpoint_id, rank_proven)` | the default page order (covering) |
| `endpoint_rank_band_window` (raw) | `endpoint_rank(band, rank_newest_seen)` | the directional reband sweep |

Rules that hold these in place:

- `#[index]` is single-column, so a mixed-direction composite is hand-written.
  Every raw index is created with `CREATE INDEX IF NOT EXISTS` at open, which
  makes it additive and idempotent.
- A raw index with a new column list must get a NEW NAME. `IF NOT EXISTS` makes
  an edited column list a silent no-op on a database that already has the old
  index, so `endpoint_rank_key_v2` supersedes `endpoint_rank_key`, and the same
  DDL list drops the old name.
- `endpoint_ip` carries no `#[index]` on `endpoint_id`: it is the composite PK's
  first column and the autoindex serves that prefix. `profile_stats.endpoint_id`
  is the second PK column, so it needs its own index.
- `profile_stats.protocol_id` deliberately carries no secondary index: it is the
  first PK column, and a redundant index costs every write (db-rewamp §3.2).
- `rank_proven` rides LAST in `endpoint_rank_key_v2`, after the order terms and
  `endpoint_id`. Placed between `band` and the order terms it would filesort the
  Active and All queries; trailing, every scope filters inline on an index scan.

Every hand-written statement and its cause is inventoried in
[database-manual-sql.md](database-manual-sql.md).

## Derived state and who maintains it

A write that changes an input must refresh the derived state, or the page lists
a stale position.

`endpoint_rank` is refreshed by:

| Writer | When the refresh runs |
| --- | --- |
| `upsert_link` | same connection, after the write |
| `upsert_links_bulk` | inside the caller's transaction |
| `apply_link_patches` (write-behind `LinkSpec::refresh`) | in the window transaction under WAL; skipped under MVCC and marked dirty instead |
| `update_last_used` | after the write |
| `update_endpoint_resolution`, `update_endpoint_resolutions` | inside the same transaction (`update_endpoint_resolutions` refreshes once per chunk) |
| `set_manual_override` | after the write |
| `restore_endpoint` | after the write |
| `clear_all_stats` | wholesale `backfill_all` |
| `clear_expired_errors` (error TTL sweep) | after the sweep, over the endpoints it cleared |
| `merge_endpoints` | inside the merge transaction |
| `purge_expired`, `delete_endpoints` | `prune` inside the deletion transaction |
| `Database::open` | `endpoint_rank::ensure`: `repair_missing`, `backfill_bands`, and a full `backfill_all` when the key-input version moved |

`repair_missing` runs at open and is exposed as
`Database::repair_endpoint_ranks`. `reband_expired` (directional, `band < 2 AND
rank_newest_seen < threshold`) and `reband_all` (both directions, to apply a
changed TTL) run at startup and on the retention tick.

`endpoint_ip` has one writer pair: `update_endpoint_resolution` for one
endpoint, and `update_endpoint_resolutions` for a batch (one transaction per
`RESOLUTION_CHUNK`, 64 endpoints, a failing chunk logged and skipped, and a busy error preferred as the batch's verdict so the retry ladder runs) — both
delete-then-insert the set, deduped by key, in the same transaction as
`resolved_at` and the rank refresh. The rewrite carries the countries of the addresses that survive
it, so a re-resolution does not discard a lookup that already happened.
`set_endpoint_ip_country` is the geo step's write: it updates the row or creates
it when the lookup won the race against the address write. The page seed
flushes through `set_endpoint_ip_countries` (one transaction for the page),
because a connection and commit per endpoint contended with the import's own
500-URL chunk commits. Deletions go through `endpoint_ip::delete_for` in the
same transaction as the endpoint rows.

## Connection settings

`Database::open` sets `journal_mode` (`wal`, or `mvcc` when enabled),
`busy_timeout=5000`, `synchronous=NORMAL` and `foreign_keys=ON` on the opening
connection. `busy_timeout` and `synchronous` are per-connection pragmas, so
`Database::conn()` (exposed as `Database::connection()`) sets them again on every
pooled connection; setting them once at open never reaches pool-created
connections, which produced the historical "database is locked" failures.

WAL plus `synchronous=NORMAL` is a deliberate durability trade: commits are not
individually fsynced. The default `FULL` costs about 4.2 ms per commit, and a
ping batch issues tens of thousands of them.

The long-lived direct turso connection (`Database::direct`, opened by
`open_direct_conn`) mirrors the journal mode and applies the same three pragmas.
It serves the page's id and count reads, and the raw link writer.

## MVCC mode and the micro-batch write-behind (2026-10-20)

MVCC is opt-in through `LEAS_TURSO_CONCURRENT_WRITES=1` (`1` or `true`), and
only for fresh files: `should_use_mvcc` reads the file header and keeps an
existing WAL database in WAL mode, because the engine cannot convert in place.
The old `XRAY_TUI_TURSO_CONCURRENT_WRITES` name is accepted only as a deprecated
fallback (the current name wins if both are set) and logs one warning.
After opening a fresh file, verify the claim: `PRAGMA journal_mode` must answer
`mvcc` (header byte 19 = `0xFF`), not `wal`.

What the write-behind driver does when MVCC is on:

- **Micro-batch window.** `WriteBehind::new` clamps the 512-row WAL default
  (`DEFAULT_FLUSH_ROWS_WAL`) to 32 rows (`DEFAULT_FLUSH_ROWS_MVCC`) on an MVCC
  database. Measured (`micro_batch_mvcc_probe`, 16 writers x 256 updates per
  writer, 8,192-endpoint feed): at batch 16, MVCC p99 is 12 ms against WAL's
  631 ms, and at every size the WAL arm carries 330 to 835 ms tail stalls that
  MVCC never shows. Scope: this is measured on the profile_stats probe shape
  only. The geo writer's 75 to 95 times verdict on its own 100-row batched shape
  (`docs/aegis/specs/2026-10-20-turso-0.9-access-design.md` §7.1) was not
  re-measured and stands for that writer.
- **Rank refresh leaves the transaction.** Under MVCC, `LinkSpec::refresh` is
  skipped in the window transaction; the touched endpoints go into
  `Database::dirty_ranks` (in memory) on commit, and `profiles_page` and
  `WriteBehind::flush` drain the set. Durability boundary: a crash between a
  link-patch commit and the next drain leaves stale stored keys that reopen does
  not repair (`endpoint_rank::ensure` backfills missing rows and recomputes on a
  version change only). The stale row persists until that endpoint is written
  again. WAL keeps the atomic in-transaction refresh and has no such window. A
  fresh import refreshes in the transaction in both modes.
- **Writer partitioning deferred.** The planned N-channel partitioned drain was
  not built: the probe measured zero conflicts at every batch size, and the
  column-group split gives `last_seen_at` its own `SEEN` group (the approval
  stamp of a data-carrying success), so a RESULT patch cannot move it.
  `WriteBehind::run` remains the single flush loop.
- **Failure path.** A failed window is re-staged from the patch
  (`CacheSpec::restage_patch`); the drained triple carries no duplicate
  source-row clone (`Coalesced<K, P>`), so the staged heap cost is one row.
- **`stage()` stays synchronous.** `push` and `stage` remain non-awaiting
  `DashMap` inserts (ADR 0002), so the UI task's contract is unchanged.

## Flows

### Open

```mermaid
flowchart TD
    A[Database::open path] --> B{file exists and is 0 bytes?}
    B -- yes --> C[delete it]
    B -- no --> D[build Db with the 11 models]
    C --> D
    D --> E{open failed?}
    E -- yes --> F[delete the file and sidecars, rebuild]
    E -- no --> G[schema::migrate]
    F --> G
    G --> H{"cursor vs LATEST (20)"}
    H -- "== 20" --> J["ensure idempotent raw DDL<br/>+ day-one stability seed (once, stamped)"]
    H -- "== 0" --> I["push_schema + raw DDL, stamp the seed,<br/>set cursor 20"]
    H -- "0 < cursor < 20" --> S["apply the pending steps in one transaction, advance cursor"]
    H -- unknown --> W["IncompatibleSchema: wipe and rebuild"]
    I --> K[pragmas: journal_mode, busy_timeout, synchronous, foreign_keys]
    J --> K
    S --> K
    W --> K
    K --> L[default group if none]
    L --> M["endpoint_rank::ensure: repair, band backfill, version check"]
    M --> N[open the direct reader]
    N --> O[ready]
```

Only an unknown cursor wipes: a foreign file, or one below 18 (the first step's
predecessor; versions 1 to 17 were unrelated schemas and are not migratable). A
cursor at 18 applies migration 19. `migrate` reports an unknown cursor as
`IncompatibleSchema`, and `open` deletes the file and its sidecars before
recreating. A failed `try_open_db` takes the same recovery path.

### Import and subscription refresh

```mermaid
sequenceDiagram
    participant S as Subscription
    participant P as persist_parsed / stream_import
    participant T as transaction
    participant D as data.db
    S->>P: fetch and parse (ParsedProto)
    P->>T: begin
    T->>D: upsert_endpoints_bulk (identity fields only)
    T->>D: upsert_protocols_bulk (config, transport, security)
    T->>D: upsert_links_bulk: SOURCE columns only
    Note over T,D: on UPDATE the link writes last_seen_at<br/>the RESULT and TRAFFIC columns are written<br/>ON CREATE only, so a refresh cannot wipe a measurement
    T->>D: endpoint_rank::refresh (inside the transaction)
    T->>D: endpoint-group links (last_seen_at per source)
    T->>T: commit
    P->>P: CoreEvent::SubscriptionsUpdated, page reload
```

### Profiles page load

```mermaid
sequenceDiagram
    participant U as UI task
    participant W as LinkWriter
    participant Q as profiles_query
    participant D as data.db
    U->>W: flush()
    Note over U,W: staged results must be durable BEFORE the sweep,<br/>which writes the same error columns
    U->>Q: clear_expired_errors (optional TTL sweep, then rank refresh)
    U->>Q: profiles_page(req)
    Q->>D: SELECT COUNT(*) over endpoint_rank + predicates
    Q->>D: SELECT endpoint_id ORDER BY stored keys LIMIT/OFFSET
    D-->>Q: 200 ids
    U->>Q: load_page_projection(ids)
    Q->>D: ONE statement: endpoints JOIN profile_stats LEFT JOIN protocols,<br/>ids inlined as literals, addresses via group_concat(hex(ip_key))
    D-->>Q: rows
    Q->>Q: assemble EndpointRow: group links by endpoint, order by the<br/>law, pick the representative
    Q-->>U: page rows + PageMeta{ids, total, offset}
```

One statement with inlined ids exists because turso charges about 0.8 ms per
bound parameter: the typed hydration (three `IN (...)` reads, about 600 binds)
cost 488 ms per page against 49.6 ms for the same rows from one inlined
statement (ADR 0001). The typed path (`load_page_rows`) survives as the parity
oracle.

### Ping result (batch and single)

```mermaid
sequenceDiagram
    participant G as TaskScheduler (runtime only)
    participant B as BatchShared / event handler
    participant W as LinkWriter
    participant D as data.db
    G->>B: task settles (protocol_id, endpoint_id)
    B->>B: apply_test_result: latency/error (RESULT group)
    B->>W: stage(link, RESULT), no await
    Note over W: the pending map is authoritative,<br/>stage() never touches the DB
    W->>D: on flush_interval or flush_rows: ONE transaction of<br/>multi-row upserts and one rank refresh per touched endpoint
    Note over W,D: a failed window re-stages itself and every window after it
```

### DNS enrichment

```mermaid
sequenceDiagram
    participant E as ops/enrich.rs
    participant H as hickory resolver
    participant V as poll_core_events
    participant D as data.db
    E->>H: resolve(host), TTL-gated, hard deadline
    H-->>E: addresses (or a failure)
    E->>V: CoreEvent::EndpointInfoUpdated{endpoint_id, info}
    V->>V: merge by field group (resolution / whitelist / outbound),<br/>so concurrent events cannot clobber each other
    V->>D: update_endpoint_resolutions([(eid, Vec<IpAddr>, at)]), ONE transaction per 64 endpoints:
    D->>D: endpoints.resolved_at = at
    D->>D: endpoint_ip: delete the old set, insert the new (deduped by key)
    D->>D: endpoint_rank::refresh per chunk (an endpoint may leave or enter the DNS band)
```

### Connect

```mermaid
flowchart LR
    A[selected endpoint + protocol] --> B[load_protocol_with_config]
    B --> C[core_mapping::resolve_core<br/>kind + override + ss method]
    C --> D{native capable?}
    D -- yes --> E[NativeCoreServer in-process]
    D -- no --> F[subprocess: xray-core / sing-box]
    B -.->|reads the deferred blob| G[protocols.config]
```

## Query map

| Call | Statement | Notes |
| --- | --- | --- |
| `profiles_page` | count plus ordered ids | drives from `endpoint_rank`; the default order is a covering-index scan |
| `profiles_anchor` | count of rows sorting before a key tuple | re-anchors the window after a re-sort moved the selection |
| `profiles_aggregate` | `COUNT(*)` plus seven `SUM(CASE WHEN ...)` arms | Details panel bucket counts, one statement per view. Active/Purgatory read `endpoint_rank_scope`; All reads `endpoint_rank`. The partition arms use `rank_proven` first, then the bin (`PlanScope` is retired) |
| `load_page_projection` | one hydration statement, ids inlined | display columns only; the deferred JSON carriers stay unloaded |
| `load_page_rows` | typed `in_list` reads plus an in-memory join | the parity oracle for the projection |
| `update_endpoint_resolution` / `update_endpoint_resolutions` | `UPDATE endpoints` plus the `endpoint_ip` set rewrite plus rank refresh | one transaction per endpoint / per `RESOLUTION_CHUNK` (64), retried on write contention |
| `apply_link_patches` | one multi-row upsert per chunk and group shape | the write-behind flush path: 512-patch window about 10.0 ms against about 29.0 ms for the retired per-row `UPDATE` plus existence probe (ADR 0002) |
| `endpoint_rank::refresh` / `backfill_all` / `repair_missing` | raw id-inlined reads plus a bulk upsert (`RANK_CHUNK` = 400) | never binds ids, about 0.8 ms per bound parameter |
| `upsert_links_bulk` | one multi-row upsert per chunk, SOURCE columns on conflict | the import path: 2,000 links about 44.3 ms against about 360 ms for the per-row typed upsert (ADR 0002) |

## Changing the schema

1. **Change the model or the DDL.** Add a column or table to
   `models_toasty.rs`, or add the statement to `schema/ddl.rs` for something
   toasty cannot express (a mixed-direction index, a raw derived column). An
   idempotent addition can also go through `ensure_raw_ddl`, which re-runs at
   every open and tolerates only the duplicate-column error.
2. **Add a migration step for a non-idempotent change.** `RENAME COLUMN` and
   `DROP COLUMN` fail on a second application, so they must not live in
   `ensure_raw_ddl`. Add a `Step` to `schema/steps.rs` with the version it
   produces, and bump `SCHEMA_VERSION` in `database.rs`; `schema::LATEST` is
   defined as `SCHEMA_VERSION`, and a test pins that they agree. The step and the
   cursor advance in ONE transaction, so a kill cannot leave a half-migrated
   file. The cursor currently reads 24, so the next version is 25.
3. **Leave identity alone.** If the change touches any field a protocol's
   `write_identity` writes, bump `IDENTITY_VERSION` in `leas-proto` and re-pin
   the identity goldens, but do not bump `SCHEMA_VERSION`: the schema did not
   change, and a cursor bump would report a compatible file as
   `IncompatibleSchema` and wipe an already-imported feed.

   **The re-key detector is `schema::rekey`.** `app_meta.identity_version`
   records the identity version a database has been re-keyed to; absent = 0.
   On every open, `schema::migrate` calls `rekey::rekey_once` (current and
   post-step arms) or `rekey::stamp` (fresh database). When the marker is below
   `IDENTITY_VERSION`, one immediate transaction:

   1. recomputes `sig`/`cred_hash`/`uid` for every `protocols` row from its
      stored `proto_kind` + `config` (never from the old id);
   2. groups old ids by new id; each collision group's survivor is the
      **lowest old id**, and every other row is a loser;
   3. merges a loser's `profile_stats` into the survivor's with the same
      evidence law as `merge.rs` (measured latency beats untested, then the
      lower `RankLink::key`); the survivor keeps its traffic counters and
      `purge_reason`, so a duplicate identity cannot double-count;
   4. re-points `endpoints.manual_protocol_override` from a loser to the
      survivor;
   5. **rebuilds** `protocols` and `profile_stats` into fresh tables and
      renames them atomically — never an in-place primary-key update, because
      a new id can equal another row's OLD id (a permutation);
   6. clears the `endpoint_rank` cache so `endpoint_rank::ensure` recomputes
      the ordering keys, then stamps `app_meta.identity_version`.

   Failures abort the transaction and leave the marker untouched, so the next
   open retries. `StepKind::Rebuild` stays reserved: a cursor-gated step would
   advance `user_version`, which an identity-only change must not do.
   The identity version is 4 (the core choice left the identity).

   **Format versus value.** The rule above is about the FORMAT: what
   `write_identity` writes (tags, order, which values are elided) decides the
   version. A change that only alters a stored value for a subset of configs is
   a different case: the format and the goldens are untouched, so no
   `IDENTITY_VERSION` bump and no wipe. Only the configs whose value differs
   re-key, and their old rows age out through Purgatory (7 days) to
   `purge_expired` (30 days).
   `docs/aegis/specs/2026-09-23-ws-path-canonicalization-design.md` §4.3 is the
   worked example.
4. **Keep raw SQL exceptional.** Add it only where the engine's cost model
   forces it (the page, the id-inlined rank reads, the bulk patch writes), keep
   it parameterised or integer-inlined, keep it read-only where possible, and
   add a statement-against-schema drift test. The cause inventory lives in
   [database-manual-sql.md](database-manual-sql.md).

Migration 19 is the worked example of a reshape: add
`latency_fast_delay` and `latency_auth`, copy a `'fast'` row's delay into the
fast column, clear `latency_delay` for those rows, rename `latency_delay` to
`latency_real_delay`, then drop the `latency` discriminator, in that order.

## Known limits

- The page load carries +3.8 ms (unresolved page) to +6.1 ms (fully resolved
  page) over the previous JSON column, and the file is about 7.5 percent larger
  on a 1 to 3 address feed: the price of the address set being relational. Both
  alternatives (reading the flag from the rank table, or reading addresses in a
  second statement) measured worse. The remaining lever, a materialized
  `endpoint_rank.rank_ip` key (166.9 ms to 0.94 ms for the IP sort), is
  deliberately not taken
  (`docs/aegis/specs/2026-09-15-endpoint-ip-storage-design.md`).
- The IP sort is not index-driven: it is a correlated `min(ip_key)` per row at
  about 166 ms per fetch, in the same band as the pre-existing Address and Port
  sorts.
- `endpoint_ip.ip_key` cannot be produced or ordered by the engine's own `inet`
  type: that type is declared without `OPERATOR '<'`, so `ORDER BY` and
  `CREATE INDEX` on it are parse errors, and an operator-declared variant orders
  the text form (`10.0.0.1 < 9.0.0.1`). Hence the packed key.
- The Active TTL is process-wide (`ACTIVE_TTL_SECS`) and defaults to 7 days. A
  `band` value is materialized against `now - ttl` at write and sweep time, so a
  TTL change needs `reband_all` before the next page load.


## Link-level domain (schema 24, 2026-12-08)

- `link_state.domain` (`0 Active`, `1 Purgatory`) is derived from `purged` and
  the link's own `last_seen_at` vs the active TTL.
- `endpoint_state(endpoint_id, active_mask, purgatory_mask)` replaces
  `(state_mask, purge_mask)`; `All` is the OR.
- `endpoint_rank_scope(endpoint_id, domain, band, rank_bin, …, rank_proven)`
  holds the Active and Purgatory rank rows. `endpoint_rank` remains the All
  rank. The covering index leads with `domain`.
- `load_page_projection(ids, domain)` filters the projected links by
  `link_state.domain`; there is no `include_purged` boolean.
- V24 drops/recreates the derived tables and clears `rank_weight_meta`; the
  open rebuilds link domain, masks and scope ranks. No data wipe.
